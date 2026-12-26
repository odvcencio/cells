#include "cells_isolation.h"

/*
 * Mode (b): Ephemeral `Pdeathsig(SIGKILL)`-bound single-threaded `cells-zygote`
 * compiled by `ftlc -std=gnu23 -O3 -Wall -Wextra --facts=...`.
 *
 * Supports:
 * - Up to 64 concurrent in-flight cells cloned from a fixed stack table (0 heap).
 * - Optional 3-fd SCM_RIGHTS ancillary stdio descriptors `[stdin, stdout, stderr]`
 *   (passing `-1` / omitted descriptors binds `/dev/null` when STDIO_DEVNULL set).
 * - `CELL_FLAG_CANCEL_REQ` instant `SIGKILL` of a cell's PID 1 namespace.
 */

constexpr size_t ZYGOTE_MAX_INFLIGHT = 64;

struct zygote_slot {
    bool     active;
    long     pid;
    uint64_t req_id;
    uint64_t start_ns;
    int      err_pipe_r;
    int      client_fd;
};

struct linux_cmsghdr_fds {
    [[maybe_unused]] size_t cmsg_len;
    [[maybe_unused]] int    cmsg_level;
    [[maybe_unused]] int    cmsg_type;
    [[maybe_unused]] int    fds[3];
};

struct linux_msghdr {
    [[maybe_unused]] void               *msg_name;
    [[maybe_unused]] uint32_t            msg_namelen;
    [[maybe_unused]] uint32_t            _pad0;
    [[maybe_unused]] struct linux_iovec *msg_iov;
    [[maybe_unused]] size_t              msg_iovlen;
    [[maybe_unused]] void               *msg_control;
    [[maybe_unused]] size_t              msg_controllen;
    [[maybe_unused]] int                 msg_flags;
    [[maybe_unused]] int                 _pad1;
};

enum : int {
    K_SOL_SOCKET       = 1,
    K_SCM_RIGHTS       = 1,
    K_MSG_CMSG_CLOEXEC = 0x40000000,
    K_SIG_BLOCK        = 0,
};

static int parse_i32(const char *s) {
    int v = 0;
    for (size_t i = 0; s[i] >= '0' && s[i] <= '9'; i++) {
        v = v * 10 + (s[i] - '0');
    }
    return v;
}

static long recv_req_packet(
    int sock_fd,
    struct cell_exec_req *req,
    int *out_fds,
    size_t *out_nfds,
    int flags
) {
    out_fds[0] = -1;
    out_fds[1] = -1;
    out_fds[2] = -1;
    *out_nfds = 0;

    struct linux_iovec iov = {
        .iov_base = req,
        .iov_len = sizeof(*req),
    };
    alignas(8) uint8_t cbuf[64];
    c_memzero(cbuf, sizeof(cbuf));
    struct linux_msghdr msg = {
        .msg_name = nullptr,
        .msg_namelen = 0,
        .msg_iov = &iov,
        .msg_iovlen = 1,
        .msg_control = cbuf,
        .msg_controllen = sizeof(cbuf),
        .msg_flags = 0,
    };

    long n;
    do {
        n = sys3(NR_recvmsg, sock_fd, (long)&msg, flags | K_MSG_CMSG_CLOEXEC);
    } while (n == -K_EINTR);

    if (n <= 0) return n;

    if (msg.msg_controllen >= 20) {
        const struct linux_cmsghdr_fds *cm = (const struct linux_cmsghdr_fds *)cbuf;
        if (cm->cmsg_level == K_SOL_SOCKET && cm->cmsg_type == K_SCM_RIGHTS && cm->cmsg_len >= 16) {
            size_t nfds = (cm->cmsg_len - 16) / sizeof(int);
            if (nfds > 3) nfds = 3;
            for (size_t i = 0; i < nfds; i++) {
                out_fds[i] = cm->fds[i];
            }
            *out_nfds = nfds;
        }
    }
    return n;
}

static void close_passed_fds(int *fds, size_t nfds) {
    for (size_t i = 0; i < nfds; i++) {
        if (fds[i] >= 0) {
            sys1(NR_close, fds[i]);
            fds[i] = -1;
        }
    }
}

static long send_resp_packet(int sock_fd, const struct cell_exec_resp *resp) {
    long n;
    do {
        n = sys6(NR_sendto, sock_fd, (long)resp, (long)sizeof(*resp), K_MSG_NOSIGNAL, 0, 0);
    } while (n == -K_EINTR);
    return n;
}

static void drain_signalfd(int sig_fd) {
    uint8_t sinfo[256];
    while (sys3(NR_read, sig_fd, (long)sinfo, (long)sizeof(sinfo)) > 0) {
    }
}

static void reap_children(struct zygote_slot *slots, size_t *active_count, int wait_flags) {
    while (*active_count > 0) {
        int status = 0;
        struct linux_rusage ru;
        c_memzero(&ru, sizeof(ru));
        long pid = sys4(NR_wait4, -1, (long)&status, wait_flags, (long)&ru);
        if (pid == -K_EINTR) continue;
        if (pid <= 0) break;

        uint64_t now = monotonic_ns();
        for (size_t i = 0; i < ZYGOTE_MAX_INFLIGHT; i++) {
            if (slots[i].active && slots[i].pid == pid) {
                struct cell_exec_resp resp;
                cell_fill_resp_from_wait(
                    &resp,
                    slots[i].req_id,
                    status,
                    &ru,
                    slots[i].err_pipe_r,
                    now - slots[i].start_ns
                );
                (void)send_resp_packet(slots[i].client_fd, &resp);
                slots[i].active = false;
                slots[i].err_pipe_r = -1;
                (*active_count)--;
                break;
            }
        }
        wait_flags = K_WNOHANG;
    }
}

static int serve_seqpacket_conn(
    int conn_fd,
    int sig_fd,
    uint32_t host_uid,
    uint32_t host_gid,
    int host_landlock_abi
) {
    struct zygote_slot slots[ZYGOTE_MAX_INFLIGHT];
    c_memzero(slots, sizeof(slots));
    size_t active_count = 0;
    bool peer_closed = false;

    while (!peer_closed || active_count > 0) {
        if (active_count > 0) {
            drain_signalfd(sig_fd);
            reap_children(slots, &active_count, K_WNOHANG);
        }

        while (!peer_closed && active_count < ZYGOTE_MAX_INFLIGHT) {
            struct cell_exec_req req;
            int fds[3] = {-1, -1, -1};
            size_t nfds = 0;
            int rflags = (active_count > 0) ? K_MSG_DONTWAIT : 0;
            long n = recv_req_packet(conn_fd, &req, fds, &nfds, rflags);
            if (n == -K_EAGAIN) break;
            if (n <= 0) {
                peer_closed = true;
                break;
            }

            /* Handle 24-byte+ cancel packet immediately */
            if ((size_t)n >= 24 && req.magic == CELL_REQ_MAGIC && (req.flags & CELL_FLAG_CANCEL_REQ)) {
                close_passed_fds(fds, nfds);
                for (size_t s = 0; s < ZYGOTE_MAX_INFLIGHT; s++) {
                    if (slots[s].active && slots[s].req_id == req.req_id) {
                        (void)sys2(NR_kill, slots[s].pid, K_SIGKILL);
                        break;
                    }
                }
                continue;
            }

            size_t hdr_len = offsetof(struct cell_exec_req, strtab);
            if ((size_t)n < hdr_len || req.magic != CELL_REQ_MAGIC) {
                close_passed_fds(fds, nfds);
                struct cell_exec_resp bad;
                c_memzero(&bad, sizeof(bad));
                bad.magic = CELL_RESP_MAGIC;
                bad.req_id = req.req_id;
                bad.exit_code = 125;
                bad.init_step = STEP_RESOLVE_BIN;
                bad.init_errno = K_EINVAL;
                (void)send_resp_packet(conn_fd, &bad);
                continue;
            }

            if ((req.flags & CELL_FLAG_LANDLOCK) && req.landlock_abi < 0) {
                if (host_landlock_abi < 1) {
                    close_passed_fds(fds, nfds);
                    struct cell_exec_resp bad;
                    c_memzero(&bad, sizeof(bad));
                    bad.magic = CELL_RESP_MAGIC;
                    bad.req_id = req.req_id;
                    bad.exit_code = 125;
                    bad.init_step = STEP_LANDLOCK;
                    bad.init_errno = K_ENOSYS;
                    (void)send_resp_packet(conn_fd, &bad);
                    continue;
                }
                req.landlock_abi = host_landlock_abi;
            }

            /*
             * Encode passed fds by bitmask in req._pad (bit 0 = stdin, bit 1 = stdout,
             * bit 2 = stderr); if req._pad == 0 and nfds > 0, default to [stdout, stderr].
             */
            int stdin_fd = -1, stdout_fd = -1, stderr_fd = -1;
            if (req._pad != 0) {
                size_t cursor = 0;
                if ((req._pad & 1U) && cursor < nfds) stdin_fd = fds[cursor++];
                if ((req._pad & 2U) && cursor < nfds) stdout_fd = fds[cursor++];
                if ((req._pad & 4U) && cursor < nfds) stderr_fd = fds[cursor++];
            } else {
                if (nfds >= 1) stdout_fd = fds[0];
                if (nfds >= 2) stderr_fd = fds[1];
                if (nfds >= 3) stdin_fd  = fds[2];
            }

            uint64_t t0 = monotonic_ns();
            int err_pipe_r = -1;
            long pid = cell_clone_child(&req, host_uid, host_gid, stdin_fd, stdout_fd, stderr_fd, &err_pipe_r);
            close_passed_fds(fds, nfds);

            if (pid < 0) {
                struct cell_exec_resp bad;
                c_memzero(&bad, sizeof(bad));
                bad.magic = CELL_RESP_MAGIC;
                bad.req_id = req.req_id;
                bad.exit_code = 125;
                bad.init_step = STEP_SETGROUPS;
                bad.init_errno = (int32_t)(-pid);
                (void)send_resp_packet(conn_fd, &bad);
                continue;
            }

            for (size_t s = 0; s < ZYGOTE_MAX_INFLIGHT; s++) {
                if (!slots[s].active) {
                    slots[s].active = true;
                    slots[s].pid = pid;
                    slots[s].req_id = req.req_id;
                    slots[s].start_ns = t0;
                    slots[s].err_pipe_r = err_pipe_r;
                    slots[s].client_fd = conn_fd;
                    active_count++;
                    break;
                }
            }
        }

        if (active_count == 0) continue;

        if (peer_closed) {
            /* Peer closed: kill remaining in-flight sandboxes so Shutdown doesn't hang */
            for (size_t s = 0; s < ZYGOTE_MAX_INFLIGHT; s++) {
                if (slots[s].active) {
                    (void)sys2(NR_kill, slots[s].pid, K_SIGKILL);
                }
            }
            reap_children(slots, &active_count, 0);
        } else if (sig_fd < 0) {
            reap_children(slots, &active_count, 0);
        } else {
            struct linux_pollfd pfds[2] = {
                {.fd = sig_fd,  .events = K_POLLIN, .revents = 0},
                {.fd = conn_fd, .events = (active_count < ZYGOTE_MAX_INFLIGHT) ? (int16_t)K_POLLIN : (int16_t)0, .revents = 0},
            };
            reap_children(slots, &active_count, K_WNOHANG);
            if (active_count == 0) continue;
            long pr = sys3(NR_poll, (long)pfds, 2, -1);
            if (pr < 0 && pr != -K_EINTR) break;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    long initial_ppid = sys0(NR_getppid);
    (void)sys5(NR_prctl, K_PR_SET_PDEATHSIG, K_SIGKILL, 0, 0, 0);
    if (initial_ppid == 1 || sys0(NR_getppid) == 1) {
        return 0;
    }

    int sock_fd = 3;
    const char *sock_path = nullptr;
    for (int i = 1; i < argc; i++) {
        if (c_streq(argv[i], "--fd") && i + 1 < argc) {
            sock_fd = parse_i32(argv[++i]);
        } else if (c_streq(argv[i], "--socket") && i + 1 < argc) {
            sock_path = argv[++i];
        }
    }

    uint64_t mask = 1ULL << (K_SIGCHLD - 1);
    (void)sys4(NR_rt_sigprocmask, K_SIG_BLOCK, (long)&mask, 0, 8);
    int sig_fd = (int)sys4(NR_signalfd4, -1, (long)&mask, 8, K_O_NONBLOCK | K_O_CLOEXEC);

    uint32_t host_uid = (uint32_t)sys0(NR_getuid);
    uint32_t host_gid = (uint32_t)sys0(NR_getgid);
    int host_landlock_abi = probe_landlock_abi();

    if (sock_path) {
        long lfd = sys3(NR_socket, K_AF_UNIX, K_SOCK_SEQPACKET | K_SOCK_CLOEXEC, 0);
        if (lfd < 0) return 1;
        (void)sys1(NR_unlink, (long)sock_path);
        struct linux_sockaddr_un addr;
        c_memzero(&addr, sizeof(addr));
        addr.sun_family = K_AF_UNIX;
        (void)buf_append(addr.sun_path, sizeof(addr.sun_path), 0, sock_path);
        if (sys3(NR_bind, lfd, (long)&addr, (long)sizeof(addr)) < 0) return 1;
        if (sys2(NR_listen, lfd, 16) < 0) return 1;
        while (true) {
            long cfd = sys4(NR_accept4, lfd, 0, 0, K_SOCK_CLOEXEC);
            if (cfd < 0) {
                if (cfd == -K_EINTR) continue;
                break;
            }
            (void)serve_seqpacket_conn((int)cfd, sig_fd, host_uid, host_gid, host_landlock_abi);
            sys1(NR_close, cfd);
        }
        sys1(NR_close, lfd);
        (void)sys1(NR_unlink, (long)sock_path);
        if (sig_fd >= 0) sys1(NR_close, sig_fd);
        return 0;
    }

    int rc = serve_seqpacket_conn(sock_fd, sig_fd, host_uid, host_gid, host_landlock_abi);
    if (sig_fd >= 0) sys1(NR_close, sig_fd);
    return rc;
}
