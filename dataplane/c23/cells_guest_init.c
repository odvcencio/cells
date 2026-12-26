#include "cells_rpc_wire.h"

/*
 * Static C23 `cells-guest-init` compiled by `ftlc -std=gnu23 -O3`.
 *
 * Replaces the 6.08 MiB Go `cmd/cells-guest-init` + buffered JSON protocol +
 * 25 ms host-side polling loop with:
 *   1. Sub-10 KiB freestanding static binary (zero heap allocations).
 *   2. Immediate push-ready connect (`CRPC_HELLO_READY`) over `AF_VSOCK` or
 *      `AF_UNIX` (plus `--listen` and `--device` modes for drop-in parity).
 *   3. Streaming 16 KiB `CRPC_STDOUT_CHUNK` / `CRPC_STDERR_CHUNK` frames +
 *      `SYS_wait4` `ru_maxrss` peak memory accounting in `CRPC_EXEC_EXIT`.
 */

static uint32_t parse_u32(const char *s) {
    uint32_t v = 0;
    for (size_t i = 0; s[i] >= '0' && s[i] <= '9'; i++) {
        v = v * 10U + (uint32_t)(s[i] - '0');
    }
    return v;
}

static bool resolve_exec_path(const char *file, const char *path_env, char *out, size_t cap) {
    if (!file || !file[0]) return false;
    for (size_t i = 0; file[i]; i++) {
        if (file[i] == '/') {
            struct linux_stat st;
            if (sys4(NR_newfstatat, K_AT_FDCWD, (long)file, (long)&st, 0) < 0) return false;
            return buf_append(out, cap, 0, file) < cap;
        }
    }
    if (!path_env || !path_env[0]) path_env = "/usr/local/bin:/usr/bin:/bin";
    size_t i = 0;
    while (true) {
        size_t start = i;
        while (path_env[i] && path_env[i] != ':') i++;
        size_t seg_len = i - start;
        char cand[512];
        if (seg_len > 0 && seg_len + 2 < sizeof(cand)) {
            c_memcpy(cand, path_env + start, seg_len);
            cand[seg_len] = '\0';
            size_t p = seg_len;
            if (cand[p - 1] != '/') p = buf_append(cand, sizeof(cand), p, "/");
            p = buf_append(cand, sizeof(cand), p, file);
            struct linux_stat st;
            if (p < sizeof(cand) &&
                sys4(NR_newfstatat, K_AT_FDCWD, (long)cand, (long)&st, 0) == 0 &&
                (st.st_mode & K_S_IFMT) != K_S_IFDIR &&
                (st.st_mode & 0111U) != 0) {
                return buf_append(out, cap, 0, cand) < cap;
            }
        }
        if (!path_env[i]) break;
        i++;
    }
    return false;
}

static int serve_one_rpc(int conn_fd, uint32_t seq, const struct crpc_exec_req *req) {
    if (req->argc == 0 || req->argc > CRPC_MAX_ARGS) {
        struct crpc_exec_exit ex = {.exit_code = 2, .term_signal = 0, .duration_ns = 0, .peak_memory_bytes = 0};
        return (crpc_send_frame(conn_fd, CRPC_EXEC_EXIT, seq, &ex, sizeof(ex)) == 0) ? 0 : -1;
    }

    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    if (sys2(NR_pipe2, (long)out_pipe, K_O_CLOEXEC) < 0) return -1;
    if (sys2(NR_pipe2, (long)err_pipe, K_O_CLOEXEC) < 0) {
        sys1(NR_close, out_pipe[0]);
        sys1(NR_close, out_pipe[1]);
        return -1;
    }

    uint64_t t0 = monotonic_ns();
    long pid = sys5(NR_clone, K_SIGCHLD, 0, 0, 0, 0);
    if (pid < 0) {
        sys1(NR_close, out_pipe[0]);
        sys1(NR_close, out_pipe[1]);
        sys1(NR_close, err_pipe[0]);
        sys1(NR_close, err_pipe[1]);
        struct crpc_exec_exit ex = {.exit_code = 1, .term_signal = 0, .duration_ns = 0, .peak_memory_bytes = 0};
        (void)crpc_send_frame(conn_fd, CRPC_EXEC_EXIT, seq, &ex, sizeof(ex));
        return 0;
    }

    if (pid == 0) {
        sys2(NR_dup2, out_pipe[1], 1);
        sys2(NR_dup2, err_pipe[1], 2);
        sys1(NR_close, out_pipe[0]);
        sys1(NR_close, out_pipe[1]);
        sys1(NR_close, err_pipe[0]);
        sys1(NR_close, err_pipe[1]);

        const char *dir = crpc_req_str(req, req->dir_off);
        if (dir[0]) {
            if (sys1(NR_chdir, (long)dir) < 0) {
                sys1(NR_exit_group, 125);
            }
        }

        const char *argv_ptrs[CRPC_MAX_ARGS + 1];
        for (uint16_t i = 0; i < req->argc; i++) {
            argv_ptrs[i] = crpc_req_str(req, req->argv_off[i]);
        }
        argv_ptrs[req->argc] = nullptr;

        const char *envp_ptrs[CRPC_MAX_ENVS + 2];
        const char *path_env = nullptr;
        uint16_t eo = 0;
        for (uint16_t i = 0; i < req->envc && i < CRPC_MAX_ENVS; i++) {
            const char *kv = crpc_req_str(req, req->envp_off[i]);
            if (!kv[0]) continue;
            if (c_starts_with(kv, "PATH=")) path_env = kv + 5;
            envp_ptrs[eo++] = kv;
        }
        if (!path_env) {
            envp_ptrs[eo++] = "PATH=/usr/local/bin:/usr/bin:/bin";
            path_env = "/usr/local/bin:/usr/bin:/bin";
        }
        envp_ptrs[eo] = nullptr;

        char resolved[512];
        if (!resolve_exec_path(argv_ptrs[0], path_env, resolved, sizeof(resolved))) {
            sys1(NR_exit_group, 127);
        }
        sys3(NR_execve, (long)resolved, (long)argv_ptrs, (long)envp_ptrs);
        sys1(NR_exit_group, 126);
    }

    sys1(NR_close, out_pipe[1]);
    sys1(NR_close, err_pipe[1]);

    int out_r = out_pipe[0];
    int err_r = err_pipe[0];
    uint8_t chunk[16384];
    bool timed_out = false;
    uint64_t deadline_ns = (req->timeout_ms > 0)
        ? (t0 + (uint64_t)req->timeout_ms * 1000000ULL)
        : 0;

    while (out_r >= 0 || err_r >= 0) {
        struct linux_pollfd pfds[2] = {
            {.fd = out_r, .events = (out_r >= 0) ? (int16_t)K_POLLIN : (int16_t)0, .revents = 0},
            {.fd = err_r, .events = (err_r >= 0) ? (int16_t)K_POLLIN : (int16_t)0, .revents = 0},
        };
        int timeout_poll = -1;
        if (deadline_ns > 0) {
            uint64_t now = monotonic_ns();
            if (now >= deadline_ns) {
                (void)sys2(NR_kill, pid, K_SIGKILL);
                timed_out = true;
                deadline_ns = 0;
            } else {
                uint64_t rem_ms = (deadline_ns - now) / 1000000ULL + 1ULL;
                timeout_poll = (rem_ms > 60000ULL) ? 60000 : (int)rem_ms;
            }
        }
        long pr = sys3(NR_poll, (long)pfds, 2, timeout_poll);
        if (pr < 0) {
            if (pr == -K_EINTR) continue;
            break;
        }
        if (out_r >= 0 && (pfds[0].revents & (K_POLLIN | K_POLLHUP | K_POLLERR))) {
            long n = sys3(NR_read, out_r, (long)chunk, (long)sizeof(chunk));
            if (n > 0) {
                if (crpc_send_frame(conn_fd, CRPC_STDOUT_CHUNK, seq, chunk, (uint32_t)n) < 0) break;
            } else if (n == 0 || n != -K_EINTR) {
                sys1(NR_close, out_r);
                out_r = -1;
            }
        }
        if (err_r >= 0 && (pfds[1].revents & (K_POLLIN | K_POLLHUP | K_POLLERR))) {
            long n = sys3(NR_read, err_r, (long)chunk, (long)sizeof(chunk));
            if (n > 0) {
                if (crpc_send_frame(conn_fd, CRPC_STDERR_CHUNK, seq, chunk, (uint32_t)n) < 0) break;
            } else if (n == 0 || n != -K_EINTR) {
                sys1(NR_close, err_r);
                err_r = -1;
            }
        }
    }
    if (out_r >= 0) sys1(NR_close, out_r);
    if (err_r >= 0) sys1(NR_close, err_r);

    int status = 0;
    struct linux_rusage ru;
    c_memzero(&ru, sizeof(ru));
    long wr;
    do {
        wr = sys4(NR_wait4, pid, (long)&status, 0, (long)&ru);
    } while (wr == -K_EINTR);
    uint64_t dur_ns = monotonic_ns() - t0;

    struct crpc_exec_exit ex;
    c_memzero(&ex, sizeof(ex));
    ex.duration_ns = dur_ns;
    if (ru.ru_maxrss > 0) {
        ex.peak_memory_bytes = (uint64_t)ru.ru_maxrss * 1024ULL;
    }
    if (timed_out) {
        ex.exit_code = 124;
    } else {
        int sig = status & 0x7f;
        if (sig == 0) {
            ex.exit_code = (status >> 8) & 0xff;
        } else {
            ex.term_signal = sig;
            ex.exit_code = 128 + sig;
        }
    }
    return (crpc_send_frame(conn_fd, CRPC_EXEC_EXIT, seq, &ex, sizeof(ex)) == 0) ? 0 : -1;
}

static int serve_conn_loop(int conn_fd, bool once, bool send_ready) {
    if (send_ready) {
        if (crpc_send_frame(conn_fd, CRPC_HELLO_READY, 0, nullptr, 0) < 0) {
            return 1;
        }
    }
    while (true) {
        struct crpc_frame_hdr hdr;
        long hr = crpc_recv_hdr(conn_fd, &hdr);
        if (hr == 0) return 0;
        if (hr < 0) return 1;
        if (hdr.frame_type != CRPC_EXEC_REQ ||
            hdr.payload_len < offsetof(struct crpc_exec_req, strtab) ||
            hdr.payload_len > sizeof(struct crpc_exec_req)) {
            return 1;
        }
        struct crpc_exec_req req;
        c_memzero(&req, sizeof(req));
        if (read_full(conn_fd, &req, hdr.payload_len) != (long)hdr.payload_len) {
            return 1;
        }
        if (serve_one_rpc(conn_fd, hdr.seq, &req) < 0) {
            return 1;
        }
        if (once) return 0;
    }
}

int main(int argc, char **argv) {
    const char *socket_path = nullptr;
    const char *device_path = "/dev/virtio-ports/cells.rpc";
    bool listen_mode = false;
    bool once = true;
    bool use_vsock = false;
    uint32_t vsock_cid = 2; /* VMADDR_CID_HOST */
    uint32_t vsock_port = 0;

    for (int i = 1; i < argc; i++) {
        if ((c_streq(argv[i], "--socket") || c_streq(argv[i], "-socket")) && i + 1 < argc) {
            socket_path = argv[++i];
        } else if ((c_streq(argv[i], "--device") || c_streq(argv[i], "-device")) && i + 1 < argc) {
            device_path = argv[++i];
        } else if (c_streq(argv[i], "--listen") || c_streq(argv[i], "-listen")) {
            listen_mode = true;
        } else if (c_streq(argv[i], "--connect")) {
            listen_mode = false;
        } else if (c_streq(argv[i], "--once") || c_streq(argv[i], "-once") || c_streq(argv[i], "-once=true")) {
            once = true;
        } else if (c_streq(argv[i], "--loop") || c_streq(argv[i], "-once=false")) {
            once = false;
        } else if (c_streq(argv[i], "--vsock-cid") && i + 1 < argc) {
            vsock_cid = parse_u32(argv[++i]);
            use_vsock = true;
        } else if (c_streq(argv[i], "--vsock-port") && i + 1 < argc) {
            vsock_port = parse_u32(argv[++i]);
            use_vsock = true;
        }
    }

    if (use_vsock && vsock_port > 0) {
        long sfd = sys3(NR_socket, K_AF_VSOCK, K_SOCK_STREAM | K_SOCK_CLOEXEC, 0);
        if (sfd < 0) return 1;
        struct linux_sockaddr_vm vm_addr;
        c_memzero(&vm_addr, sizeof(vm_addr));
        vm_addr.svm_family = K_AF_VSOCK;
        vm_addr.svm_cid = vsock_cid;
        vm_addr.svm_port = vsock_port;
        if (listen_mode) {
            if (sys3(NR_bind, sfd, (long)&vm_addr, (long)sizeof(vm_addr)) < 0) return 1;
            if (sys2(NR_listen, sfd, 8) < 0) return 1;
            while (true) {
                long cfd = sys4(NR_accept4, sfd, 0, 0, K_SOCK_CLOEXEC);
                if (cfd < 0) return 1;
                int rc = serve_conn_loop((int)cfd, once, true);
                sys1(NR_close, cfd);
                if (rc != 0 || once) {
                    sys1(NR_close, sfd);
                    return rc;
                }
            }
        } else {
            if (sys3(NR_connect, sfd, (long)&vm_addr, (long)sizeof(vm_addr)) < 0) return 1;
            int rc = serve_conn_loop((int)sfd, once, true);
            sys1(NR_close, sfd);
            return rc;
        }
    }

    if (socket_path && socket_path[0]) {
        struct linux_sockaddr_un addr;
        c_memzero(&addr, sizeof(addr));
        addr.sun_family = K_AF_UNIX;
        (void)buf_append(addr.sun_path, sizeof(addr.sun_path), 0, socket_path);

        if (listen_mode) {
            long lfd = sys3(NR_socket, K_AF_UNIX, K_SOCK_STREAM | K_SOCK_CLOEXEC, 0);
            if (lfd < 0) return 1;
            (void)sys1(NR_unlink, (long)socket_path);
            if (sys3(NR_bind, lfd, (long)&addr, (long)sizeof(addr)) < 0) return 1;
            if (sys2(NR_listen, lfd, 8) < 0) return 1;
            int rc = 0;
            while (true) {
                long cfd = sys4(NR_accept4, lfd, 0, 0, K_SOCK_CLOEXEC);
                if (cfd < 0) {
                    if (cfd == -K_EINTR) continue;
                    rc = 1;
                    break;
                }
                rc = serve_conn_loop((int)cfd, once, true);
                sys1(NR_close, cfd);
                if (rc != 0 || once) break;
            }
            sys1(NR_close, lfd);
            (void)sys1(NR_unlink, (long)socket_path);
            return rc;
        }

        long cfd = sys3(NR_socket, K_AF_UNIX, K_SOCK_STREAM | K_SOCK_CLOEXEC, 0);
        if (cfd < 0) return 1;
        if (sys3(NR_connect, cfd, (long)&addr, (long)sizeof(addr)) < 0) {
            sys1(NR_close, cfd);
            return 1;
        }
        int rc = serve_conn_loop((int)cfd, once, true);
        sys1(NR_close, cfd);
        return rc;
    }

    long dfd = sys4(NR_openat, K_AT_FDCWD, (long)device_path, K_O_RDWR | K_O_CLOEXEC, 0);
    if (dfd < 0) return 1;
    int rc = serve_conn_loop((int)dfd, once, true);
    sys1(NR_close, dfd);
    return rc;
}
