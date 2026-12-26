#include "cells_isolation.h"

/*
 * Mode (a): Direct one-shot static C23 `cells-shim` compiled by `ftlc -O3`.
 *
 * Accepts either a binary `struct cell_exec_req` on `--req-fd <fd>` (writing
 * optional `struct cell_exec_resp` to `--resp-fd <fd>`) or direct CLI flags.
 */

static int parse_i32(const char *s) {
    int sign = 1;
    size_t i = 0;
    if (s[0] == '-') {
        sign = -1;
        i = 1;
    }
    int v = 0;
    for (; s[i] >= '0' && s[i] <= '9'; i++) {
        v = v * 10 + (s[i] - '0');
    }
    return v * sign;
}

static void write_err_msg(const char *msg) {
    (void)write_all(2, msg, c_strlen(msg));
}

int main(int argc, char **argv, char **envp) {
    int req_fd = -1;
    int resp_fd = -1;

    struct cell_exec_req req;
    cell_req_init(&req, 1);
    req.flags = CELL_FLAG_NETWORK_ISOLATE | CELL_FLAG_NO_NEW_PRIVS | CELL_FLAG_LANDLOCK;
    req.landlock_abi = -1;

    int cmd_start = -1;
    for (int i = 1; i < argc; i++) {
        if (c_streq(argv[i], "--")) {
            cmd_start = i + 1;
            break;
        }
        if (c_streq(argv[i], "--req-fd") && i + 1 < argc) {
            req_fd = parse_i32(argv[++i]);
        } else if (c_streq(argv[i], "--resp-fd") && i + 1 < argc) {
            resp_fd = parse_i32(argv[++i]);
        } else if (c_streq(argv[i], "--base") && i + 1 < argc) {
            req.base_dir_off = cell_req_Intern(&req, argv[++i]);
        } else if (c_streq(argv[i], "--upper") && i + 1 < argc) {
            req.upper_dir_off = cell_req_Intern(&req, argv[++i]);
        } else if (c_streq(argv[i], "--work") && i + 1 < argc) {
            req.work_dir_off = cell_req_Intern(&req, argv[++i]);
        } else if (c_streq(argv[i], "--merged") && i + 1 < argc) {
            req.merged_dir_off = cell_req_Intern(&req, argv[++i]);
        } else if (c_streq(argv[i], "--tmp") && i + 1 < argc) {
            req.temp_dir_off = cell_req_Intern(&req, argv[++i]);
        } else if (c_streq(argv[i], "--instance") && i + 1 < argc) {
            req.instance_dir_off = cell_req_Intern(&req, argv[++i]);
        } else if (c_streq(argv[i], "--rootfs") && i + 1 < argc) {
            req.rootfs_dir_off = cell_req_Intern(&req, argv[++i]);
        } else if (c_streq(argv[i], "--root-work") && i + 1 < argc) {
            req.root_work_dir_off = cell_req_Intern(&req, argv[++i]);
        } else if (c_streq(argv[i], "--rel") && i + 1 < argc) {
            req.workspace_rel_off = cell_req_Intern(&req, argv[++i]);
        } else if (c_streq(argv[i], "--no-net-isolate")) {
            req.flags &= ~CELL_FLAG_NETWORK_ISOLATE;
        } else if (c_streq(argv[i], "--no-landlock")) {
            req.flags &= ~CELL_FLAG_LANDLOCK;
            req.landlock_abi = 0;
        } else if (argv[i][0] != '-') {
            cmd_start = i;
            break;
        } else {
            write_err_msg("cells-shim: unknown option\n");
            return 2;
        }
    }

    if (req_fd >= 0) {
        size_t hdr_len = offsetof(struct cell_exec_req, strtab);
        long n = read_full(req_fd, &req, sizeof(req));
        sys1(NR_close, req_fd);
        if (n < (long)hdr_len || req.magic != CELL_REQ_MAGIC) {
            write_err_msg("cells-shim: invalid binary cell_exec_req\n");
            return 125;
        }
    } else {
        if (cmd_start < 0 || cmd_start >= argc) {
            write_err_msg("usage: cells-shim --req-fd FD | --base DIR --upper DIR --work DIR --merged DIR -- <cmd...>\n");
            return 2;
        }
        for (int i = cmd_start; i < argc && req.argc < CELL_MAX_ARGS; i++) {
            req.argv_off[req.argc++] = cell_req_Intern(&req, argv[i]);
        }
        for (int i = 0; envp && envp[i] && req.envc < CELL_MAX_ENVS; i++) {
            if (c_starts_with(envp[i], "PATH=") ||
                c_starts_with(envp[i], "HOME=") ||
                c_starts_with(envp[i], "LANG=") ||
                c_starts_with(envp[i], "TERM=")) {
                req.envp_off[req.envc++] = cell_req_Intern(&req, envp[i]);
            }
        }
    }

    if ((req.flags & CELL_FLAG_LANDLOCK) && req.landlock_abi < 0) {
        req.landlock_abi = probe_landlock_abi();
        if (req.landlock_abi < 1) {
            write_err_msg("cells-shim: TierHardened requested but Landlock unavailable (fail closed)\n");
            return 125;
        }
    }

    uint32_t host_uid = (uint32_t)sys0(NR_getuid);
    uint32_t host_gid = (uint32_t)sys0(NR_getgid);

    uint64_t t0 = monotonic_ns();
    int err_pipe_r = -1;
    long pid = cell_clone_child(&req, host_uid, host_gid, -1, -1, -1, &err_pipe_r);
    if (pid < 0) {
        write_err_msg("cells-shim: clone failed\n");
        return 125;
    }

    int status = 0;
    struct linux_rusage ru;
    c_memzero(&ru, sizeof(ru));
    long wr;
    do {
        wr = sys4(NR_wait4, pid, (long)&status, 0, (long)&ru);
    } while (wr == -K_EINTR);
    uint64_t dur_ns = monotonic_ns() - t0;

    struct cell_exec_resp resp;
    cell_fill_resp_from_wait(&resp, req.req_id, status, &ru, err_pipe_r, dur_ns);

    if (resp_fd >= 0) {
        (void)write_all(resp_fd, &resp, sizeof(resp));
        sys1(NR_close, resp_fd);
    } else if (resp.init_step != STEP_OK) {
        char ebuf[128];
        size_t p = buf_append(ebuf, sizeof(ebuf), 0, "cells-shim: init failed at step ");
        p = buf_append_u64(ebuf, sizeof(ebuf), p, (uint64_t)resp.init_step);
        p = buf_append(ebuf, sizeof(ebuf), p, " errno=");
        p = buf_append_u64(ebuf, sizeof(ebuf), p, (uint64_t)resp.init_errno);
        p = buf_append(ebuf, sizeof(ebuf), p, "\n");
        (void)write_all(2, ebuf, p);
    }
    return resp.exit_code;
}
