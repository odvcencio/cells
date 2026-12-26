#ifndef CELLS_ISOLATION_H
#define CELLS_ISOLATION_H

#include "cells_sys_x86_64.h"

/*
 * Exact C23 equivalent of backend_linux.go (runLinuxCellInit) and
 * landlock_linux.go (applyLandlock).
 *
 * Replaces Go self-reexec (_CELLS_INIT_STAGE=1 + JSON _CELLS_INIT_CONFIG) with a
 * flat binary cell_exec_req struct and a zero-heap-allocation post-clone init path.
 */

constexpr uint64_t CELL_REQ_MAGIC  = 0x315145524C4C4543ULL; /* "CELLREQ1" LE */
constexpr uint64_t CELL_RESP_MAGIC = 0x315053524C4C4543ULL; /* "CELLRSP1" LE */

enum : uint32_t {
    CELL_FLAG_NETWORK_ISOLATE = 1U << 0,
    CELL_FLAG_NO_NEW_PRIVS    = 1U << 1,
    CELL_FLAG_LANDLOCK        = 1U << 2,
    CELL_FLAG_STDIO_DEVNULL   = 1U << 3,
    CELL_FLAG_CANCEL_REQ      = 1U << 31,
};

enum : int32_t {
    STEP_OK             = 0,
    STEP_SETGROUPS      = 1,
    STEP_UID_MAP        = 2,
    STEP_GID_MAP        = 3,
    STEP_PDEATHSIG      = 4,
    STEP_HOSTNAME       = 5,
    STEP_LOOPBACK       = 6,
    STEP_MOUNT_PRIVATE  = 7,
    STEP_WORKSPACE_OVL  = 8,
    STEP_ROOTFS_MKDIR   = 9,
    STEP_ROOTFS_OVL     = 10,
    STEP_BIND_WORKSPACE = 11,
    STEP_BIND_TMP       = 12,
    STEP_BIND_DEV       = 13,
    STEP_MOUNT_PROC     = 14,
    STEP_PIVOT_ROOT     = 15,
    STEP_GOMOD_OVL      = 16,
    STEP_CHDIR          = 17,
    STEP_RLIMITS        = 18,
    STEP_NO_NEW_PRIVS   = 19,
    STEP_LANDLOCK       = 20,
    STEP_RESOLVE_BIN    = 21,
    STEP_EXECVE         = 22,
};

constexpr size_t CELL_MAX_ARGS   = 32;
constexpr size_t CELL_MAX_ENVS   = 32;
constexpr size_t CELL_MAX_MOUNTS = 8;
constexpr size_t CELL_STRTAB_CAP = 3584;

/*
 * Flat binary config struct. All string offsets index into strtab[]; offset 0
 * always points to '\0' (empty string). Fits in <= 4096 bytes for a single
 * atomic SEQPACKET / pipe transfer.
 */
struct cell_exec_req {
    uint64_t magic;
    uint64_t req_id;
    uint32_t flags;
    int32_t  landlock_abi;

    int64_t  limit_memory_bytes;
    int64_t  limit_cpu_millis;
    int64_t  limit_max_pids;

    uint16_t base_dir_off;
    uint16_t upper_dir_off;
    uint16_t work_dir_off;
    uint16_t merged_dir_off;
    uint16_t temp_dir_off;
    uint16_t instance_dir_off;
    uint16_t rootfs_dir_off;
    uint16_t root_work_dir_off;
    uint16_t workspace_rel_off;
    uint16_t gomod_lower_off;
    uint16_t gomod_upper_off;
    uint16_t gomod_work_off;
    uint16_t gomod_merged_off;

    uint16_t argc;
    uint16_t envc;
    uint16_t extra_ro_count;
    uint16_t extra_rw_count;
    uint16_t strtab_len;
    uint16_t _pad;
    uint16_t _reserved[5];

    uint16_t argv_off[CELL_MAX_ARGS];
    uint16_t envp_off[CELL_MAX_ENVS];
    uint16_t extra_ro_off[CELL_MAX_MOUNTS];
    uint16_t extra_rw_off[CELL_MAX_MOUNTS];

    char     strtab[CELL_STRTAB_CAP];
};
static_assert(sizeof(struct cell_exec_req) == 3840, "cell_exec_req exact wire layout");
static_assert(offsetof(struct cell_exec_req, strtab) == 256, "cell_exec_req strtab offset");

struct cell_exec_resp {
    uint64_t magic;
    uint64_t req_id;
    int32_t  exit_code;
    int32_t  term_signal;
    int32_t  init_step;
    int32_t  init_errno;
    uint64_t duration_ns;
    uint64_t peak_rss_bytes;
    uint64_t user_cpu_us;
    uint64_t sys_cpu_us;
};
static_assert(sizeof(struct cell_exec_resp) == 64, "cell_exec_resp exact wire layout");

struct cell_child_err {
    int32_t step;
    int32_t err;
};

static inline void cell_req_init(struct cell_exec_req *req, uint64_t req_id) {
    c_memzero(req, sizeof(*req));
    req->magic = CELL_REQ_MAGIC;
    req->req_id = req_id;
    req->strtab[0] = '\0';
    req->strtab_len = 1;
}

static inline uint16_t cell_req_Intern(struct cell_exec_req *req, const char *s) {
    if (!s || !s[0]) return 0;
    size_t len = c_strlen(s) + 1;
    if ((size_t)req->strtab_len + len > CELL_STRTAB_CAP) return 0;
    uint16_t off = req->strtab_len;
    c_memcpy(&req->strtab[off], s, len);
    req->strtab_len = (uint16_t)(req->strtab_len + len);
    return off;
}

static inline const char *cell_req_str(const struct cell_exec_req *req, uint16_t off) {
    if (off == 0 || off >= req->strtab_len || off >= CELL_STRTAB_CAP) return "";
    return &req->strtab[off];
}

static inline int probe_landlock_abi(void) {
    long abi = sys3(NR_landlock_create_ruleset, 0, 0, (long)LL_CREATE_RULESET_VERSION);
    return (abi > 0) ? (int)abi : 0;
}

static inline long write_proc_file(const char *path, const char *content) {
    long fd = sys4(NR_openat, K_AT_FDCWD, (long)path, K_O_WRONLY | K_O_CLOEXEC, 0);
    if (fd < 0) return fd;
    long n = sys3(NR_write, fd, (long)content, (long)c_strlen(content));
    sys1(NR_close, fd);
    return (n < 0) ? n : 0;
}

static inline long ensure_dir_one(const char *path, uint32_t mode) {
    struct linux_stat st;
    long sr = sys4(NR_newfstatat, K_AT_FDCWD, (long)path, (long)&st, K_AT_SYMLINK_NOFOLLOW);
    if (sr == 0) {
        if ((st.st_mode & K_S_IFMT) == K_S_IFLNK) return -K_ELOOP;
        if ((st.st_mode & K_S_IFMT) == K_S_IFDIR) return 0;
        return -K_ENOTDIR;
    }
    long r = sys3(NR_mkdirat, K_AT_FDCWD, (long)path, (long)mode);
    if (r == 0 || r == -K_EEXIST) return 0;
    return r;
}

static inline bool join_path2(char *out, size_t cap, const char *a, const char *b) {
    size_t p = 0;
    p = buf_append(out, cap, p, a);
    if (p == 0 || out[p - 1] != '/') {
        p = buf_append(out, cap, p, "/");
    }
    while (*b == '/') b++;
    p = buf_append(out, cap, p, b);
    return p < cap;
}

/* Matches backend_linux.go:bringUpLoopback */
static inline long bring_up_loopback(void) {
    long fd = sys3(NR_socket, K_AF_INET, K_SOCK_DGRAM | K_SOCK_CLOEXEC, 0);
    if (fd < 0) return fd;
    struct linux_ifreq ifr;
    c_memzero(&ifr, sizeof(ifr));
    ifr.ifr_name[0] = 'l';
    ifr.ifr_name[1] = 'o';
    long r = sys3(NR_ioctl, fd, (long)K_SIOCGIFFLAGS, (long)&ifr);
    if (r == 0) {
        ifr.ifr_flags |= (uint16_t)(K_IFF_UP | K_IFF_RUNNING);
        r = sys3(NR_ioctl, fd, (long)K_SIOCSIFFLAGS, (long)&ifr);
    }
    sys1(NR_close, fd);
    return r;
}

/* Matches backend_linux.go:mountOverlay with '\:', '\,', '\\' escaping */
static inline long mount_overlay(const char *lower, const char *upper, const char *work, const char *merged) {
    char opts[1792];
    size_t p = 0;
    p = buf_append(opts, sizeof(opts), p, "userxattr,lowerdir=");
    p = buf_append_ovl_escaped(opts, sizeof(opts), p, lower);
    p = buf_append(opts, sizeof(opts), p, ",upperdir=");
    p = buf_append_ovl_escaped(opts, sizeof(opts), p, upper);
    p = buf_append(opts, sizeof(opts), p, ",workdir=");
    p = buf_append_ovl_escaped(opts, sizeof(opts), p, work);
    if (p >= sizeof(opts)) return -K_EINVAL;

    long r = sys5(NR_mount, (long)"overlay", (long)merged, (long)"overlay", 0, (long)opts);
    if (r == 0) return 0;

    return sys5(NR_mount, (long)"overlay", (long)merged, (long)"overlay", 0, (long)(opts + 10));
}

/* Matches backend_linux.go:applyLinuxRlimits */
static inline long apply_rlimits(const struct cell_exec_req *req) {
    if (req->limit_memory_bytes > 0) {
        uint64_t v = (uint64_t)req->limit_memory_bytes;
        struct linux_rlimit rl = {v, v};
        long r = sys2(NR_setrlimit, K_RLIMIT_AS, (long)&rl);
        if (r < 0) return r;
    }
    if (req->limit_cpu_millis > 0) {
        uint64_t secs = (uint64_t)((req->limit_cpu_millis + 999) / 1000);
        if (secs == 0) secs = 1;
        struct linux_rlimit rl = {secs, secs};
        long r = sys2(NR_setrlimit, K_RLIMIT_CPU, (long)&rl);
        if (r < 0) return r;
    }
    if (req->limit_max_pids > 0) {
        uint64_t v = (uint64_t)req->limit_max_pids;
        struct linux_rlimit rl = {v, v};
        long r = sys2(NR_setrlimit, K_RLIMIT_NPROC, (long)&rl);
        if (r < 0) return r;
    }
    return 0;
}

/* Matches landlock_linux.go:addLandlockPathRule */
static inline long add_landlock_path_rule(
    int ruleset_fd,
    const char *path,
    uint64_t dir_access,
    uint64_t file_access,
    bool optional_missing,
    bool forbid_symlink
) {
    if (!path || !path[0]) return 0;
    int flags = K_O_RDONLY | K_O_CLOEXEC | (forbid_symlink ? K_O_NOFOLLOW : 0);
    long fd = sys4(NR_openat, K_AT_FDCWD, (long)path, flags, 0);
    if (fd < 0) {
        if (optional_missing &&
            (fd == -K_ENOENT || fd == -K_ENXIO || fd == -K_EACCES)) {
            return 0;
        }
        return fd;
    }
    struct linux_stat st;
    long sr = sys2(NR_fstat, fd, (long)&st);
    if (sr < 0) {
        sys1(NR_close, fd);
        return sr;
    }
    uint64_t access = file_access;
    if ((st.st_mode & K_S_IFMT) == K_S_IFDIR) {
        access = dir_access;
    } else {
        access &= ~LL_FS_EXECUTE;
    }
    long r = 0;
    if (access != 0) {
        struct landlock_path_beneath_attr pba = {
            .allowed_access = access,
            .parent_fd = (int32_t)fd,
        };
        r = sys4(NR_landlock_add_rule, ruleset_fd, (long)LL_RULE_PATH_BENEATH, (long)&pba, 0);
    }
    sys1(NR_close, fd);
    return r;
}

/* Matches landlock_linux.go:applyLandlock + backend_linux.go:linuxLandlockPaths */
static inline long apply_landlock_sandbox(
    int abi,
    bool has_rootfs,
    const char *merged_dir,
    const char *temp_dir,
    const char *gomod_merged,
    const struct cell_exec_req *req
) {
    if (abi < 1) return 0;
    uint64_t handled = LL_ALL_ABI_V1;
    uint64_t file_mask = LL_FS_EXECUTE | LL_FS_WRITE_FILE | LL_FS_READ_FILE;
    if (abi >= 2) handled |= LL_FS_REFER;
    if (abi >= 3) {
        handled |= LL_FS_TRUNCATE;
        file_mask |= LL_FS_TRUNCATE;
    }
    if (abi >= 5) handled |= LL_FS_IOCTL_DEV;
    uint64_t ro_dir = LL_FS_EXECUTE | LL_FS_READ_FILE | LL_FS_READ_DIR;
    uint64_t ro_file = LL_FS_EXECUTE | LL_FS_READ_FILE;

    struct landlock_ruleset_attr attr = {.handled_access_fs = handled};
    long rfd = sys3(NR_landlock_create_ruleset, (long)&attr, (long)sizeof(attr), 0);
    if (rfd < 0) return rfd;
    int ruleset_fd = (int)rfd;

    long r = add_landlock_path_rule(ruleset_fd, "/", ro_dir, ro_file, false, false);
    if (r < 0) goto out;

    for (uint16_t i = 0; i < req->extra_ro_count && i < CELL_MAX_MOUNTS; i++) {
        const char *p = cell_req_str(req, req->extra_ro_off[i]);
        r = add_landlock_path_rule(ruleset_fd, p, ro_dir, ro_file, false, false);
        if (r < 0) goto out;
    }

    static const char *const dev_rw[] = {
        "/dev/null", "/dev/zero", "/dev/full", "/dev/urandom", "/dev/random", "/dev/tty"
    };
    for (size_t i = 0; i < sizeof(dev_rw) / sizeof(dev_rw[0]); i++) {
        r = add_landlock_path_rule(ruleset_fd, dev_rw[i], handled, file_mask, true, true);
        if (r < 0) goto out;
    }

    if (has_rootfs) {
        r = add_landlock_path_rule(ruleset_fd, "/workspace", handled, file_mask, true, true);
        if (r < 0) goto out;
        r = add_landlock_path_rule(ruleset_fd, "/tmp", handled, file_mask, true, true);
        if (r < 0) goto out;
    } else {
        if (merged_dir && merged_dir[0]) {
            r = add_landlock_path_rule(ruleset_fd, merged_dir, handled, file_mask, false, true);
            if (r < 0) goto out;
        }
        if (temp_dir && temp_dir[0]) {
            r = add_landlock_path_rule(ruleset_fd, temp_dir, handled, file_mask, true, true);
            if (r < 0) goto out;
        }
        if (gomod_merged && gomod_merged[0]) {
            r = add_landlock_path_rule(ruleset_fd, gomod_merged, handled, file_mask, true, true);
            if (r < 0) goto out;
        }
    }

    for (uint16_t i = 0; i < req->extra_rw_count && i < CELL_MAX_MOUNTS; i++) {
        const char *p = cell_req_str(req, req->extra_rw_off[i]);
        r = add_landlock_path_rule(ruleset_fd, p, handled, file_mask, true, true);
        if (r < 0) goto out;
    }

    r = sys2(NR_landlock_restrict_self, ruleset_fd, 0);

out:
    sys1(NR_close, ruleset_fd);
    return r;
}

static inline bool is_executable_reg(const char *path) {
    struct linux_stat st;
    long r = sys4(NR_newfstatat, K_AT_FDCWD, (long)path, (long)&st, 0);
    if (r < 0) return false;
    if ((st.st_mode & K_S_IFMT) == K_S_IFDIR) return false;
    return (st.st_mode & 0111U) != 0;
}

/* Matches backend_linux.go:lookPathInEnv without heap allocation */
static inline bool resolve_in_path(const char *file, const char *path_env, char *out, size_t cap) {
    if (!file || !file[0]) return false;
    for (size_t i = 0; file[i]; i++) {
        if (file[i] == '/') {
            struct linux_stat st;
            if (sys4(NR_newfstatat, K_AT_FDCWD, (long)file, (long)&st, 0) < 0) return false;
            size_t p = buf_append(out, cap, 0, file);
            return p < cap;
        }
    }
    if (!path_env || !path_env[0]) {
        path_env = "/usr/local/bin:/usr/bin:/bin";
    }
    size_t i = 0;
    while (true) {
        size_t start = i;
        while (path_env[i] && path_env[i] != ':') i++;
        size_t seg_len = i - start;
        char cand[512];
        size_t p = 0;
        if (seg_len == 0) {
            p = buf_append(cand, sizeof(cand), p, ".");
        } else if (seg_len + 2 < sizeof(cand)) {
            c_memcpy(cand, path_env + start, seg_len);
            cand[seg_len] = '\0';
            p = seg_len;
        } else {
            p = sizeof(cand);
        }
        if (p < sizeof(cand)) {
            if (p == 0 || cand[p - 1] != '/') p = buf_append(cand, sizeof(cand), p, "/");
            p = buf_append(cand, sizeof(cand), p, file);
            if (p < sizeof(cand) && is_executable_reg(cand)) {
                return buf_append(out, cap, 0, cand) < cap;
            }
        }
        if (!path_env[i]) break;
        i++;
    }
    return false;
}

[[noreturn]] static inline void child_fail(int err_fd, int32_t step, long neg_errno, int code) {
    struct cell_child_err ce = {
        .step = step,
        .err = (neg_errno < 0) ? (int32_t)(-neg_errno) : (int32_t)neg_errno,
    };
    if (err_fd >= 0) {
        (void)sys3(NR_write, err_fd, (long)&ce, (long)sizeof(ce));
        sys1(NR_close, err_fd);
    }
    sys1(NR_exit_group, code);
    __builtin_unreachable();
}

/*
 * Post-clone isolated child setup. Marked [[gnu::noinline]] so `ftlc --facts`
 * emits a dedicated audit record proving `"allocates": null` (zero heap
 * allocations across the entire post-fork isolation & execve path).
 */
[[gnu::noinline, noreturn]] static void cell_child_init(
    const struct cell_exec_req *req,
    uint32_t host_uid,
    uint32_t host_gid,
    int err_pipe_w
) {
    long r = sys5(NR_prctl, K_PR_SET_PDEATHSIG, K_SIGKILL, 0, 0, 0);
    if (r < 0) child_fail(err_pipe_w, STEP_PDEATHSIG, r, 125);

    uint64_t empty_mask = 0;
    (void)sys4(NR_rt_sigprocmask, 2 /* SIG_SETMASK */, (long)&empty_mask, 0, 8);

    /* 1. Self-program userns UID/GID mappings (0 -> host uid/gid) */
    r = write_proc_file("/proc/self/setgroups", "deny");
    if (r < 0) child_fail(err_pipe_w, STEP_SETGROUPS, r, 125);

    char map_buf[48];
    size_t mp = buf_append(map_buf, sizeof(map_buf), 0, "0 ");
    mp = buf_append_u64(map_buf, sizeof(map_buf), mp, host_uid);
    mp = buf_append(map_buf, sizeof(map_buf), mp, " 1\n");
    r = write_proc_file("/proc/self/uid_map", map_buf);
    if (r < 0) child_fail(err_pipe_w, STEP_UID_MAP, r, 125);

    mp = buf_append(map_buf, sizeof(map_buf), 0, "0 ");
    mp = buf_append_u64(map_buf, sizeof(map_buf), mp, host_gid);
    mp = buf_append(map_buf, sizeof(map_buf), mp, " 1\n");
    r = write_proc_file("/proc/self/gid_map", map_buf);
    if (r < 0) child_fail(err_pipe_w, STEP_GID_MAP, r, 125);

    /* 2. UTS hostname + isolated netns loopback */
    (void)sys2(NR_sethostname, (long)"cell", 4);
    if (req->flags & CELL_FLAG_NETWORK_ISOLATE) {
        r = bring_up_loopback();
        if (r < 0) child_fail(err_pipe_w, STEP_LOOPBACK, r, 125);
    }

    /* 3. Private mount propagation */
    r = sys5(NR_mount, 0, (long)"/", 0, (long)(K_MS_REC | K_MS_PRIVATE), 0);
    if (r < 0) child_fail(err_pipe_w, STEP_MOUNT_PRIVATE, r, 125);

    const char *base_dir      = cell_req_str(req, req->base_dir_off);
    const char *upper_dir     = cell_req_str(req, req->upper_dir_off);
    const char *work_dir      = cell_req_str(req, req->work_dir_off);
    const char *merged_dir    = cell_req_str(req, req->merged_dir_off);
    const char *temp_dir      = cell_req_str(req, req->temp_dir_off);
    const char *instance_dir  = cell_req_str(req, req->instance_dir_off);
    const char *rootfs_dir    = cell_req_str(req, req->rootfs_dir_off);
    const char *root_work_dir = cell_req_str(req, req->root_work_dir_off);
    const char *workspace_rel = cell_req_str(req, req->workspace_rel_off);
    const char *gomod_lower   = cell_req_str(req, req->gomod_lower_off);
    const char *gomod_upper   = cell_req_str(req, req->gomod_upper_off);
    const char *gomod_work    = cell_req_str(req, req->gomod_work_off);
    const char *gomod_merged  = cell_req_str(req, req->gomod_merged_off);

    /* 4. Mount CoW workspace overlayfs */
    r = mount_overlay(base_dir, upper_dir, work_dir, merged_dir);
    if (r < 0) child_fail(err_pipe_w, STEP_WORKSPACE_OVL, r, 125);

    char eff_workdir[512];
    if (workspace_rel[0] && !c_streq(workspace_rel, ".")) {
        char sub_ws[512];
        struct linux_stat sub_st;
        if (join_path2(sub_ws, sizeof(sub_ws), merged_dir, workspace_rel) &&
            sys4(NR_newfstatat, K_AT_FDCWD, (long)sub_ws, (long)&sub_st, K_AT_SYMLINK_NOFOLLOW) == 0 &&
            (sub_st.st_mode & K_S_IFMT) == K_S_IFDIR) {
            (void)buf_append(eff_workdir, sizeof(eff_workdir), 0, sub_ws);
        } else {
            (void)buf_append(eff_workdir, sizeof(eff_workdir), 0, merged_dir);
        }
    } else {
        (void)buf_append(eff_workdir, sizeof(eff_workdir), 0, merged_dir);
    }

    bool has_rootfs = rootfs_dir[0] != '\0';
    bool has_gomod_ovl = false;

    /* 5. Optional sealed RootFS overlayfs + /dev + /proc + pivot_root */
    if (has_rootfs) {
        if (!root_work_dir[0] || !instance_dir[0]) {
            child_fail(err_pipe_w, STEP_ROOTFS_MKDIR, -K_EINVAL, 125);
        }
        char root_upper[512], root_merged[512], target[512];
        if (!join_path2(root_upper, sizeof(root_upper), instance_dir, "root-upper") ||
            !join_path2(root_merged, sizeof(root_merged), instance_dir, "root-merged")) {
            child_fail(err_pipe_w, STEP_ROOTFS_MKDIR, -K_EINVAL, 125);
        }
        if ((r = ensure_dir_one(root_upper, 0755)) < 0 ||
            (r = ensure_dir_one(root_work_dir, 0755)) < 0 ||
            (r = ensure_dir_one(root_merged, 0755)) < 0) {
            child_fail(err_pipe_w, STEP_ROOTFS_MKDIR, r, 125);
        }
        r = mount_overlay(rootfs_dir, root_upper, root_work_dir, root_merged);
        if (r < 0) child_fail(err_pipe_w, STEP_ROOTFS_OVL, r, 125);

        /* Bind workspace -> <root_merged>/workspace (refusing symlink targets) */
        (void)join_path2(target, sizeof(target), root_merged, "workspace");
        if ((r = ensure_dir_one(target, 0755)) < 0) child_fail(err_pipe_w, STEP_BIND_WORKSPACE, r, 125);
        r = sys5(NR_mount, (long)merged_dir, (long)target, 0, (long)(K_MS_BIND | K_MS_REC), 0);
        if (r < 0) child_fail(err_pipe_w, STEP_BIND_WORKSPACE, r, 125);

        /* Bind temp_dir -> <root_merged>/tmp */
        if (temp_dir[0]) {
            (void)join_path2(target, sizeof(target), root_merged, "tmp");
            if ((r = ensure_dir_one(target, 0755)) < 0) child_fail(err_pipe_w, STEP_BIND_TMP, r, 125);
            r = sys5(NR_mount, (long)temp_dir, (long)target, 0, (long)(K_MS_BIND | K_MS_REC), 0);
            if (r < 0) child_fail(err_pipe_w, STEP_BIND_TMP, r, 125);
        }

        /* Bind /dev/{null,zero,urandom,random} */
        (void)join_path2(target, sizeof(target), root_merged, "dev");
        if ((r = ensure_dir_one(target, 0755)) < 0) child_fail(err_pipe_w, STEP_BIND_DEV, r, 125);
        static const char *const devs[4][2] = {
            {"/dev/null", "dev/null"},
            {"/dev/zero", "dev/zero"},
            {"/dev/urandom", "dev/urandom"},
            {"/dev/random", "dev/random"},
        };
        for (size_t i = 0; i < 4; i++) {
            struct linux_stat dst_st;
            if (sys4(NR_newfstatat, K_AT_FDCWD, (long)devs[i][0], (long)&dst_st, 0) == 0) {
                char dst_dev[512];
                (void)join_path2(dst_dev, sizeof(dst_dev), root_merged, devs[i][1]);
                long dfd = sys4(NR_openat, K_AT_FDCWD, (long)dst_dev,
                                K_O_CREAT | K_O_RDWR | K_O_NOFOLLOW | K_O_CLOEXEC, 0666);
                if (dfd >= 0) {
                    sys1(NR_close, dfd);
                    (void)sys5(NR_mount, (long)devs[i][0], (long)dst_dev, 0, (long)K_MS_BIND, 0);
                }
            }
        }

        /* Mount /proc inside new PID namespace */
        (void)join_path2(target, sizeof(target), root_merged, "proc");
        if ((r = ensure_dir_one(target, 0555)) < 0) child_fail(err_pipe_w, STEP_MOUNT_PROC, r, 125);
        r = sys5(NR_mount, (long)"proc", (long)target, (long)"proc",
                 (long)(K_MS_NOSUID | K_MS_NOEXEC | K_MS_NODEV), 0);
        if (r < 0) child_fail(err_pipe_w, STEP_MOUNT_PROC, r, 125);

        /* pivot_root(root_merged, root_merged/.oldroot) + detach old root */
        (void)join_path2(target, sizeof(target), root_merged, ".oldroot");
        if ((r = ensure_dir_one(target, 0755)) < 0) child_fail(err_pipe_w, STEP_PIVOT_ROOT, r, 125);
        r = sys2(NR_pivot_root, (long)root_merged, (long)target);
        if (r < 0) child_fail(err_pipe_w, STEP_PIVOT_ROOT, r, 125);
        if ((r = sys1(NR_chdir, (long)"/")) < 0) child_fail(err_pipe_w, STEP_PIVOT_ROOT, r, 125);
        if ((r = sys2(NR_umount2, (long)"/.oldroot", (long)K_MNT_DETACH)) < 0) {
            child_fail(err_pipe_w, STEP_PIVOT_ROOT, r, 125);
        }
        (void)sys1(NR_rmdir, (long)"/.oldroot");

        if (workspace_rel[0] && !c_streq(workspace_rel, ".")) {
            char sub[512];
            struct linux_stat sub_st;
            if (join_path2(sub, sizeof(sub), "/workspace", workspace_rel) &&
                sys4(NR_newfstatat, K_AT_FDCWD, (long)sub, (long)&sub_st, K_AT_SYMLINK_NOFOLLOW) == 0 &&
                (sub_st.st_mode & K_S_IFMT) == K_S_IFDIR) {
                (void)buf_append(eff_workdir, sizeof(eff_workdir), 0, sub);
            } else {
                (void)buf_append(eff_workdir, sizeof(eff_workdir), 0, "/workspace");
            }
        } else {
            (void)buf_append(eff_workdir, sizeof(eff_workdir), 0, "/workspace");
        }
    } else if (gomod_lower[0] && gomod_merged[0]) {
        if (mount_overlay(gomod_lower, gomod_upper, gomod_work, gomod_merged) == 0) {
            has_gomod_ovl = true;
        }
    }

    /* 6. chdir into effective workspace */
    r = sys1(NR_chdir, (long)eff_workdir);
    if (r < 0) child_fail(err_pipe_w, STEP_CHDIR, r, 125);

    /* 7. Resource limits, PR_SET_NO_NEW_PRIVS, and Landlock confinement */
    r = apply_rlimits(req);
    if (r < 0) child_fail(err_pipe_w, STEP_RLIMITS, r, 125);

    if (req->flags & CELL_FLAG_NO_NEW_PRIVS) {
        r = sys5(NR_prctl, K_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        if (r < 0) child_fail(err_pipe_w, STEP_NO_NEW_PRIVS, r, 125);
    }

    if ((req->flags & CELL_FLAG_LANDLOCK) && req->landlock_abi >= 1) {
        r = apply_landlock_sandbox(
            req->landlock_abi,
            has_rootfs,
            merged_dir,
            temp_dir,
            has_gomod_ovl ? gomod_merged : "",
            req
        );
        if (r < 0) child_fail(err_pipe_w, STEP_LANDLOCK, r, 125);
    }

    /* 8. Assemble argv/envp on stack (zero heap allocations) & execve */
    const char *argv_ptrs[CELL_MAX_ARGS + 1];
    uint16_t argc = req->argc;
    if (argc == 0 || argc > CELL_MAX_ARGS) child_fail(err_pipe_w, STEP_RESOLVE_BIN, -K_EINVAL, 127);
    for (uint16_t i = 0; i < argc; i++) {
        argv_ptrs[i] = cell_req_str(req, req->argv_off[i]);
    }
    argv_ptrs[argc] = nullptr;

    const char *envp_ptrs[CELL_MAX_ENVS + 8];
    const char *path_env = nullptr;
    bool has_pwd = false;
    bool has_gomod_env = false;
    uint16_t env_out = 0;

    char pwd_kv[544];
    size_t pp = buf_append(pwd_kv, sizeof(pwd_kv), 0, "PWD=");
    (void)buf_append(pwd_kv, sizeof(pwd_kv), pp, eff_workdir);

    char gomod_kv[544];
    if (has_gomod_ovl) {
        size_t gp = buf_append(gomod_kv, sizeof(gomod_kv), 0, "GOMODCACHE=");
        (void)buf_append(gomod_kv, sizeof(gomod_kv), gp, gomod_merged);
    }

    for (uint16_t i = 0; i < req->envc && i < CELL_MAX_ENVS; i++) {
        const char *kv = cell_req_str(req, req->envp_off[i]);
        if (!kv[0]) continue;
        if (c_starts_with(kv, "PATH=")) path_env = kv + 5;
        if (c_starts_with(kv, "PWD=")) {
            envp_ptrs[env_out++] = pwd_kv;
            has_pwd = true;
        } else if (has_gomod_ovl && c_starts_with(kv, "GOMODCACHE=")) {
            envp_ptrs[env_out++] = gomod_kv;
            has_gomod_env = true;
        } else if (has_rootfs && temp_dir[0] &&
                   (c_starts_with(kv, "TMPDIR=") || c_starts_with(kv, "TEMP=") || c_starts_with(kv, "TMP="))) {
            continue;
        } else {
            envp_ptrs[env_out++] = kv;
        }
    }
    if (!has_pwd) {
        envp_ptrs[env_out++] = pwd_kv;
    }
    if (has_gomod_ovl && !has_gomod_env) {
        envp_ptrs[env_out++] = gomod_kv;
    }
    if (!path_env) {
        envp_ptrs[env_out++] = "PATH=/usr/local/bin:/usr/bin:/bin";
        path_env = "/usr/local/bin:/usr/bin:/bin";
    }
    if (has_rootfs && temp_dir[0]) {
        envp_ptrs[env_out++] = "TMPDIR=/tmp";
        envp_ptrs[env_out++] = "TEMP=/tmp";
        envp_ptrs[env_out++] = "TMP=/tmp";
    }
    envp_ptrs[env_out] = nullptr;

    char resolved_bin[512];
    if (!resolve_in_path(argv_ptrs[0], path_env, resolved_bin, sizeof(resolved_bin))) {
        child_fail(err_pipe_w, STEP_RESOLVE_BIN, -K_ENOENT, 127);
    }

    r = sys3(NR_execve, (long)resolved_bin, (long)argv_ptrs, (long)envp_ptrs);
    child_fail(err_pipe_w, STEP_EXECVE, r, (r == -K_ENOENT) ? 127 : 126);
}

static inline void bind_stdio_or_devnull(int passed_fd, int target_fd, int open_mode, bool fallback_devnull) {
    if (passed_fd >= 0) {
        if (passed_fd != target_fd) {
            sys2(NR_dup2, passed_fd, target_fd);
            sys1(NR_close, passed_fd);
        }
    } else if (fallback_devnull) {
        long nfd = sys4(NR_openat, K_AT_FDCWD, (long)"/dev/null", open_mode, 0);
        if (nfd >= 0) {
            if (nfd != target_fd) {
                sys2(NR_dup2, nfd, target_fd);
                sys1(NR_close, nfd);
            }
        }
    }
}

/*
 * Spawns an isolated cell child via SYS_clone with full namespace flags and
 * returns the child PID + read-end of its CLOEXEC fail-closed status pipe.
 */
static inline long cell_clone_child(
    const struct cell_exec_req *req,
    uint32_t host_uid,
    uint32_t host_gid,
    int stdin_fd,
    int stdout_fd,
    int stderr_fd,
    int *out_err_pipe_r
) {
    int err_pipe[2] = {-1, -1};
    long pr = sys2(NR_pipe2, (long)err_pipe, K_O_CLOEXEC);
    if (pr < 0) return pr;

    unsigned long clone_flags =
        K_CLONE_NEWUSER | K_CLONE_NEWNS | K_CLONE_NEWPID |
        K_CLONE_NEWUTS | K_CLONE_NEWIPC | (unsigned long)K_SIGCHLD;
    if (req->flags & CELL_FLAG_NETWORK_ISOLATE) {
        clone_flags |= K_CLONE_NEWNET;
    }

    long pid = sys5(NR_clone, (long)clone_flags, 0, 0, 0, 0);
    if (pid < 0) {
        sys1(NR_close, err_pipe[0]);
        sys1(NR_close, err_pipe[1]);
        return pid;
    }
    if (pid == 0) {
        sys1(NR_close, err_pipe[0]);
        bool use_null = (req->flags & CELL_FLAG_STDIO_DEVNULL) != 0;
        bind_stdio_or_devnull(stdin_fd,  0, K_O_RDONLY, use_null);
        bind_stdio_or_devnull(stdout_fd, 1, K_O_WRONLY, use_null);
        bind_stdio_or_devnull(stderr_fd, 2, K_O_WRONLY, use_null);
        cell_child_init(req, host_uid, host_gid, err_pipe[1]);
    }
    sys1(NR_close, err_pipe[1]);
    *out_err_pipe_r = err_pipe[0];
    return pid;
}

static inline void cell_fill_resp_from_wait(
    struct cell_exec_resp *resp,
    uint64_t req_id,
    int status,
    const struct linux_rusage *ru,
    int err_pipe_r,
    uint64_t dur_ns
) {
    c_memzero(resp, sizeof(*resp));
    resp->magic = CELL_RESP_MAGIC;
    resp->req_id = req_id;
    resp->duration_ns = dur_ns;
    if (err_pipe_r >= 0) {
        struct cell_child_err ce = {0, 0};
        long n = read_full(err_pipe_r, &ce, sizeof(ce));
        sys1(NR_close, err_pipe_r);
        if (n == (long)sizeof(ce)) {
            resp->init_step = ce.step;
            resp->init_errno = ce.err;
        }
    }
    int sig = status & 0x7f;
    if (sig == 0) {
        resp->exit_code = (status >> 8) & 0xff;
    } else {
        resp->term_signal = sig;
        resp->exit_code = 128 + sig;
    }
    if (ru) {
        if (ru->ru_maxrss > 0) {
            resp->peak_rss_bytes = (uint64_t)ru->ru_maxrss * 1024ULL;
        }
        resp->user_cpu_us = (uint64_t)ru->ru_utime.tv_sec * 1000000ULL + (uint64_t)ru->ru_utime.tv_usec;
        resp->sys_cpu_us  = (uint64_t)ru->ru_stime.tv_sec * 1000000ULL + (uint64_t)ru->ru_stime.tv_usec;
    }
}

#endif /* CELLS_ISOLATION_H */
