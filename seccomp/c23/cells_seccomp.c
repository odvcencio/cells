// C23 Classic/cBPF seccomp(SECCOMP_SET_MODE_FILTER) Syscall Capability Filter Verifier & Bench
// Compiled via: ftlc -std=gnu23 -O3 -Wall -Wextra -Werror --facts=cells_seccomp_facts.json
// Zero heap allocations across the entire binary.

#define _GNU_SOURCE
#include "cells_seccomp_bpf.h"

#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>

#ifndef CLONE_NEWNS
#define CLONE_NEWNS   0x00020000
#endif
#ifndef CLONE_NEWUSER
#define CLONE_NEWUSER 0x10000000
#endif
#ifndef CLONE_NEWNET
#define CLONE_NEWNET  0x40000000
#endif
#ifndef MS_REC
#define MS_REC        16384UL
#endif
#ifndef MS_PRIVATE
#define MS_PRIVATE    (1UL << 18)
#endif
#ifndef MNT_DETACH
#define MNT_DETACH    2
#endif

static inline long sys_unshare(int flags) {
    return syscall((long)CELLS_NR_unshare, flags);
}
static inline long sys_mount(const char *src, const char *tgt, const char *fstype,
                             unsigned long flags, const void *data) {
    return syscall((long)CELLS_NR_mount, src, tgt, fstype, flags, data);
}
static inline long sys_umount2(const char *tgt, int flags) {
    return syscall((long)CELLS_NR_umount2, tgt, flags);
}

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void sort_u64(uint64_t *arr, size_t n) {
    for (size_t gap = n / 2; gap > 0; gap /= 2) {
        for (size_t i = gap; i < n; ++i) {
            uint64_t tmp = arr[i];
            size_t j = i;
            while (j >= gap && arr[j - gap] > tmp) {
                arr[j] = arr[j - gap];
                j -= gap;
            }
            arr[j] = tmp;
        }
    }
}

static int write_proc_file(const char *path, const char *content) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    size_t len = strlen(content);
    ssize_t w = write(fd, content, len);
    close(fd);
    return (w == (ssize_t)len) ? 0 : -EIO;
}

static size_t fmt_uid_map(uid_t id, char out[48]) {
    out[0] = '0';
    out[1] = ' ';
    size_t p = 2;
    uint32_t v = (uint32_t)id;
    if (v == 0) {
        out[p++] = '0';
    } else {
        char tmp[16];
        size_t n = 0;
        while (v > 0) {
            tmp[n++] = (char)('0' + (v % 10U));
            v /= 10U;
        }
        for (size_t i = 0; i < n; ++i) out[p++] = tmp[n - 1 - i];
    }
    out[p++] = ' ';
    out[p++] = '1';
    out[p++] = '\n';
    out[p] = '\0';
    return p;
}

typedef struct {
    int32_t pre_mount_ok;
    int32_t pre_inet_sock_ok;
    int32_t insn_count;
    int32_t blocked_tested;
    int32_t blocked_passed;
    int32_t allowed_tested;
    int32_t allowed_passed;
    int32_t failed_line;
    int32_t failed_errno;
} child_verify_report_t;

#define EXPECT_ERRNO(expr, want_err) do {                                   \
    rep.blocked_tested++;                                                   \
    errno = 0;                                                              \
    long _r = (long)(expr);                                                 \
    if (_r == -1L && errno == (want_err)) {                                 \
        rep.blocked_passed++;                                               \
    } else {                                                                \
        rep.failed_line = __LINE__;                                         \
        rep.failed_errno = (_r == -1L) ? errno : -999;                      \
        goto done;                                                          \
    }                                                                       \
} while (0)

#define EXPECT_OK(expr) do {                                                \
    rep.allowed_tested++;                                                   \
    errno = 0;                                                              \
    long _r = (long)(expr);                                                 \
    if (_r >= 0L) {                                                         \
        rep.allowed_passed++;                                               \
    } else {                                                                \
        rep.failed_line = __LINE__;                                         \
        rep.failed_errno = errno;                                           \
        goto done;                                                          \
    }                                                                       \
} while (0)

static int verify_policy_none_in_child(const char *mnt_probe_dir) {
    int pipefd[2];
    if (pipe2(pipefd, O_CLOEXEC) < 0) return 1;

    uid_t uid = getuid();
    gid_t gid = getgid();

    pid_t pid = fork();
    if (pid < 0) return 1;
    if (pid == 0) {
        close(pipefd[0]);
        child_verify_report_t rep;
        memset(&rep, 0, sizeof(rep));

        if (sys_unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET) == 0) {
            char map_buf[48];
            (void)write_proc_file("/proc/self/setgroups", "deny\n");
            fmt_uid_map(uid, map_buf);
            (void)write_proc_file("/proc/self/uid_map", map_buf);
            fmt_uid_map((uid_t)gid, map_buf);
            (void)write_proc_file("/proc/self/gid_map", map_buf);
            (void)sys_mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL);

            if (sys_mount("tmpfs", mnt_probe_dir, "tmpfs", 0, "size=64k") == 0) {
                rep.pre_mount_ok = 1;
                (void)sys_umount2(mnt_probe_dir, MNT_DETACH);
            }
        }

        int pre_s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (pre_s >= 0) {
            rep.pre_inet_sock_ok = 1;
            close(pre_s);
        }

        cells_seccomp_policy_t pol = {
            .net_mode       = CELLS_NET_NONE,
            .post_pivot     = true,
            .block_io_uring = true,
        };
        int n_insns = 0;
        if (cells_seccomp_install(&pol, &n_insns) < 0) {
            rep.failed_line = __LINE__;
            rep.failed_errno = errno;
            goto done;
        }
        rep.insn_count = n_insns;

        EXPECT_ERRNO(syscall((long)CELLS_NR_kexec_load, 0UL, 0UL, 0UL, 0UL), EPERM);
        EXPECT_ERRNO(syscall((long)CELLS_NR_bpf, 0, NULL, 0U), EPERM);
        EXPECT_ERRNO(syscall((long)CELLS_NR_userfaultfd, 0), EPERM);
        EXPECT_ERRNO(syscall((long)CELLS_NR_perf_event_open, NULL, 0, -1, -1, 0UL), EPERM);
        EXPECT_ERRNO(syscall((long)CELLS_NR_ptrace, 0L, 0, NULL, NULL), EPERM);
        EXPECT_ERRNO(syscall((long)CELLS_NR_open_by_handle_at, -1, NULL, 0), EPERM);
        EXPECT_ERRNO(syscall((long)CELLS_NR_keyctl, 0, 0UL, 0UL, 0UL, 0UL), EPERM);

        EXPECT_ERRNO(sys_mount("tmpfs", mnt_probe_dir, "tmpfs", 0, "size=64k"), EPERM);
        EXPECT_ERRNO(sys_umount2(mnt_probe_dir, MNT_DETACH), EPERM);
        EXPECT_ERRNO(syscall((long)CELLS_NR_pivot_root, ".", "."), EPERM);
        EXPECT_ERRNO(sys_unshare(CLONE_NEWNS), EPERM);
        EXPECT_ERRNO(syscall((long)CELLS_NR_open_tree, -1, "/", 0U), EPERM);

        EXPECT_ERRNO(socket(AF_INET, SOCK_RAW, IPPROTO_ICMP), EPERM);
        EXPECT_ERRNO(socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW), EPERM);
        EXPECT_ERRNO(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), EPERM);
        EXPECT_ERRNO(socket(AF_INET, SOCK_DGRAM, 0), EPERM);
        EXPECT_ERRNO(socket(AF_INET6, SOCK_STREAM, 0), EPERM);
        EXPECT_ERRNO(socket(17 /* AF_PACKET */, SOCK_RAW, 0), EPERM);
        EXPECT_ERRNO(socket(AF_UNIX, SOCK_RAW, 0), EPERM);

        EXPECT_ERRNO(syscall((long)CELLS_NR_io_uring_setup, 1U, NULL), ENOSYS);

        int ufd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        EXPECT_OK(ufd);
        if (ufd >= 0) close(ufd);
        EXPECT_OK(getpid());
        struct timespec ts;
        EXPECT_OK(clock_gettime(CLOCK_MONOTONIC, &ts));

    done:
        (void)write(pipefd[1], &rep, sizeof(rep));
        close(pipefd[1]);
        _exit((rep.failed_line == 0) ? 0 : 1);
    }

    close(pipefd[1]);
    child_verify_report_t rep;
    memset(&rep, 0, sizeof(rep));
    ssize_t nr = read(pipefd[0], &rep, sizeof(rep));
    close(pipefd[0]);
    int status = 0;
    waitpid(pid, &status, 0);

    if (nr != (ssize_t)sizeof(rep) || !WIFEXITED(status) || WEXITSTATUS(status) != 0 || rep.failed_line != 0) {
        printf("SECCOMP_VERIFY_FAIL line=%d errno=%d status=%d\n", rep.failed_line, rep.failed_errno, status);
        return 1;
    }
    printf("SECCOMP_VERIFY_NONE_OK insns=%d (%zu B) pre_mount_ok=%d pre_inet_ok=%d blocked=%d/%d allowed=%d/%d\n",
           rep.insn_count, (size_t)rep.insn_count * sizeof(cells_sock_filter_t),
           rep.pre_mount_ok, rep.pre_inet_sock_ok,
           rep.blocked_passed, rep.blocked_tested,
           rep.allowed_passed, rep.allowed_tested);
    return 0;
}

static int verify_policy_host_in_child(void) {
    pid_t pid = fork();
    if (pid < 0) return 1;
    if (pid == 0) {
        cells_seccomp_policy_t pol = {
            .net_mode       = CELLS_NET_HOST,
            .post_pivot     = true,
            .block_io_uring = true,
        };
        if (cells_seccomp_install(&pol, NULL) < 0) _exit(2);

        errno = 0;
        if (socket(AF_INET, SOCK_RAW, IPPROTO_ICMP) != -1 || errno != EPERM) _exit(3);

        int tfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (tfd < 0) _exit(4);
        close(tfd);
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("SECCOMP_VERIFY_HOST_FAIL status=%d\n", status);
        return 1;
    }
    printf("SECCOMP_VERIFY_HOST_OK tcp_inet=ALLOWED raw_inet=EPERM\n");
    return 0;
}

static uint64_t g_install_lat[64];

int main(int argc, char **argv) {
    bool dump_hex = (argc >= 2 && strcmp(argv[1], "--dump-hex") == 0);
    if (dump_hex) {
        cells_seccomp_policy_t pol = {
            .net_mode       = CELLS_NET_NONE,
            .post_pivot     = true,
            .block_io_uring = true,
        };
        cells_sock_filter_t insns[CELLS_BPF_MAX_INSNS];
        int n = cells_seccomp_build(&pol, insns);
        if (n < 0) return 1;
        for (int i = 0; i < n; ++i) {
            printf("%04x:%02x:%02x:%08x\n", insns[i].code, insns[i].jt, insns[i].jf, insns[i].k);
        }
        return 0;
    }

    char tmp_template[] = "/tmp/cells_seccomp_mnt.XXXXXX";
    int mk_ok = 0;
    uint64_t tag = (now_ns() ^ ((uint64_t)getpid() << 16)) & 0xFFFFFFULL;
    static const char hex[16] = {'0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'};
    for (int i = 0; i < 6; ++i) {
        tmp_template[23 + i] = hex[(tag >> (4 * i)) & 0xFU];
    }
    if (mkdir(tmp_template, 0700) == 0) mk_ok = 1;

    int rc = verify_policy_none_in_child(tmp_template);
    if (mk_ok) rmdir(tmp_template);
    if (rc != 0) return 1;
    if (verify_policy_host_in_child() != 0) return 1;

    cells_seccomp_policy_t pol = {
        .net_mode       = CELLS_NET_NONE,
        .post_pivot     = true,
        .block_io_uring = true,
    };
    const uint32_t trials = 32;
    for (uint32_t t = 0; t < trials; ++t) {
        int pfd[2];
        if (pipe2(pfd, O_CLOEXEC) < 0) return 1;
        pid_t pid = fork();
        if (pid < 0) return 1;
        if (pid == 0) {
            close(pfd[0]);
            cells_sock_filter_t local_insns[CELLS_BPF_MAX_INSNS];
            int n = cells_seccomp_build(&pol, local_insns);
            cells_sock_fprog_t prog = { .len = (uint16_t)n, .filter = local_insns };
            uint64_t ti0 = now_ns();
            (void)prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL);
            long sr = syscall((long)CELLS_NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog);
            uint64_t ti1 = now_ns();
            if (sr < 0) _exit(2);
            uint64_t dt = ti1 - ti0;
            (void)write(pfd[1], &dt, sizeof(dt));
            close(pfd[1]);
            _exit(0);
        }
        close(pfd[1]);
        uint64_t dt = 0;
        (void)read(pfd[0], &dt, sizeof(dt));
        close(pfd[0]);
        int st = 0;
        waitpid(pid, &st, 0);
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) return 1;
        g_install_lat[t] = dt;
    }
    sort_u64(g_install_lat, trials);
    printf("BENCH_CELLS_SECCOMP install_p50_us=%.2f\n", (double)g_install_lat[trials / 2] / 1000.0);
    return 0;
}
