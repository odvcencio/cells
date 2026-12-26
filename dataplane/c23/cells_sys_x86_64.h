#ifndef CELLS_SYS_X86_64_H
#define CELLS_SYS_X86_64_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Pure C23 x86-64 Linux syscall & UAPI layer for the Cells speed-of-light
 * data plane. Zero libc heap/stdio calls on the post-clone child init path.
 */

static inline long sys0(long nr) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr) : "rcx", "r11", "memory");
    return ret;
}

static inline long sys1(long nr, long a1) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1) : "rcx", "r11", "memory");
    return ret;
}

static inline long sys2(long nr, long a1, long a2) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2) : "rcx", "r11", "memory");
    return ret;
}

static inline long sys3(long nr, long a1, long a2, long a3) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return ret;
}

static inline long sys4(long nr, long a1, long a2, long a3, long a4) {
    long ret;
    register long r10 __asm__("r10") = a4;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10)
                     : "rcx", "r11", "memory");
    return ret;
}

static inline long sys5(long nr, long a1, long a2, long a3, long a4, long a5) {
    long ret;
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8)
                     : "rcx", "r11", "memory");
    return ret;
}

static inline long sys6(long nr, long a1, long a2, long a3, long a4, long a5, long a6) {
    long ret;
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    register long r9 __asm__("r9") = a6;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

enum : long {
    NR_read                     = 0,
    NR_write                    = 1,
    NR_close                    = 3,
    NR_fstat                    = 5,
    NR_poll                     = 7,
    NR_lseek                    = 8,
    NR_mmap                     = 9,
    NR_munmap                   = 11,
    NR_rt_sigprocmask           = 14,
    NR_ioctl                    = 16,
    NR_writev                   = 20,
    NR_dup2                     = 33,
    NR_getpid                   = 39,
    NR_socket                   = 41,
    NR_connect                  = 42,
    NR_accept                   = 43,
    NR_sendto                   = 44,
    NR_recvfrom                 = 45,
    NR_sendmsg                  = 46,
    NR_recvmsg                  = 47,
    NR_shutdown                 = 48,
    NR_bind                     = 49,
    NR_listen                   = 50,
    NR_socketpair               = 53,
    NR_clone                    = 56,
    NR_fork                     = 57,
    NR_vfork                    = 58,
    NR_execve                   = 59,
    NR_exit                     = 60,
    NR_wait4                    = 61,
    NR_kill                     = 62,
    NR_fcntl                    = 72,
    NR_chdir                    = 80,
    NR_mkdir                    = 83,
    NR_rmdir                    = 84,
    NR_unlink                   = 87,
    NR_readlink                 = 89,
    NR_chmod                    = 90,
    NR_getuid                   = 102,
    NR_getgid                   = 104,
    NR_geteuid                  = 107,
    NR_getppid                  = 110,
    NR_pivot_root               = 155,
    NR_prctl                    = 157,
    NR_setrlimit                = 160,
    NR_mount                    = 165,
    NR_umount2                  = 166,
    NR_sethostname              = 170,
    NR_gettid                   = 186,
    NR_getdents64               = 217,
    NR_clock_gettime            = 228,
    NR_exit_group               = 231,
    NR_openat                   = 257,
    NR_mkdirat                  = 258,
    NR_newfstatat               = 262,
    NR_unlinkat                 = 263,
    NR_readlinkat               = 267,
    NR_fchmodat                 = 268,
    NR_accept4                  = 288,
    NR_signalfd4                = 289,
    NR_pipe2                    = 293,
    NR_landlock_create_ruleset  = 444,
    NR_landlock_add_rule        = 445,
    NR_landlock_restrict_self   = 446,
};

enum : int {
    K_ENOENT    = 2,
    K_EINTR     = 4,
    K_EIO       = 5,
    K_ENXIO     = 6,
    K_EBADF     = 9,
    K_ECHILD    = 10,
    K_EAGAIN    = 11,
    K_ENOMEM    = 12,
    K_EACCES    = 13,
    K_EEXIST    = 17,
    K_ENOTDIR   = 20,
    K_EISDIR    = 21,
    K_EINVAL    = 22,
    K_ENOSPC    = 28,
    K_EROFS     = 30,
    K_EPIPE     = 32,
    K_ENOSYS    = 38,
    K_ELOOP     = 40,
    K_ENODATA   = 61,

    K_AT_FDCWD            = -100,
    K_AT_SYMLINK_NOFOLLOW = 0x100,
    K_AT_REMOVEDIR        = 0x200,

    K_O_RDONLY    = 0,
    K_O_WRONLY    = 1,
    K_O_RDWR      = 2,
    K_O_CREAT     = 0x40,
    K_O_EXCL      = 0x80,
    K_O_TRUNC     = 0x200,
    K_O_NONBLOCK  = 0x800,
    K_O_DIRECTORY = 0x10000,
    K_O_NOFOLLOW  = 0x20000,
    K_O_CLOEXEC   = 0x80000,

    K_SIGKILL = 9,
    K_SIGTERM = 15,
    K_SIGCHLD = 17,

    K_PR_SET_PDEATHSIG    = 1,
    K_PR_SET_NO_NEW_PRIVS = 38,

    K_AF_UNIX  = 1,
    K_AF_INET  = 2,
    K_AF_VSOCK = 40,

    K_SOCK_STREAM    = 1,
    K_SOCK_DGRAM     = 2,
    K_SOCK_SEQPACKET = 5,
    K_SOCK_NONBLOCK  = 0x800,
    K_SOCK_CLOEXEC   = 0x80000,

    K_MSG_DONTWAIT = 0x40,
    K_MSG_NOSIGNAL = 0x4000,

    K_WNOHANG = 1,

    K_POLLIN  = 0x0001,
    K_POLLERR = 0x0008,
    K_POLLHUP = 0x0010,

    K_CLOCK_MONOTONIC = 1,

    K_PROT_READ  = 1,
    K_PROT_WRITE = 2,
    K_MAP_SHARED = 1,
    K_MAP_PRIVATE = 2,
    K_MAP_ANONYMOUS = 0x20,

    K_RLIMIT_CPU   = 0,
    K_RLIMIT_NPROC = 6,
    K_RLIMIT_AS    = 9,
};

enum : unsigned long {
    K_CLONE_NEWNS   = 0x00020000UL,
    K_CLONE_NEWUTS  = 0x04000000UL,
    K_CLONE_NEWIPC  = 0x08000000UL,
    K_CLONE_NEWUSER = 0x10000000UL,
    K_CLONE_NEWPID  = 0x20000000UL,
    K_CLONE_NEWNET  = 0x40000000UL,

    K_MS_RDONLY  = 1UL,
    K_MS_NOSUID  = 2UL,
    K_MS_NODEV   = 4UL,
    K_MS_NOEXEC  = 8UL,
    K_MS_REMOUNT = 32UL,
    K_MS_BIND    = 4096UL,
    K_MS_REC     = 16384UL,
    K_MS_PRIVATE = (1UL << 18),
    K_MNT_DETACH = 2UL,

    K_SIOCGIFFLAGS = 0x8913UL,
    K_SIOCSIFFLAGS = 0x8914UL,
    K_IFF_UP       = 0x1UL,
    K_IFF_RUNNING  = 0x40UL,
};

enum : uint32_t {
    K_S_IFMT  = 0170000U,
    K_S_IFDIR = 0040000U,
    K_S_IFREG = 0100000U,
    K_S_IFLNK = 0120000U,
};

/* Landlock ABI v1-v7 filesystem access rights (matching landlock_linux.go) */
enum : uint64_t {
    LL_RULE_PATH_BENEATH        = 1ULL,
    LL_CREATE_RULESET_VERSION   = 1ULL << 0,

    LL_FS_EXECUTE     = 1ULL << 0,
    LL_FS_WRITE_FILE  = 1ULL << 1,
    LL_FS_READ_FILE   = 1ULL << 2,
    LL_FS_READ_DIR    = 1ULL << 3,
    LL_FS_REMOVE_DIR  = 1ULL << 4,
    LL_FS_REMOVE_FILE = 1ULL << 5,
    LL_FS_MAKE_CHAR   = 1ULL << 6,
    LL_FS_MAKE_DIR    = 1ULL << 7,
    LL_FS_MAKE_REG    = 1ULL << 8,
    LL_FS_MAKE_SOCK   = 1ULL << 9,
    LL_FS_MAKE_FIFO   = 1ULL << 10,
    LL_FS_MAKE_BLOCK  = 1ULL << 11,
    LL_FS_MAKE_SYM    = 1ULL << 12,
    LL_FS_REFER       = 1ULL << 13,
    LL_FS_TRUNCATE    = 1ULL << 14,
    LL_FS_IOCTL_DEV   = 1ULL << 15,

    LL_ALL_ABI_V1     = 0x1FFFULL,
};

struct linux_timespec {
    [[maybe_unused]] int64_t tv_sec;
    [[maybe_unused]] int64_t tv_nsec;
};

struct linux_timeval {
    [[maybe_unused]] int64_t tv_sec;
    [[maybe_unused]] int64_t tv_usec;
};

struct linux_stat {
    [[maybe_unused]] uint64_t st_dev;
    [[maybe_unused]] uint64_t st_ino;
    [[maybe_unused]] uint64_t st_nlink;
    [[maybe_unused]] uint32_t st_mode;
    [[maybe_unused]] uint32_t st_uid;
    [[maybe_unused]] uint32_t st_gid;
    [[maybe_unused]] uint32_t __pad0;
    [[maybe_unused]] uint64_t st_rdev;
    [[maybe_unused]] int64_t  st_size;
    [[maybe_unused]] int64_t  st_blksize;
    [[maybe_unused]] int64_t  st_blocks;
    [[maybe_unused]] uint64_t st_atime;
    [[maybe_unused]] uint64_t st_atime_nsec;
    [[maybe_unused]] uint64_t st_mtime;
    [[maybe_unused]] uint64_t st_mtime_nsec;
    [[maybe_unused]] uint64_t st_ctime;
    [[maybe_unused]] uint64_t st_ctime_nsec;
    [[maybe_unused]] int64_t  __unused[3];
};
static_assert(sizeof(struct linux_stat) == 144, "x86-64 struct stat size");
static_assert(offsetof(struct linux_stat, st_mode) == 24, "x86-64 st_mode offset");
static_assert(offsetof(struct linux_stat, st_size) == 48, "x86-64 st_size offset");

struct linux_rusage {
    [[maybe_unused]] struct linux_timeval ru_utime;
    [[maybe_unused]] struct linux_timeval ru_stime;
    [[maybe_unused]] int64_t ru_maxrss;
    [[maybe_unused]] int64_t ru_ixrss;
    [[maybe_unused]] int64_t ru_idrss;
    [[maybe_unused]] int64_t ru_isrss;
    [[maybe_unused]] int64_t ru_minflt;
    [[maybe_unused]] int64_t ru_majflt;
    [[maybe_unused]] int64_t ru_nswap;
    [[maybe_unused]] int64_t ru_inblock;
    [[maybe_unused]] int64_t ru_oublock;
    [[maybe_unused]] int64_t ru_msgsnd;
    [[maybe_unused]] int64_t ru_msgrcv;
    [[maybe_unused]] int64_t ru_nsignals;
    [[maybe_unused]] int64_t ru_nvcsw;
    [[maybe_unused]] int64_t ru_nivcsw;
};
static_assert(sizeof(struct linux_rusage) == 144, "x86-64 struct rusage size");
static_assert(offsetof(struct linux_rusage, ru_maxrss) == 32, "x86-64 ru_maxrss offset");

struct linux_rlimit {
    [[maybe_unused]] uint64_t rlim_cur;
    [[maybe_unused]] uint64_t rlim_max;
};

struct linux_ifreq {
    [[maybe_unused]] char     ifr_name[16];
    [[maybe_unused]] uint16_t ifr_flags;
    [[maybe_unused]] uint8_t  ifr_pad[22];
};
static_assert(sizeof(struct linux_ifreq) == 40, "x86-64 struct ifreq size");
static_assert(offsetof(struct linux_ifreq, ifr_flags) == 16, "x86-64 ifr_flags offset");

struct linux_pollfd {
    [[maybe_unused]] int32_t fd;
    [[maybe_unused]] int16_t events;
    [[maybe_unused]] int16_t revents;
};

struct linux_iovec {
    [[maybe_unused]] const void *iov_base;
    [[maybe_unused]] size_t      iov_len;
};

struct linux_sockaddr_un {
    [[maybe_unused]] uint16_t sun_family;
    [[maybe_unused]] char     sun_path[108];
};
static_assert(sizeof(struct linux_sockaddr_un) == 110, "x86-64 sockaddr_un size");

struct linux_sockaddr_vm {
    [[maybe_unused]] uint16_t svm_family;
    [[maybe_unused]] uint16_t svm_reserved1;
    [[maybe_unused]] uint32_t svm_port;
    [[maybe_unused]] uint32_t svm_cid;
    [[maybe_unused]] uint8_t  svm_zero[4];
};
static_assert(sizeof(struct linux_sockaddr_vm) == 16, "x86-64 sockaddr_vm size");

struct landlock_ruleset_attr {
    [[maybe_unused]] uint64_t handled_access_fs;
};

struct __attribute__((packed)) landlock_path_beneath_attr {
    [[maybe_unused]] uint64_t allowed_access;
    [[maybe_unused]] int32_t  parent_fd;
};
static_assert(sizeof(struct landlock_path_beneath_attr) == 12, "landlock_path_beneath_attr size");

/* Stack-only zero-allocation string & number helpers */
static inline size_t c_strlen(const char *s) {
    if (!s) return 0;
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static inline bool c_streq(const char *a, const char *b) {
    size_t i = 0;
    while (a[i] && b[i]) {
        if (a[i] != b[i]) return false;
        i++;
    }
    return a[i] == b[i];
}

static inline bool c_starts_with(const char *s, const char *prefix) {
    size_t i = 0;
    while (prefix[i]) {
        if (s[i] != prefix[i]) return false;
        i++;
    }
    return true;
}

static inline void c_memzero(void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) p[i] = 0;
}

static inline void c_memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
}

/* Appends src to dst[pos..cap-1]; returns new pos, or cap on truncation. */
static inline size_t buf_append(char *dst, size_t cap, size_t pos, const char *src) {
    if (pos >= cap) return cap;
    size_t i = 0;
    while (src[i]) {
        if (pos + 1 >= cap) {
            dst[pos] = '\0';
            return cap;
        }
        dst[pos++] = src[i++];
    }
    dst[pos] = '\0';
    return pos;
}

/* Escapes '\', ':', and ',' for Linux overlayfs mount option strings. */
static inline size_t buf_append_ovl_escaped(char *dst, size_t cap, size_t pos, const char *src) {
    if (pos >= cap) return cap;
    for (size_t i = 0; src[i]; i++) {
        char c = src[i];
        if (c == '\\' || c == ':' || c == ',') {
            if (pos + 2 >= cap) {
                dst[pos] = '\0';
                return cap;
            }
            dst[pos++] = '\\';
        } else if (pos + 1 >= cap) {
            dst[pos] = '\0';
            return cap;
        }
        dst[pos++] = c;
    }
    dst[pos] = '\0';
    return pos;
}

static inline size_t buf_append_u64(char *dst, size_t cap, size_t pos, uint64_t val) {
    char tmp[24];
    size_t n = 0;
    if (val == 0) {
        tmp[n++] = '0';
    } else {
        while (val > 0) {
            tmp[n++] = (char)('0' + (val % 10));
            val /= 10;
        }
    }
    if (pos + n + 1 > cap) return cap;
    while (n > 0) {
        dst[pos++] = tmp[--n];
    }
    dst[pos] = '\0';
    return pos;
}

static inline uint64_t monotonic_ns(void) {
    struct linux_timespec ts = {0, 0};
    sys2(NR_clock_gettime, K_CLOCK_MONOTONIC, (long)&ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline long write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        long n = sys3(NR_write, fd, (long)(p + off), (long)(len - off));
        if (n < 0) {
            if (n == -K_EINTR) continue;
            return n;
        }
        if (n == 0) return -K_EPIPE;
        off += (size_t)n;
    }
    return (long)off;
}

static inline long read_full(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        long n = sys3(NR_read, fd, (long)(p + off), (long)(len - off));
        if (n < 0) {
            if (n == -K_EINTR) continue;
            return n;
        }
        if (n == 0) break;
        off += (size_t)n;
    }
    return (long)off;
}

#endif /* CELLS_SYS_X86_64_H */
