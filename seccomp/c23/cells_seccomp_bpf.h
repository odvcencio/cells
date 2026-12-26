// Zero-Allocation C23 Classic/cBPF seccomp(SECCOMP_SET_MODE_FILTER) Capability Filter Builder.
// Matches github.com/odvcencio/cells (TierHardened, NetworkPolicy.Mode) to enforce
// kernel syscall filtering on linux-ns.
// Zero heap allocations (verified by ftlc --facts).
#ifndef CELLS_SECCOMP_BPF_H_
#define CELLS_SECCOMP_BPF_H_

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

// Exact Linux UAPI cBPF & seccomp ABI definitions (arch/x86/entry/syscalls/syscall_64.tbl
// and include/uapi/linux/{bpf_common.h,filter.h,seccomp.h,audit.h}), verified by C23 static_assert.
typedef struct {
    uint16_t code;
    uint8_t  jt;
    uint8_t  jf;
    uint32_t k;
} cells_sock_filter_t;
static_assert(sizeof(cells_sock_filter_t) == 8, "Linux UAPI sock_filter must be 8 bytes");

typedef struct {
    uint16_t             len;
    cells_sock_filter_t *filter;
} cells_sock_fprog_t;
static_assert(sizeof(cells_sock_fprog_t) == 16, "Linux x86-64 sock_fprog must be 16 bytes");

typedef struct {
    int32_t  nr;
    uint32_t arch;
    uint64_t instruction_pointer;
    uint64_t args[6];
} cells_seccomp_data_t;
static_assert(sizeof(cells_seccomp_data_t) == 64, "Linux UAPI seccomp_data must be 64 bytes");
static_assert(offsetof(cells_seccomp_data_t, nr) == 0, "seccomp_data.nr offset");
static_assert(offsetof(cells_seccomp_data_t, arch) == 4, "seccomp_data.arch offset");
static_assert(offsetof(cells_seccomp_data_t, args[0]) == 16, "seccomp_data.args[0] offset");
static_assert(offsetof(cells_seccomp_data_t, args[1]) == 24, "seccomp_data.args[1] offset");

#ifndef BPF_LD
#define BPF_LD   0x00U
#define BPF_ALU  0x04U
#define BPF_JMP  0x05U
#define BPF_RET  0x06U
#define BPF_W    0x00U
#define BPF_ABS  0x20U
#define BPF_AND  0x50U
#define BPF_JEQ  0x10U
#define BPF_JGE  0x30U
#define BPF_K    0x00U
#endif

#ifndef AUDIT_ARCH_X86_64
#define AUDIT_ARCH_X86_64 0xC000003EU
#endif

#ifndef SECCOMP_SET_MODE_FILTER
#define SECCOMP_SET_MODE_FILTER 1UL
#endif
#ifndef SECCOMP_FILTER_FLAG_TSYNC
#define SECCOMP_FILTER_FLAG_TSYNC (1UL << 0)
#endif
#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
#ifndef SECCOMP_RET_ERRNO
#define SECCOMP_RET_ERRNO 0x00050000U
#endif
#ifndef SECCOMP_RET_ALLOW
#define SECCOMP_RET_ALLOW 0x7FFF0000U
#endif
#ifndef SECCOMP_RET_DATA
#define SECCOMP_RET_DATA  0x0000FFFFU
#endif
#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS 38
#endif
#ifndef __X32_SYSCALL_BIT
#define __X32_SYSCALL_BIT 0x40000000U
#endif

// Linux x86-64 syscall numbers (arch/x86/entry/syscalls/syscall_64.tbl)
#define CELLS_NR_socket             41U
#define CELLS_NR_ptrace            101U
#define CELLS_NR_pivot_root        155U
#define CELLS_NR_chroot            161U
#define CELLS_NR_acct              163U
#define CELLS_NR_mount             165U
#define CELLS_NR_umount2           166U
#define CELLS_NR_swapon            167U
#define CELLS_NR_swapoff           168U
#define CELLS_NR_reboot            169U
#define CELLS_NR_iopl              172U
#define CELLS_NR_ioperm            173U
#define CELLS_NR_init_module       175U
#define CELLS_NR_delete_module     176U
#define CELLS_NR_kexec_load        246U
#define CELLS_NR_add_key           248U
#define CELLS_NR_request_key       249U
#define CELLS_NR_keyctl            250U
#define CELLS_NR_unshare           272U
#define CELLS_NR_perf_event_open   298U
#define CELLS_NR_open_by_handle_at 304U
#define CELLS_NR_setns             308U
#define CELLS_NR_process_vm_readv  310U
#define CELLS_NR_process_vm_writev 311U
#define CELLS_NR_finit_module      313U
#define CELLS_NR_seccomp           317U
#define CELLS_NR_kexec_file_load   320U
#define CELLS_NR_bpf               321U
#define CELLS_NR_userfaultfd       323U
#define CELLS_NR_io_uring_setup    425U
#define CELLS_NR_io_uring_enter    426U
#define CELLS_NR_io_uring_register 427U
#define CELLS_NR_open_tree         428U
#define CELLS_NR_move_mount        429U
#define CELLS_NR_fsopen            430U
#define CELLS_NR_fsconfig          431U
#define CELLS_NR_fsmount           432U
#define CELLS_NR_fspick            433U
#define CELLS_NR_mount_setattr     442U

#define CELLS_BPF_MAX_INSNS 128U

typedef enum : uint8_t {
    CELLS_NET_NONE    = 0, // network="none": deny AF_INET/INET6/PACKET/NETLINK & all SOCK_RAW; allow AF_UNIX stream/dgram
    CELLS_NET_GATEWAY = 1, // network="gateway": AF_UNIX EgressGateway only; deny direct AF_INET/INET6/PACKET & SOCK_RAW
    CELLS_NET_HOST    = 2, // network="host": allow AF_INET/INET6 stream/dgram; still deny SOCK_RAW & AF_PACKET
} cells_net_mode_t;

typedef struct {
    cells_net_mode_t net_mode;
    bool             post_pivot;     // block mount/umount2/pivot_root/open_tree/move_mount/fsopen/unshare/setns
    bool             block_io_uring; // block io_uring_* with ENOSYS (eliminates kernel io_uring CVE surface)
} cells_seccomp_policy_t;

typedef enum : uint8_t {
    CELLS_LBL_NEXT        = 0,
    CELLS_LBL_ALLOW       = 1,
    CELLS_LBL_DENY_EPERM  = 2,
    CELLS_LBL_DENY_ENOSYS = 3,
    CELLS_LBL_KILL_ARCH   = 4,
    CELLS_LBL_CHECK_SOCK  = 5,
    CELLS_LBL_COUNT       = 6,
} cells_bpf_label_t;

typedef struct {
    uint16_t          code;
    cells_bpf_label_t jt_lbl;
    cells_bpf_label_t jf_lbl;
    uint32_t          k;
    bool              is_jmp;
} cells_bpf_ir_t;

static inline bool cells_bpf_emit_stmt(cells_bpf_ir_t *ir, uint32_t *n, uint16_t code, uint32_t k) {
    if (*n >= CELLS_BPF_MAX_INSNS) return false;
    ir[*n] = (cells_bpf_ir_t){
        .code = code, .jt_lbl = CELLS_LBL_NEXT, .jf_lbl = CELLS_LBL_NEXT, .k = k, .is_jmp = false
    };
    (*n)++;
    return true;
}

static inline bool cells_bpf_emit_jmp(cells_bpf_ir_t *ir, uint32_t *n, uint16_t code, uint32_t k,
                                      cells_bpf_label_t jt, cells_bpf_label_t jf) {
    if (*n >= CELLS_BPF_MAX_INSNS) return false;
    ir[*n] = (cells_bpf_ir_t){
        .code = code, .jt_lbl = jt, .jf_lbl = jf, .k = k, .is_jmp = true
    };
    (*n)++;
    return true;
}

// Builds a complete, verified cBPF seccomp filter in `out_insns` with 0 heap allocations.
// Returns number of instructions (>0) on success, or -errno on error.
static inline int cells_seccomp_build(const cells_seccomp_policy_t *pol,
                                      cells_sock_filter_t out_insns[CELLS_BPF_MAX_INSNS]) {
    cells_bpf_ir_t ir[CELLS_BPF_MAX_INSNS];
    uint32_t n = 0;
    uint32_t label_pc[CELLS_LBL_COUNT] = {0};

    const uint32_t off_nr   = (uint32_t)offsetof(cells_seccomp_data_t, nr);
    const uint32_t off_arch = (uint32_t)offsetof(cells_seccomp_data_t, arch);
    const uint32_t off_arg0 = (uint32_t)offsetof(cells_seccomp_data_t, args[0]);
    const uint32_t off_arg1 = (uint32_t)offsetof(cells_seccomp_data_t, args[1]);

    // 1. Validate AUDIT_ARCH_X86_64 (defeats int 0x80 IA32 syscall number aliasing).
    if (!cells_bpf_emit_stmt(ir, &n, BPF_LD | BPF_W | BPF_ABS, off_arch)) return -E2BIG;
    if (!cells_bpf_emit_jmp(ir, &n, BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64,
                            CELLS_LBL_NEXT, CELLS_LBL_KILL_ARCH)) return -E2BIG;

    // 2. Load syscall number and reject x32 ABI bit (>= 0x40000000).
    if (!cells_bpf_emit_stmt(ir, &n, BPF_LD | BPF_W | BPF_ABS, off_nr)) return -E2BIG;
    if (!cells_bpf_emit_jmp(ir, &n, BPF_JMP | BPF_JGE | BPF_K, __X32_SYSCALL_BIT,
                            CELLS_LBL_DENY_EPERM, CELLS_LBL_NEXT)) return -E2BIG;

    // 3. Route SYS_socket to argument capability inspector.
    if (!cells_bpf_emit_jmp(ir, &n, BPF_JMP | BPF_JEQ | BPF_K, CELLS_NR_socket,
                            CELLS_LBL_CHECK_SOCK, CELLS_LBL_NEXT)) return -E2BIG;

    // 4. Always-blocked TierHardened kernel attack-surface & escape syscalls -> EPERM.
    static const uint32_t k_always_deny[] = {
        CELLS_NR_kexec_load,
        CELLS_NR_kexec_file_load,
        CELLS_NR_bpf,
        CELLS_NR_userfaultfd,
        CELLS_NR_perf_event_open,
        CELLS_NR_ptrace,
        CELLS_NR_process_vm_readv,
        CELLS_NR_process_vm_writev,
        CELLS_NR_init_module,
        CELLS_NR_finit_module,
        CELLS_NR_delete_module,
        CELLS_NR_open_by_handle_at,
        CELLS_NR_add_key,
        CELLS_NR_request_key,
        CELLS_NR_keyctl,
        CELLS_NR_acct,
        CELLS_NR_swapon,
        CELLS_NR_swapoff,
        CELLS_NR_reboot,
        CELLS_NR_iopl,
        CELLS_NR_ioperm,
    };
    for (size_t i = 0; i < sizeof(k_always_deny) / sizeof(k_always_deny[0]); ++i) {
        if (!cells_bpf_emit_jmp(ir, &n, BPF_JMP | BPF_JEQ | BPF_K, k_always_deny[i],
                                CELLS_LBL_DENY_EPERM, CELLS_LBL_NEXT)) return -E2BIG;
    }

    // 5. Post-pivot mount/namespace seal -> EPERM.
    if (pol->post_pivot) {
        static const uint32_t k_post_pivot_deny[] = {
            CELLS_NR_mount,
            CELLS_NR_umount2,
            CELLS_NR_pivot_root,
            CELLS_NR_chroot,
            CELLS_NR_unshare,
            CELLS_NR_setns,
            CELLS_NR_open_tree,
            CELLS_NR_move_mount,
            CELLS_NR_fsopen,
            CELLS_NR_fsconfig,
            CELLS_NR_fsmount,
            CELLS_NR_fspick,
            CELLS_NR_mount_setattr,
        };
        for (size_t i = 0; i < sizeof(k_post_pivot_deny) / sizeof(k_post_pivot_deny[0]); ++i) {
            if (!cells_bpf_emit_jmp(ir, &n, BPF_JMP | BPF_JEQ | BPF_K, k_post_pivot_deny[i],
                                    CELLS_LBL_DENY_EPERM, CELLS_LBL_NEXT)) return -E2BIG;
        }
    }

    // 6. Optional io_uring disablement -> ENOSYS (graceful epoll fallback).
    if (pol->block_io_uring) {
        static const uint32_t k_uring[] = {
            CELLS_NR_io_uring_setup, CELLS_NR_io_uring_enter, CELLS_NR_io_uring_register
        };
        for (size_t i = 0; i < 3; ++i) {
            if (!cells_bpf_emit_jmp(ir, &n, BPF_JMP | BPF_JEQ | BPF_K, k_uring[i],
                                    CELLS_LBL_DENY_ENOSYS, CELLS_LBL_NEXT)) return -E2BIG;
        }
    }

    // Default path for non-blocked syscalls: ALLOW.
    label_pc[CELLS_LBL_ALLOW] = n;
    if (!cells_bpf_emit_stmt(ir, &n, BPF_RET | BPF_K, SECCOMP_RET_ALLOW)) return -E2BIG;

    // 7. SYS_socket(domain, type, protocol) capability block.
    label_pc[CELLS_LBL_CHECK_SOCK] = n;
    // Always block SOCK_RAW (masking off SOCK_CLOEXEC / SOCK_NONBLOCK in args[1]).
    if (!cells_bpf_emit_stmt(ir, &n, BPF_LD | BPF_W | BPF_ABS, off_arg1)) return -E2BIG;
    if (!cells_bpf_emit_stmt(ir, &n, BPF_ALU | BPF_AND | BPF_K, 0x0FU)) return -E2BIG;
    if (!cells_bpf_emit_jmp(ir, &n, BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SOCK_RAW,
                            CELLS_LBL_DENY_EPERM, CELLS_LBL_NEXT)) return -E2BIG;

    // Inspect socket domain (args[0]).
    if (!cells_bpf_emit_stmt(ir, &n, BPF_LD | BPF_W | BPF_ABS, off_arg0)) return -E2BIG;
    if (pol->net_mode == CELLS_NET_NONE || pol->net_mode == CELLS_NET_GATEWAY) {
        // Only AF_UNIX (Plan 9 capability socket / EgressGateway Unix socket) permitted;
        // AF_INET, AF_INET6, AF_PACKET, AF_NETLINK, AF_VSOCK, AF_XDP all denied with EPERM!
        if (!cells_bpf_emit_jmp(ir, &n, BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)AF_UNIX,
                                CELLS_LBL_NEXT, CELLS_LBL_DENY_EPERM)) return -E2BIG;
    } else {
        // CELLS_NET_HOST: block AF_PACKET (17), AF_ALG (38), AF_XDP (44)
        if (!cells_bpf_emit_jmp(ir, &n, BPF_JMP | BPF_JEQ | BPF_K, 17U,
                                CELLS_LBL_DENY_EPERM, CELLS_LBL_NEXT)) return -E2BIG;
        if (!cells_bpf_emit_jmp(ir, &n, BPF_JMP | BPF_JEQ | BPF_K, 38U,
                                CELLS_LBL_DENY_EPERM, CELLS_LBL_NEXT)) return -E2BIG;
        if (!cells_bpf_emit_jmp(ir, &n, BPF_JMP | BPF_JEQ | BPF_K, 44U,
                                CELLS_LBL_DENY_EPERM, CELLS_LBL_NEXT)) return -E2BIG;
    }
    if (!cells_bpf_emit_stmt(ir, &n, BPF_RET | BPF_K, SECCOMP_RET_ALLOW)) return -E2BIG;

    // Terminal verdict blocks (all targets strictly forward from every jump).
    label_pc[CELLS_LBL_DENY_EPERM] = n;
    if (!cells_bpf_emit_stmt(ir, &n, BPF_RET | BPF_K,
                             SECCOMP_RET_ERRNO | ((uint32_t)EPERM & SECCOMP_RET_DATA))) return -E2BIG;

    label_pc[CELLS_LBL_DENY_ENOSYS] = n;
    if (!cells_bpf_emit_stmt(ir, &n, BPF_RET | BPF_K,
                             SECCOMP_RET_ERRNO | ((uint32_t)ENOSYS & SECCOMP_RET_DATA))) return -E2BIG;

    label_pc[CELLS_LBL_KILL_ARCH] = n;
    if (!cells_bpf_emit_stmt(ir, &n, BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)) return -E2BIG;

    // Pass 2: resolve strictly-forward relative 8-bit jump displacements.
    for (uint32_t pc = 0; pc < n; ++pc) {
        uint8_t jt = 0;
        uint8_t jf = 0;
        if (ir[pc].is_jmp) {
            if (ir[pc].jt_lbl != CELLS_LBL_NEXT) {
                uint32_t target = label_pc[ir[pc].jt_lbl];
                if (target < pc + 1U || (target - (pc + 1U)) > 255U) return -ERANGE;
                jt = (uint8_t)(target - (pc + 1U));
            }
            if (ir[pc].jf_lbl != CELLS_LBL_NEXT) {
                uint32_t target = label_pc[ir[pc].jf_lbl];
                if (target < pc + 1U || (target - (pc + 1U)) > 255U) return -ERANGE;
                jf = (uint8_t)(target - (pc + 1U));
            }
        }
        out_insns[pc] = (cells_sock_filter_t){
            .code = ir[pc].code,
            .jt   = jt,
            .jf   = jf,
            .k    = ir[pc].k,
        };
    }

    return (int)n;
}

// Installs the built seccomp-BPF filter into the calling kernel task (0 heap allocations).
static inline int cells_seccomp_install(const cells_seccomp_policy_t *pol, int *out_insn_count) {
    cells_sock_filter_t insns[CELLS_BPF_MAX_INSNS];
    int n = cells_seccomp_build(pol, insns);
    if (n < 0) return n;
    if (out_insn_count) *out_insn_count = n;

    if (prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) < 0) {
        return -errno;
    }

    cells_sock_fprog_t prog = {
        .len    = (uint16_t)n,
        .filter = insns,
    };
    long rc = syscall((long)CELLS_NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog);
    if (rc < 0) {
        rc = syscall((long)CELLS_NR_seccomp, SECCOMP_SET_MODE_FILTER, 0UL, &prog);
        if (rc < 0) return -errno;
    }
    return 0;
}

#endif // CELLS_SECCOMP_BPF_H_
