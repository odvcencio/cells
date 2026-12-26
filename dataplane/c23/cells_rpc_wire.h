#ifndef CELLS_RPC_WIRE_H
#define CELLS_RPC_WIRE_H

#include "cells_sys_x86_64.h"

/*
 * CELLRPC1: Streaming binary AF_VSOCK / AF_UNIX / virtio-serial framing
 * replacing Go cells-guest-init's buffered JSON VMExecEnvelope/VMExecResult
 * and host-side 25 ms polling ticker.
 */

constexpr uint32_t CRPC_MAGIC   = 0x43505243U; /* "CRPC" LE */
constexpr uint8_t  CRPC_VERSION = 1;

enum : uint8_t {
    CRPC_HELLO_READY  = 1, /* Push-ready handshake sent by guest on init */
    CRPC_EXEC_REQ     = 2, /* Command execution envelope */
    CRPC_STDOUT_CHUNK = 3, /* Live streaming stdout chunk */
    CRPC_STDERR_CHUNK = 4, /* Live streaming stderr chunk */
    CRPC_EXEC_EXIT    = 5, /* Final wait4 exit code + duration + ru_maxrss */
};

struct crpc_frame_hdr {
    [[maybe_unused]] uint32_t magic;
    [[maybe_unused]] uint8_t  version;
    [[maybe_unused]] uint8_t  frame_type;
    [[maybe_unused]] uint16_t flags;
    [[maybe_unused]] uint32_t payload_len;
    [[maybe_unused]] uint32_t seq;
};
static_assert(sizeof(struct crpc_frame_hdr) == 16, "crpc_frame_hdr is 16 bytes");

constexpr size_t CRPC_MAX_ARGS   = 32;
constexpr size_t CRPC_MAX_ENVS   = 32;
constexpr size_t CRPC_STRTAB_CAP = 2048;

struct crpc_exec_req {
    [[maybe_unused]] int64_t  timeout_ms;
    [[maybe_unused]] uint16_t argc;
    [[maybe_unused]] uint16_t envc;
    [[maybe_unused]] uint16_t dir_off;
    [[maybe_unused]] uint16_t strtab_len;
    [[maybe_unused]] uint16_t argv_off[CRPC_MAX_ARGS];
    [[maybe_unused]] uint16_t envp_off[CRPC_MAX_ENVS];
    [[maybe_unused]] char     strtab[CRPC_STRTAB_CAP];
};

struct crpc_exec_exit {
    [[maybe_unused]] int32_t  exit_code;
    [[maybe_unused]] int32_t  term_signal;
    [[maybe_unused]] uint64_t duration_ns;
    [[maybe_unused]] uint64_t peak_memory_bytes;
};
static_assert(sizeof(struct crpc_exec_exit) == 24, "crpc_exec_exit is 24 bytes");

static inline void crpc_req_init(struct crpc_exec_req *r) {
    c_memzero(r, sizeof(*r));
    r->strtab[0] = '\0';
    r->strtab_len = 1;
}

static inline uint16_t crpc_req_intern(struct crpc_exec_req *r, const char *s) {
    if (!s || !s[0]) return 0;
    size_t len = c_strlen(s) + 1;
    if ((size_t)r->strtab_len + len > CRPC_STRTAB_CAP) return 0;
    uint16_t off = r->strtab_len;
    c_memcpy(&r->strtab[off], s, len);
    r->strtab_len = (uint16_t)(r->strtab_len + len);
    return off;
}

static inline const char *crpc_req_str(const struct crpc_exec_req *r, uint16_t off) {
    if (off == 0 || off >= r->strtab_len || off >= CRPC_STRTAB_CAP) return "";
    return &r->strtab[off];
}

static inline size_t crpc_req_wire_len(const struct crpc_exec_req *r) {
    return offsetof(struct crpc_exec_req, strtab) + (size_t)r->strtab_len;
}

static inline long crpc_send_frame(int fd, uint8_t type, uint32_t seq, const void *payload, uint32_t len) {
    struct crpc_frame_hdr hdr = {
        .magic = CRPC_MAGIC,
        .version = CRPC_VERSION,
        .frame_type = type,
        .flags = 0,
        .payload_len = len,
        .seq = seq,
    };
    if (payload && len > 0) {
        struct linux_iovec iov[2] = {
            {.iov_base = &hdr,    .iov_len = sizeof(hdr)},
            {.iov_base = payload, .iov_len = len},
        };
        /* Try atomic single writev first; fall back to write_all on partial stream write */
        long n = sys3(NR_writev, fd, (long)iov, 2);
        if (n == (long)(sizeof(hdr) + len)) return 0;
        if (n < 0) return n;
        size_t sent = (size_t)n;
        if (sent < sizeof(hdr)) {
            long r = write_all(fd, ((const uint8_t *)&hdr) + sent, sizeof(hdr) - sent);
            if (r < 0) return r;
            sent = sizeof(hdr);
        }
        size_t poff = sent - sizeof(hdr);
        long r = write_all(fd, ((const uint8_t *)payload) + poff, len - poff);
        return (r < 0) ? r : 0;
    }
    long r = write_all(fd, &hdr, sizeof(hdr));
    return (r < 0) ? r : 0;
}

static inline long crpc_recv_hdr(int fd, struct crpc_frame_hdr *hdr) {
    long n = read_full(fd, hdr, sizeof(*hdr));
    if (n == 0) return 0;
    if (n != (long)sizeof(*hdr)) return (n < 0) ? n : -K_EIO;
    if (hdr->magic != CRPC_MAGIC || hdr->version != CRPC_VERSION) return -K_EINVAL;
    return (long)sizeof(*hdr);
}

#endif /* CELLS_RPC_WIRE_H */
