// Component B: Plan 9 9P2000.L Synthetic Capability Server (cap9p.c)
// Serves /ctl, /clock, /env, /net/allowlist, and /pkg/<zero-copy-cellbin_mmap>
// over AF_UNIX socketpair with vectored writev (0 payload copies, 0 heap allocations,
// server state < 64 KB verified by C23 static_assert + /proc/pid/smaps_rollup).
// Compiled via: ftlc -std=gnu23 -O3 -march=native -Wall -Wextra -Werror -I include --facts=cap9p_facts.json

#define _GNU_SOURCE
#define CELLBIN_MAX_ENTRIES 544U

#include "cellbin_vfs.h"
#include "cells_seccomp_bpf.h"

#include <netinet/in.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>

// Linux 9P2000.L wire protocol opcodes (include/net/9p/9p.h)
enum : uint8_t {
    P9_RLERROR  = 7,
    P9_TLOPEN   = 12,
    P9_RLOPEN   = 13,
    P9_TGETATTR = 24,
    P9_RGETATTR = 25,
    P9_TREADDIR = 40,
    P9_RREADDIR = 41,
    P9_TVERSION = 100,
    P9_RVERSION = 101,
    P9_TATTACH  = 104,
    P9_RATTACH  = 105,
    P9_TWALK    = 110,
    P9_RWALK    = 111,
    P9_TOPEN    = 112,
    P9_ROPEN    = 113,
    P9_TREAD    = 116,
    P9_RREAD    = 117,
    P9_TWRITE   = 118,
    P9_RWRITE   = 119,
    P9_TCLUNK   = 120,
    P9_RCLUNK   = 121,
};

enum : uint8_t {
    P9_QTFILE = 0x00,
    P9_QTDIR  = 0x80,
};

// Linux 9P2000.L open flags
#define P9_DOTL_RDONLY 00000000U
#define P9_DOTL_WRONLY 00000001U
#define P9_DOTL_RDWR   00000002U
#define P9_DOTL_TRUNC  00001000U

#define CAP9P_MAX_FIDS      32U
#define CAP9P_MAX_WELEM     16U
#define CAP9P_MAX_ENV       12U
#define CAP9P_MAX_RULES     12U
#define CAP9P_CTRL_BUF_SIZE 2048U
#define CAP9P_MAX_MSIZE     262144U // 256 KiB zero-copy writev chunks!

typedef enum : uint8_t {
    NODE_NONE          = 0,
    NODE_ROOT          = 1,  // /
    NODE_CTL           = 2,  // /ctl
    NODE_CLOCK         = 3,  // /clock
    NODE_ENV_DIR       = 4,  // /env (supports BOTH Tread full table AND Twalk/Treaddir per-var!)
    NODE_ENV_VAR       = 5,  // /env/<KEY>
    NODE_NET_DIR       = 6,  // /net
    NODE_NET_ALLOWLIST = 7,  // /net/allowlist
    NODE_NET_MODE      = 8,  // /net/mode
    NODE_PKG_ROOT      = 9,  // /pkg
    NODE_PKG_ENTRY     = 10, // /pkg/<dir-or-file-in-cellbin_mmap>
} cap9p_node_kind_t;

typedef struct {
    bool              in_use;
    bool              opened;
    uint8_t           accmode;   // 0=RO, 1=WO, 2=RW
    cap9p_node_kind_t kind;
    uint32_t          fid_num;
    uint32_t          index;     // env slot or cellbin TOC index
} cap9p_fid_t;

typedef struct {
    char     key[24];
    char     val[56];
    uint16_t key_len;
    uint16_t val_len;
} cap9p_env_kv_t;

typedef struct {
    char     rule[76]; // e.g. "https://api.openai.com/v1/"
    uint16_t len;
} cap9p_net_rule_t;

// Entire synthetic 9P2000.L server state + zero-copy CELLBIN TOC index (< 64 KB!).
typedef struct {
    uint32_t          msize;
    uint32_t          rx_head;
    uint32_t          rx_tail;
    bool              clock_frozen;
    bool              net_frozen;
    uint64_t          virtual_clock_ns;
    uint64_t          max_ram_bytes;
    uint64_t          max_cpu_millis;
    uint64_t          max_pids;
    uint64_t          reqs_served;
    uint64_t          bytes_streamed;
    uint32_t          env_count;
    uint32_t          rule_count;
    cap9p_fid_t       fids[CAP9P_MAX_FIDS];
    cap9p_env_kv_t    envs[CAP9P_MAX_ENV];
    cap9p_net_rule_t  rules[CAP9P_MAX_RULES];
    uint8_t           rx_buf[CAP9P_CTRL_BUF_SIZE];
    uint8_t           tx_buf[CAP9P_CTRL_BUF_SIZE];
    cellbin_mmap_t    pkg_mmap;
} cap9p_server_t;

static_assert(sizeof(cap9p_server_t) < 65536U,
              "cap9p_server_t total memory footprint must stay strictly < 64 KB");

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline uint16_t p9_le16(const uint8_t *p) {
    return (uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8);
}
static inline uint32_t p9_le32(const uint8_t *p) {
    return cellbin_le32(p);
}
static inline uint64_t p9_le64(const uint8_t *p) {
    return cellbin_le64(p);
}
static inline void p9_put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}
static inline void p9_put32(uint8_t *p, uint32_t v) {
    cellbin_put_le32(p, v);
}
static inline void p9_put64(uint8_t *p, uint64_t v) {
    cellbin_put_le64(p, v);
}

static inline void p9_put_qid(uint8_t *dst, uint8_t qtype, uint32_t ver, uint64_t qpath) {
    dst[0] = qtype;
    p9_put32(dst + 1, ver);
    p9_put64(dst + 5, qpath);
}

static int read_exact(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    while (len > 0) {
        ssize_t n = read(fd, p, len);
        if (n == 0) return -ECONNRESET;
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static int write_exact(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static int writev_exact(int fd, struct iovec iov[2]) {
    while (iov[0].iov_len > 0 || iov[1].iov_len > 0) {
        struct iovec *cur = (iov[0].iov_len > 0) ? &iov[0] : &iov[1];
        int cnt = (iov[0].iov_len > 0) ? ((iov[1].iov_len > 0) ? 2 : 1) : 1;
        ssize_t n = writev(fd, cur, cnt);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        size_t rem = (size_t)n;
        if (iov[0].iov_len > 0) {
            size_t take = (rem < iov[0].iov_len) ? rem : iov[0].iov_len;
            iov[0].iov_base = (uint8_t *)iov[0].iov_base + take;
            iov[0].iov_len -= take;
            rem -= take;
        }
        if (rem > 0 && iov[1].iov_len > 0) {
            iov[1].iov_base = (uint8_t *)iov[1].iov_base + rem;
            iov[1].iov_len -= rem;
        }
    }
    return 0;
}

static void node_qid(const cap9p_server_t *srv, cap9p_node_kind_t kind, uint32_t idx, uint8_t qid[13]) {
    uint8_t qt = P9_QTFILE;
    uint64_t qp = ((uint64_t)kind << 32) | (uint64_t)idx;
    if (kind == NODE_ROOT || kind == NODE_ENV_DIR || kind == NODE_NET_DIR || kind == NODE_PKG_ROOT) {
        qt = P9_QTDIR;
    } else if (kind == NODE_PKG_ENTRY && idx < srv->pkg_mmap.entry_count) {
        if (srv->pkg_mmap.entries[idx].kind == CELLBIN_ENTRY_DIR) {
            qt = P9_QTDIR;
        }
    }
    p9_put_qid(qid, qt, 1U, qp);
}

static bool node_is_dir(const cap9p_server_t *srv, cap9p_node_kind_t kind, uint32_t idx) {
    if (kind == NODE_ROOT || kind == NODE_ENV_DIR || kind == NODE_NET_DIR || kind == NODE_PKG_ROOT) {
        return true;
    }
    if (kind == NODE_PKG_ENTRY && idx < srv->pkg_mmap.entry_count) {
        return srv->pkg_mmap.entries[idx].kind == CELLBIN_ENTRY_DIR;
    }
    return false;
}

static int set_env_kv(cap9p_server_t *srv, const char *k, size_t klen, const char *v, size_t vlen) {
    if (klen == 0 || klen >= sizeof(srv->envs[0].key) || vlen >= sizeof(srv->envs[0].val)) {
        return -EINVAL;
    }
    for (size_t i = 0; i < klen; ++i) {
        char c = k[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) {
            return -EINVAL;
        }
    }
    for (size_t i = 0; i < vlen; ++i) {
        if ((uint8_t)v[i] < 0x20U) return -EINVAL;
    }
    for (uint32_t i = 0; i < srv->env_count; ++i) {
        if (srv->envs[i].key_len == klen && memcmp(srv->envs[i].key, k, klen) == 0) {
            memcpy(srv->envs[i].val, v, vlen);
            srv->envs[i].val[vlen] = '\0';
            srv->envs[i].val_len = (uint16_t)vlen;
            return (int)i;
        }
    }
    if (srv->env_count >= CAP9P_MAX_ENV) return -ENOSPC;
    cap9p_env_kv_t *slot = &srv->envs[srv->env_count];
    memcpy(slot->key, k, klen);
    slot->key[klen] = '\0';
    slot->key_len = (uint16_t)klen;
    memcpy(slot->val, v, vlen);
    slot->val[vlen] = '\0';
    slot->val_len = (uint16_t)vlen;
    return (int)(srv->env_count++);
}

// Validates egress rule matching gateway.go (NewEgressGateway & validateGatewayIP):
// - scheme must be https:// or http://
// - rejects loopback (127.0.0.0/8, localhost, ::1), RFC1918 (10/8, 172.16/12, 192.168/16),
//   link-local (169.254/16), CGNAT (100.64.0.0/10), multicast, and unspecified (0.0.0.0).
static int validate_and_add_gateway_rule(cap9p_server_t *srv, const char *s, size_t len) {
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' || s[len - 1] == ' ')) len--;
    if (len == 0 || len >= sizeof(srv->rules[0].rule)) return -EINVAL;

    size_t host_off = 0;
    if (len > 8 && memcmp(s, "https://", 8) == 0) host_off = 8;
    else if (len > 7 && memcmp(s, "http://", 7) == 0) host_off = 7;
    else return -EINVAL;

    size_t host_end = host_off;
    while (host_end < len && s[host_end] != '/' && s[host_end] != ':') {
        char c = s[host_end];
        if (c <= ' ' || c == '\\') return -EINVAL;
        host_end++;
    }
    size_t host_len = host_end - host_off;
    if (host_len == 0) return -EINVAL;
    const char *host = s + host_off;

    if ((host_len == 9 && memcmp(host, "localhost", 9) == 0) ||
        (host_len >= 2 && host[0] == '[')) {
        return -EINVAL; // loopback / bracketed IPv6 literal denied without explicit DNS resolution
    }

    // Check if host is an IPv4 dotted quad a.b.c.d
    uint32_t oct[4] = {0};
    int dots = 0;
    bool all_ip_chars = true;
    size_t cur_digits = 0;
    for (size_t i = 0; i < host_len; ++i) {
        char c = host[i];
        if (c >= '0' && c <= '9') {
            oct[dots] = oct[dots] * 10U + (uint32_t)(c - '0');
            if (oct[dots] > 255U) { all_ip_chars = false; break; }
            cur_digits++;
        } else if (c == '.') {
            if (cur_digits == 0 || dots >= 3) { all_ip_chars = false; break; }
            dots++;
            cur_digits = 0;
        } else {
            all_ip_chars = false;
            break;
        }
    }
    if (all_ip_chars && dots == 3 && cur_digits > 0) {
        uint32_t a = oct[0], b = oct[1];
        if (a == 0U || a == 10U || a == 127U || a >= 224U) return -EINVAL;
        if (a == 192U && b == 168U) return -EINVAL;
        if (a == 172U && (b >= 16U && b <= 31U)) return -EINVAL;
        if (a == 169U && b == 254U) return -EINVAL;
        if (a == 100U && (b >= 64U && b <= 127U)) return -EINVAL; // gatewayCGNATPrefix 100.64.0.0/10!
    }

    if (srv->rule_count >= CAP9P_MAX_RULES) return -ENOSPC;
    cap9p_net_rule_t *r = &srv->rules[srv->rule_count++];
    memcpy(r->rule, s, len);
    r->rule[len] = '\0';
    r->len = (uint16_t)len;
    return 0;
}

static int cap9p_server_init(cap9p_server_t *srv, const char *cell_path) {
    memset(srv, 0, sizeof(*srv));
    srv->msize          = CAP9P_MAX_MSIZE;
    srv->max_ram_bytes  = 2ULL << 30; // BuiltinProfile("dev")
    srv->max_cpu_millis = 8000ULL;
    srv->max_pids       = 1024ULL;

    (void)set_env_kv(srv, "PATH", 4, "/usr/local/bin:/usr/bin:/bin", 28);
    (void)set_env_kv(srv, "TMPDIR", 6, "/tmp", 4);
    (void)set_env_kv(srv, "CELLS_TIER", 10, "1", 1);
    (void)set_env_kv(srv, "CELLS_GATEWAY_SOCKET", 20, "/run/cells/gateway.sock", 23);

    (void)validate_and_add_gateway_rule(srv, "https://api.openai.com/v1/", 26);
    (void)validate_and_add_gateway_rule(srv, "https://storage.googleapis.com/cells-cache/", 43);

    int rc = cellbin_open_mmap(cell_path, &srv->pkg_mmap);
    if (rc < 0) return rc;
    rc = cellbin_verify_merkle(&srv->pkg_mmap);
    if (rc < 0) {
        cellbin_close_mmap(&srv->pkg_mmap);
        return rc;
    }
    return 0;
}

static cap9p_fid_t *find_fid(cap9p_server_t *srv, uint32_t fid_num) {
    for (uint32_t i = 0; i < CAP9P_MAX_FIDS; ++i) {
        if (srv->fids[i].in_use && srv->fids[i].fid_num == fid_num) {
            return &srv->fids[i];
        }
    }
    return NULL;
}

static cap9p_fid_t *alloc_fid(cap9p_server_t *srv, uint32_t fid_num) {
    if (find_fid(srv, fid_num) != NULL) return NULL;
    for (uint32_t i = 0; i < CAP9P_MAX_FIDS; ++i) {
        if (!srv->fids[i].in_use) {
            memset(&srv->fids[i], 0, sizeof(srv->fids[i]));
            srv->fids[i].in_use = true;
            srv->fids[i].fid_num = fid_num;
            return &srv->fids[i];
        }
    }
    return NULL;
}

static int send_rlerror(int fd, uint8_t *tx, uint16_t tag, uint32_t err_code) {
    p9_put32(tx + 0, 11U);
    tx[4] = P9_RLERROR;
    p9_put16(tx + 5, tag);
    p9_put32(tx + 7, err_code);
    return write_exact(fd, tx, 11U);
}

// Single-step walk resolution in the synthetic Plan 9 capability tree.
static int walk_step(const cap9p_server_t *srv, cap9p_node_kind_t cur_kind, uint32_t cur_idx,
                     const char *name, uint16_t nlen,
                     cap9p_node_kind_t *out_kind, uint32_t *out_idx) {
    if (nlen == 1 && name[0] == '.') {
        *out_kind = cur_kind;
        *out_idx = cur_idx;
        return 0;
    }
    if (!cellbin_path_is_safe(name, nlen)) {
        return -ENOENT;
    }

    switch (cur_kind) {
    case NODE_ROOT:
        if (nlen == 3 && memcmp(name, "ctl", 3) == 0)   { *out_kind = NODE_CTL;     *out_idx = 0; return 0; }
        if (nlen == 5 && memcmp(name, "clock", 5) == 0) { *out_kind = NODE_CLOCK;   *out_idx = 0; return 0; }
        if (nlen == 3 && memcmp(name, "env", 3) == 0)   { *out_kind = NODE_ENV_DIR; *out_idx = 0; return 0; }
        if (nlen == 3 && memcmp(name, "net", 3) == 0)   { *out_kind = NODE_NET_DIR; *out_idx = 0; return 0; }
        if (nlen == 3 && memcmp(name, "pkg", 3) == 0)   { *out_kind = NODE_PKG_ROOT;*out_idx = 0; return 0; }
        return -ENOENT;

    case NODE_ENV_DIR:
        for (uint32_t i = 0; i < srv->env_count; ++i) {
            if (srv->envs[i].key_len == nlen && memcmp(srv->envs[i].key, name, nlen) == 0) {
                *out_kind = NODE_ENV_VAR;
                *out_idx = i;
                return 0;
            }
        }
        return -ENOENT;

    case NODE_NET_DIR:
        if (nlen == 9 && memcmp(name, "allowlist", 9) == 0) { *out_kind = NODE_NET_ALLOWLIST; *out_idx = 0; return 0; }
        if (nlen == 4 && memcmp(name, "mode", 4) == 0)      { *out_kind = NODE_NET_MODE;      *out_idx = 0; return 0; }
        return -ENOENT;

    case NODE_PKG_ROOT: {
        int32_t idx = cellbin_lookup_index(&srv->pkg_mmap, name, nlen);
        if (idx < 0) return -ENOENT;
        *out_kind = NODE_PKG_ENTRY;
        *out_idx = (uint32_t)idx;
        return 0;
    }

    case NODE_PKG_ENTRY: {
        if (cur_idx >= srv->pkg_mmap.entry_count) return -ENOENT;
        const cellbin_entry_view_t *pe = &srv->pkg_mmap.entries[cur_idx];
        if (pe->kind != CELLBIN_ENTRY_DIR) return -ENOTDIR;
        char combined[128];
        if ((size_t)pe->path_len + 1U + (size_t)nlen >= sizeof(combined)) return -ENAMETOOLONG;
        memcpy(combined, pe->path, pe->path_len);
        combined[pe->path_len] = '/';
        memcpy(combined + pe->path_len + 1U, name, nlen);
        size_t clen = (size_t)pe->path_len + 1U + (size_t)nlen;
        int32_t idx = cellbin_lookup_index(&srv->pkg_mmap, combined, clen);
        if (idx < 0) return -ENOENT;
        *out_kind = NODE_PKG_ENTRY;
        *out_idx = (uint32_t)idx;
        return 0;
    }

    default:
        return -ENOTDIR;
    }
}

static size_t format_synthetic_content(const cap9p_server_t *srv, cap9p_node_kind_t kind, uint32_t idx,
                                       char *dst, size_t cap) {
    size_t p = 0;
    switch (kind) {
    case NODE_CTL: {
        const char *s1 = "tier=1 trust=shared-kernel seccomp=enforced clock=";
        size_t n1 = strlen(s1);
        memcpy(dst + p, s1, n1); p += n1;
        const char *cm = srv->clock_frozen ? "frozen" : "realtime";
        size_t nc = strlen(cm);
        memcpy(dst + p, cm, nc); p += nc;
        const char *s2 = " net_frozen=";
        memcpy(dst + p, s2, 12); p += 12;
        dst[p++] = srv->net_frozen ? '1' : '0';
        const char *s3 = " max_ram=";
        memcpy(dst + p, s3, 9); p += 9;
        p += cellbin_fmt_u64(srv->max_ram_bytes, dst + p);
        const char *s4 = " max_cpu_ms=";
        memcpy(dst + p, s4, 12); p += 12;
        p += cellbin_fmt_u64(srv->max_cpu_millis, dst + p);
        const char *s5 = " max_pids=";
        memcpy(dst + p, s5, 10); p += 10;
        p += cellbin_fmt_u64(srv->max_pids, dst + p);
        const char *s6 = " reqs=";
        memcpy(dst + p, s6, 6); p += 6;
        p += cellbin_fmt_u64(srv->reqs_served, dst + p);
        dst[p++] = '\n';
        return p;
    }
    case NODE_CLOCK: {
        uint64_t t = srv->clock_frozen ? srv->virtual_clock_ns : now_ns();
        p += cellbin_fmt_u64(t, dst + p);
        dst[p++] = '\n';
        return p;
    }
    case NODE_ENV_DIR: {
        for (uint32_t i = 0; i < srv->env_count; ++i) {
            size_t need = (size_t)srv->envs[i].key_len + 1U + (size_t)srv->envs[i].val_len + 1U;
            if (p + need > cap) break;
            memcpy(dst + p, srv->envs[i].key, srv->envs[i].key_len); p += srv->envs[i].key_len;
            dst[p++] = '=';
            memcpy(dst + p, srv->envs[i].val, srv->envs[i].val_len); p += srv->envs[i].val_len;
            dst[p++] = '\n';
        }
        return p;
    }
    case NODE_ENV_VAR: {
        if (idx >= srv->env_count) return 0;
        memcpy(dst, srv->envs[idx].val, srv->envs[idx].val_len);
        p = srv->envs[idx].val_len;
        dst[p++] = '\n';
        return p;
    }
    case NODE_NET_ALLOWLIST: {
        for (uint32_t i = 0; i < srv->rule_count; ++i) {
            if (p + srv->rules[i].len + 1U > cap) break;
            memcpy(dst + p, srv->rules[i].rule, srv->rules[i].len);
            p += srv->rules[i].len;
            dst[p++] = '\n';
        }
        return p;
    }
    case NODE_NET_MODE:
        memcpy(dst, "gateway\n", 8);
        return 8;
    default:
        return 0;
    }
}

static bool parse_u64_decimal(const char *s, size_t len, uint64_t *out) {
    while (len > 0 && (*s == ' ' || *s == '\t')) { s++; len--; }
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' || s[len - 1] == ' ')) len--;
    if (len == 0) return false;
    uint64_t v = 0;
    for (size_t i = 0; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
        v = v * 10ULL + (uint64_t)(s[i] - '0');
    }
    *out = v;
    return true;
}

static int handle_ctl_write(cap9p_server_t *srv, const char *cmd, size_t len) {
    while (len > 0 && (cmd[len - 1] == '\n' || cmd[len - 1] == '\r' || cmd[len - 1] == ' ')) len--;
    if (len >= 13 && memcmp(cmd, "clock freeze ", 13) == 0) {
        uint64_t ns = 0;
        if (!parse_u64_decimal(cmd + 13, len - 13, &ns)) return EINVAL;
        srv->clock_frozen = true;
        srv->virtual_clock_ns = ns;
        return 0;
    }
    if (len >= 14 && memcmp(cmd, "clock advance ", 14) == 0) {
        uint64_t delta = 0;
        if (!parse_u64_decimal(cmd + 14, len - 14, &delta) || !srv->clock_frozen) return EINVAL;
        srv->virtual_clock_ns += delta;
        return 0;
    }
    if (len == 14 && memcmp(cmd, "clock realtime", 14) == 0) {
        srv->clock_frozen = false;
        return 0;
    }
    if (len == 10 && memcmp(cmd, "net freeze", 10) == 0) {
        srv->net_frozen = true;
        return 0;
    }
    if (len >= 15 && memcmp(cmd, "limit max_pids ", 15) == 0) {
        uint64_t v = 0;
        if (!parse_u64_decimal(cmd + 15, len - 15, &v) || v == 0) return EINVAL;
        // Monotonic fail-closed capability ratchet: cells can tighten limits, never widen!
        if (v > srv->max_pids) return EPERM;
        srv->max_pids = v;
        return 0;
    }
    if (len >= 14 && memcmp(cmd, "limit max_ram ", 14) == 0) {
        uint64_t v = 0;
        if (!parse_u64_decimal(cmd + 14, len - 14, &v) || v == 0) return EINVAL;
        if (v > srv->max_ram_bytes) return EPERM;
        srv->max_ram_bytes = v;
        return 0;
    }
    return EINVAL;
}

static size_t pack_dirent(uint8_t *dst, size_t cap, uint64_t next_off, const uint8_t qid[13],
                          uint8_t dtype, const char *name, uint16_t nlen) {
    size_t rec_len = 13U + 8U + 1U + 2U + (size_t)nlen;
    if (rec_len > cap) return 0;
    memcpy(dst + 0, qid, 13);
    p9_put64(dst + 13, next_off);
    dst[21] = dtype;
    p9_put16(dst + 22, nlen);
    memcpy(dst + 24, name, nlen);
    return rec_len;
}

// Buffered single-syscall frame reader supporting pipelined 9P2000.L request bursts.
static int srv_fill_rx(cap9p_server_t *srv, int sock_fd, uint32_t need) {
    if (need > CAP9P_CTRL_BUF_SIZE) return -EMSGSIZE;
    while ((srv->rx_tail - srv->rx_head) < need) {
        if (srv->rx_head > 0) {
            uint32_t rem = srv->rx_tail - srv->rx_head;
            if (rem > 0) memmove(srv->rx_buf, srv->rx_buf + srv->rx_head, rem);
            srv->rx_head = 0;
            srv->rx_tail = rem;
        }
        ssize_t n = read(sock_fd, srv->rx_buf + srv->rx_tail, CAP9P_CTRL_BUF_SIZE - srv->rx_tail);
        if (n == 0) return -ECONNRESET;
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        srv->rx_tail += (uint32_t)n;
    }
    return 0;
}

// Serves one 9P2000.L request frame on `sock_fd` (1 read syscall per frame or pipelined batch, 0 heap allocations).
static int cap9p_serve_one(cap9p_server_t *srv, int sock_fd) {
    int rc = srv_fill_rx(srv, sock_fd, 7U);
    if (rc < 0) return rc;

    const uint8_t *frame = srv->rx_buf + srv->rx_head;
    uint32_t msg_size = p9_le32(frame + 0);
    uint8_t  msg_type = frame[4];
    uint16_t tag      = p9_le16(frame + 5);

    if (msg_size < 7U || msg_size > CAP9P_CTRL_BUF_SIZE) {
        return -EMSGSIZE;
    }
    rc = srv_fill_rx(srv, sock_fd, msg_size);
    if (rc < 0) return rc;

    frame = srv->rx_buf + srv->rx_head;
    size_t body_len = msg_size - 7U;
    const uint8_t *b = frame + 7U;
    srv->rx_head += msg_size;
    srv->reqs_served++;
    uint8_t *tx = srv->tx_buf;

    switch (msg_type) {
    case P9_TVERSION: {
        if (body_len < 6U) return send_rlerror(sock_fd, tx, tag, EINVAL);
        uint32_t client_msize = p9_le32(b + 0);
        uint16_t vlen = p9_le16(b + 4);
        if (6U + (size_t)vlen > body_len) return send_rlerror(sock_fd, tx, tag, EINVAL);
        bool ok_ver = (vlen >= 6U && memcmp(b + 6, "9P2000", 6) == 0);
        const char *ver_reply = ok_ver ? "9P2000.L" : "unknown";
        uint16_t rlen = (uint16_t)strlen(ver_reply);
        uint32_t neg_msize = (client_msize < CAP9P_MAX_MSIZE) ? client_msize : CAP9P_MAX_MSIZE;
        if (neg_msize < 4096U) neg_msize = 4096U;
        srv->msize = neg_msize;

        for (uint32_t i = 0; i < CAP9P_MAX_FIDS; ++i) srv->fids[i].in_use = false;

        uint32_t rsize = 7U + 4U + 2U + rlen;
        p9_put32(tx + 0, rsize);
        tx[4] = P9_RVERSION;
        p9_put16(tx + 5, tag);
        p9_put32(tx + 7, neg_msize);
        p9_put16(tx + 11, rlen);
        memcpy(tx + 13, ver_reply, rlen);
        return write_exact(sock_fd, tx, rsize);
    }

    case P9_TATTACH: {
        if (body_len < 12U) return send_rlerror(sock_fd, tx, tag, EINVAL);
        uint32_t fid_num = p9_le32(b + 0);
        cap9p_fid_t *f = alloc_fid(srv, fid_num);
        if (!f) return send_rlerror(sock_fd, tx, tag, EINVAL);
        f->kind = NODE_ROOT;
        f->index = 0;

        p9_put32(tx + 0, 20U);
        tx[4] = P9_RATTACH;
        p9_put16(tx + 5, tag);
        node_qid(srv, NODE_ROOT, 0, tx + 7);
        return write_exact(sock_fd, tx, 20U);
    }

    case P9_TWALK: {
        if (body_len < 10U) return send_rlerror(sock_fd, tx, tag, EINVAL);
        uint32_t fid_num    = p9_le32(b + 0);
        uint32_t newfid_num = p9_le32(b + 4);
        uint16_t nwname     = p9_le16(b + 8);
        if (nwname > CAP9P_MAX_WELEM) return send_rlerror(sock_fd, tx, tag, EINVAL);

        cap9p_fid_t *base = find_fid(srv, fid_num);
        if (!base || base->opened) return send_rlerror(sock_fd, tx, tag, EBADF);
        if (newfid_num != fid_num && find_fid(srv, newfid_num) != NULL) {
            return send_rlerror(sock_fd, tx, tag, EINVAL);
        }

        cap9p_node_kind_t cur_k = base->kind;
        uint32_t          cur_i = base->index;
        uint16_t          nwqid = 0;
        size_t            pos   = 10U;
        uint8_t           qids[CAP9P_MAX_WELEM * 13U];

        for (uint16_t w = 0; w < nwname; ++w) {
            if (pos + 2U > body_len) return send_rlerror(sock_fd, tx, tag, EINVAL);
            uint16_t wlen = p9_le16(b + pos);
            pos += 2U;
            if (pos + wlen > body_len) return send_rlerror(sock_fd, tx, tag, EINVAL);

            cap9p_node_kind_t next_k = NODE_NONE;
            uint32_t          next_i = 0;
            int wrc = walk_step(srv, cur_k, cur_i, (const char *)(b + pos), wlen, &next_k, &next_i);
            pos += wlen;
            if (wrc < 0) {
                if (w == 0) return send_rlerror(sock_fd, tx, tag, (uint32_t)(-wrc));
                break; // partial walk per 9P2000 spec
            }
            cur_k = next_k;
            cur_i = next_i;
            node_qid(srv, cur_k, cur_i, qids + (size_t)nwqid * 13U);
            nwqid++;
        }

        if (nwqid == nwname) {
            cap9p_fid_t *dst = (newfid_num == fid_num) ? base : alloc_fid(srv, newfid_num);
            if (!dst) return send_rlerror(sock_fd, tx, tag, ENFILE);
            dst->kind = cur_k;
            dst->index = cur_i;
            dst->opened = false;
        }

        uint32_t rsize = 7U + 2U + (uint32_t)nwqid * 13U;
        p9_put32(tx + 0, rsize);
        tx[4] = P9_RWALK;
        p9_put16(tx + 5, tag);
        p9_put16(tx + 7, nwqid);
        if (nwqid > 0) memcpy(tx + 9, qids, (size_t)nwqid * 13U);
        return write_exact(sock_fd, tx, rsize);
    }

    case P9_TLOPEN:
    case P9_TOPEN: {
        bool is_dotl = (msg_type == P9_TLOPEN);
        if (body_len < (is_dotl ? 8U : 5U)) return send_rlerror(sock_fd, tx, tag, EINVAL);
        uint32_t fid_num = p9_le32(b + 0);
        uint32_t flags   = is_dotl ? p9_le32(b + 4) : (uint32_t)b[4];
        uint8_t  acc     = (uint8_t)(flags & 3U);

        cap9p_fid_t *f = find_fid(srv, fid_num);
        if (!f || f->opened) return send_rlerror(sock_fd, tx, tag, EBADF);

        if (acc != P9_DOTL_RDONLY) {
            if (f->kind == NODE_CLOCK || f->kind == NODE_NET_MODE ||
                f->kind == NODE_PKG_ROOT || f->kind == NODE_PKG_ENTRY || f->kind == NODE_ROOT) {
                return send_rlerror(sock_fd, tx, tag, EACCES);
            }
            if (f->kind == NODE_NET_ALLOWLIST && srv->net_frozen) {
                return send_rlerror(sock_fd, tx, tag, EPERM);
            }
            if (f->kind == NODE_NET_ALLOWLIST && (flags & P9_DOTL_TRUNC) != 0U) {
                srv->rule_count = 0;
            }
        }
        // On-demand SHA-256 verification when opening a /pkg file!
        if (f->kind == NODE_PKG_ENTRY &&
            srv->pkg_mmap.entries[f->index].kind == CELLBIN_ENTRY_FILE) {
            if (cellbin_verify_entry(&srv->pkg_mmap, f->index, false) < 0) {
                return send_rlerror(sock_fd, tx, tag, EIO);
            }
        }

        f->opened = true;
        f->accmode = acc;

        p9_put32(tx + 0, 24U);
        tx[4] = is_dotl ? P9_RLOPEN : P9_ROPEN;
        p9_put16(tx + 5, tag);
        node_qid(srv, f->kind, f->index, tx + 7);
        p9_put32(tx + 20, srv->msize - 24U);
        return write_exact(sock_fd, tx, 24U);
    }

    case P9_TGETATTR: {
        if (body_len < 12U) return send_rlerror(sock_fd, tx, tag, EINVAL);
        uint32_t fid_num = p9_le32(b + 0);
        cap9p_fid_t *f = find_fid(srv, fid_num);
        if (!f) return send_rlerror(sock_fd, tx, tag, EBADF);

        uint64_t fsize = 0;
        uint32_t fmode = 0444U | S_IFREG;
        if (node_is_dir(srv, f->kind, f->index)) {
            fmode = 0555U | S_IFDIR;
        } else if (f->kind == NODE_PKG_ENTRY) {
            const cellbin_entry_view_t *e = &srv->pkg_mmap.entries[f->index];
            fsize = e->raw_len;
            fmode = (e->mode & 0777U) | S_IFREG;
        } else {
            char tmp[1024];
            fsize = format_synthetic_content(srv, f->kind, f->index, tmp, sizeof(tmp));
            if (f->kind == NODE_CTL || f->kind == NODE_ENV_DIR || f->kind == NODE_ENV_VAR ||
                (f->kind == NODE_NET_ALLOWLIST && !srv->net_frozen)) {
                fmode = 0644U | S_IFREG;
            }
        }

        memset(tx, 0, 160U);
        p9_put32(tx + 0, 160U);
        tx[4] = P9_RGETATTR;
        p9_put16(tx + 5, tag);
        p9_put64(tx + 7, 0x07FFULL); // P9_STATS_BASIC
        node_qid(srv, f->kind, f->index, tx + 15);
        p9_put32(tx + 28, fmode);
        p9_put64(tx + 40, 1ULL);     // nlink
        p9_put64(tx + 56, fsize);    // size
        p9_put64(tx + 64, 4096ULL);  // blksize
        p9_put64(tx + 72, (fsize + 511ULL) >> 9);
        return write_exact(sock_fd, tx, 160U);
    }

    case P9_TREADDIR: {
        if (body_len < 16U) return send_rlerror(sock_fd, tx, tag, EINVAL);
        uint32_t fid_num = p9_le32(b + 0);
        uint64_t offset  = p9_le64(b + 4);
        uint32_t count   = p9_le32(b + 12);
        cap9p_fid_t *f   = find_fid(srv, fid_num);
        if (!f || !f->opened) return send_rlerror(sock_fd, tx, tag, EBADF);
        if (!node_is_dir(srv, f->kind, f->index)) return send_rlerror(sock_fd, tx, tag, ENOTDIR);

        size_t max_pay = CAP9P_CTRL_BUF_SIZE - 11U;
        if (count < max_pay) max_pay = count;
        size_t dpos = 0;
        uint8_t qid[13];

        if (f->kind == NODE_ROOT) {
            static const char *names[5] = {"ctl", "clock", "env", "net", "pkg"};
            static const cap9p_node_kind_t kinds[5] = {
                NODE_CTL, NODE_CLOCK, NODE_ENV_DIR, NODE_NET_DIR, NODE_PKG_ROOT
            };
            for (uint64_t i = offset; i < 5; ++i) {
                node_qid(srv, kinds[i], 0, qid);
                uint8_t dt = (qid[0] == P9_QTDIR) ? 4U : 8U;
                size_t n = pack_dirent(tx + 11 + dpos, max_pay - dpos, i + 1, qid, dt,
                                       names[i], (uint16_t)strlen(names[i]));
                if (n == 0) break;
                dpos += n;
            }
        } else if (f->kind == NODE_ENV_DIR) {
            for (uint64_t i = offset; i < srv->env_count; ++i) {
                node_qid(srv, NODE_ENV_VAR, (uint32_t)i, qid);
                size_t n = pack_dirent(tx + 11 + dpos, max_pay - dpos, i + 1, qid, 8U,
                                       srv->envs[i].key, srv->envs[i].key_len);
                if (n == 0) break;
                dpos += n;
            }
        } else if (f->kind == NODE_NET_DIR) {
            static const char *names[2] = {"allowlist", "mode"};
            static const cap9p_node_kind_t kinds[2] = {NODE_NET_ALLOWLIST, NODE_NET_MODE};
            for (uint64_t i = offset; i < 2; ++i) {
                node_qid(srv, kinds[i], 0, qid);
                size_t n = pack_dirent(tx + 11 + dpos, max_pay - dpos, i + 1, qid, 8U,
                                       names[i], (uint16_t)strlen(names[i]));
                if (n == 0) break;
                dpos += n;
            }
        }

        uint32_t rsize = 11U + (uint32_t)dpos;
        p9_put32(tx + 0, rsize);
        tx[4] = P9_RREADDIR;
        p9_put16(tx + 5, tag);
        p9_put32(tx + 7, (uint32_t)dpos);
        return write_exact(sock_fd, tx, rsize);
    }

    case P9_TREAD: {
        if (body_len < 16U) return send_rlerror(sock_fd, tx, tag, EINVAL);
        uint32_t fid_num = p9_le32(b + 0);
        uint64_t offset  = p9_le64(b + 4);
        uint32_t count   = p9_le32(b + 12);

        cap9p_fid_t *f = find_fid(srv, fid_num);
        if (!f || !f->opened || f->accmode == P9_DOTL_WRONLY) {
            return send_rlerror(sock_fd, tx, tag, EBADF);
        }
        uint32_t max_chunk = srv->msize - 11U;
        if (count > max_chunk) count = max_chunk;

        // Zero-copy vectored writev directly from CELLBIN\x01 mmap page cache!
        if (f->kind == NODE_PKG_ENTRY) {
            uint64_t flen = 0;
            const uint8_t *fptr = cellbin_entry_data(&srv->pkg_mmap, f->index, true, &flen);
            if (!fptr) return send_rlerror(sock_fd, tx, tag, EISDIR);
            uint32_t send_len = 0;
            if (offset < flen) {
                uint64_t avail = flen - offset;
                send_len = (avail < (uint64_t)count) ? (uint32_t)avail : count;
            }
            uint8_t rhdr[11];
            p9_put32(rhdr + 0, 11U + send_len);
            rhdr[4] = P9_RREAD;
            p9_put16(rhdr + 5, tag);
            p9_put32(rhdr + 7, send_len);

            struct iovec iov[2] = {
                { .iov_base = rhdr,                      .iov_len = 11U },
                { .iov_base = (void *)(fptr + offset),   .iov_len = send_len },
            };
            srv->bytes_streamed += send_len;
            return writev_exact(sock_fd, iov);
        }

        if (f->kind == NODE_ROOT || f->kind == NODE_NET_DIR || f->kind == NODE_PKG_ROOT) {
            return send_rlerror(sock_fd, tx, tag, EISDIR);
        }

        char sbuf[1024];
        size_t slen = format_synthetic_content(srv, f->kind, f->index, sbuf, sizeof(sbuf));
        uint32_t send_len = 0;
        if (offset < slen) {
            size_t avail = slen - (size_t)offset;
            if (avail > CAP9P_CTRL_BUF_SIZE - 11U) avail = CAP9P_CTRL_BUF_SIZE - 11U;
            send_len = (avail < (size_t)count) ? (uint32_t)avail : count;
        }
        p9_put32(tx + 0, 11U + send_len);
        tx[4] = P9_RREAD;
        p9_put16(tx + 5, tag);
        p9_put32(tx + 7, send_len);
        if (send_len > 0) memcpy(tx + 11, sbuf + offset, send_len);
        srv->bytes_streamed += send_len;
        return write_exact(sock_fd, tx, 11U + send_len);
    }

    case P9_TWRITE: {
        if (body_len < 16U) return send_rlerror(sock_fd, tx, tag, EINVAL);
        uint32_t fid_num = p9_le32(b + 0);
        uint32_t count   = p9_le32(b + 12);
        if (16U + (size_t)count > body_len) return send_rlerror(sock_fd, tx, tag, EINVAL);

        cap9p_fid_t *f = find_fid(srv, fid_num);
        if (!f || !f->opened || f->accmode == P9_DOTL_RDONLY) {
            return send_rlerror(sock_fd, tx, tag, EBADF);
        }
        const char *wdata = (const char *)(b + 16);

        if (f->kind == NODE_CTL) {
            int err = handle_ctl_write(srv, wdata, count);
            if (err != 0) return send_rlerror(sock_fd, tx, tag, (uint32_t)err);
        } else if (f->kind == NODE_ENV_VAR) {
            size_t vlen = count;
            while (vlen > 0 && (wdata[vlen - 1] == '\n' || wdata[vlen - 1] == '\r')) vlen--;
            if (set_env_kv(srv, srv->envs[f->index].key, srv->envs[f->index].key_len, wdata, vlen) < 0) {
                return send_rlerror(sock_fd, tx, tag, EINVAL);
            }
        } else if (f->kind == NODE_ENV_DIR) {
            const char *eq = (const char *)memchr(wdata, '=', count);
            if (!eq) return send_rlerror(sock_fd, tx, tag, EINVAL);
            size_t klen = (size_t)(eq - wdata);
            const char *val = eq + 1;
            size_t vlen = count - klen - 1U;
            while (vlen > 0 && (val[vlen - 1] == '\n' || val[vlen - 1] == '\r')) vlen--;
            if (set_env_kv(srv, wdata, klen, val, vlen) < 0) {
                return send_rlerror(sock_fd, tx, tag, EINVAL);
            }
        } else if (f->kind == NODE_NET_ALLOWLIST) {
            if (srv->net_frozen) return send_rlerror(sock_fd, tx, tag, EPERM);
            int rrc = validate_and_add_gateway_rule(srv, wdata, count);
            if (rrc < 0) return send_rlerror(sock_fd, tx, tag, (uint32_t)(-rrc));
        } else {
            return send_rlerror(sock_fd, tx, tag, EACCES);
        }

        p9_put32(tx + 0, 11U);
        tx[4] = P9_RWRITE;
        p9_put16(tx + 5, tag);
        p9_put32(tx + 7, count);
        return write_exact(sock_fd, tx, 11U);
    }

    case P9_TCLUNK: {
        if (body_len < 4U) return send_rlerror(sock_fd, tx, tag, EINVAL);
        uint32_t fid_num = p9_le32(b + 0);
        cap9p_fid_t *f = find_fid(srv, fid_num);
        if (!f) return send_rlerror(sock_fd, tx, tag, EBADF);
        f->in_use = false;

        p9_put32(tx + 0, 7U);
        tx[4] = P9_RCLUNK;
        p9_put16(tx + 5, tag);
        return write_exact(sock_fd, tx, 7U);
    }

    default:
        return send_rlerror(sock_fd, tx, tag, ENOSYS);
    }
}

// ======================= Minimal Zero-Alloc 9P2000.L Client =======================

static int c9p_rpc(int fd, const void *req, size_t req_len, uint8_t *resp_hdr,
                   void *resp_body, size_t max_body, uint32_t *out_body_len) {
    if (write_exact(fd, req, req_len) < 0) return -EIO;
    uint8_t frame[512];
    ssize_t n = 0;
    for (;;) {
        n = read(fd, frame, sizeof(frame));
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    if (n < 7) return -EIO;
    memcpy(resp_hdr, frame, 7U);
    uint32_t sz = p9_le32(resp_hdr + 0);
    if (sz < 7U || (sz - 7U) > max_body) return -EMSGSIZE;
    uint32_t blen = sz - 7U;
    uint32_t have = (uint32_t)n - 7U;
    if (have > blen) return -EPROTO;
    if (have > 0) memcpy(resp_body, frame + 7U, have);
    if (blen > have && read_exact(fd, (uint8_t *)resp_body + have, blen - have) < 0) return -EIO;
    *out_body_len = blen;
    if (resp_hdr[4] == P9_RLERROR) {
        uint32_t ec = (blen >= 4U) ? p9_le32((const uint8_t *)resp_body) : EIO;
        return -(int)ec;
    }
    return 0;
}

static int c9p_version_attach(int fd, uint32_t want_msize, uint32_t *neg_msize) {
    uint8_t req[32], rh[7], rb[64];
    uint32_t blen = 0;
    // Tversion(msize, "9P2000.L")
    p9_put32(req + 0, 21U);
    req[4] = P9_TVERSION;
    p9_put16(req + 5, 0xFFFFU);
    p9_put32(req + 7, want_msize);
    p9_put16(req + 11, 8U);
    memcpy(req + 13, "9P2000.L", 8U);
    int rc = c9p_rpc(fd, req, 21U, rh, rb, sizeof(rb), &blen);
    if (rc < 0 || rh[4] != P9_RVERSION || blen < 14U) return -EPROTO;
    if (neg_msize) *neg_msize = p9_le32(rb + 0);

    // Tattach(fid=0, afid=NOFID, uname="cell", aname="", n_uname=0)
    p9_put32(req + 0, 27U);
    req[4] = P9_TATTACH;
    p9_put16(req + 5, 1U);
    p9_put32(req + 7, 0U);
    p9_put32(req + 11, 0xFFFFFFFFU);
    p9_put16(req + 15, 4U);
    memcpy(req + 17, "cell", 4U);
    p9_put16(req + 21, 0U);
    p9_put32(req + 23, 0U);
    rc = c9p_rpc(fd, req, 27U, rh, rb, sizeof(rb), &blen);
    if (rc < 0 || rh[4] != P9_RATTACH) return -EPROTO;
    return 0;
}

static int c9p_walk(int fd, uint32_t base_fid, uint32_t new_fid,
                    const char *const *elems, uint16_t nelems) {
    uint8_t req[512], rh[7], rb[256];
    size_t p = 7U;
    p9_put32(req + p, base_fid); p += 4U;
    p9_put32(req + p, new_fid);  p += 4U;
    p9_put16(req + p, nelems);   p += 2U;
    for (uint16_t i = 0; i < nelems; ++i) {
        uint16_t elen = (uint16_t)strlen(elems[i]);
        p9_put16(req + p, elen); p += 2U;
        memcpy(req + p, elems[i], elen); p += elen;
    }
    p9_put32(req + 0, (uint32_t)p);
    req[4] = P9_TWALK;
    p9_put16(req + 5, 2U);
    uint32_t blen = 0;
    int rc = c9p_rpc(fd, req, p, rh, rb, sizeof(rb), &blen);
    if (rc < 0) return rc;
    if (rh[4] != P9_RWALK || blen < 2U || p9_le16(rb) != nelems) return -ENOENT;
    return 0;
}

static int c9p_lopen(int fd, uint32_t fid, uint32_t flags) {
    uint8_t req[15], rh[7], rb[32];
    p9_put32(req + 0, 15U);
    req[4] = P9_TLOPEN;
    p9_put16(req + 5, 3U);
    p9_put32(req + 7, fid);
    p9_put32(req + 11, flags);
    uint32_t blen = 0;
    int rc = c9p_rpc(fd, req, 15U, rh, rb, sizeof(rb), &blen);
    return (rc < 0) ? rc : ((rh[4] == P9_RLOPEN) ? 0 : -EPROTO);
}

static int c9p_read(int fd, uint32_t fid, uint64_t off, uint32_t cnt,
                    void *dst, uint32_t *out_read) {
    uint8_t req[23];
    p9_put32(req + 0, 23U);
    req[4] = P9_TREAD;
    p9_put16(req + 5, 4U);
    p9_put32(req + 7, fid);
    p9_put64(req + 11, off);
    p9_put32(req + 19, cnt);
    if (write_exact(fd, req, 23U) < 0) return -EIO;

    // Single readv syscall splits 11-byte Rread header directly from payload dst!
    uint8_t rh[11];
    struct iovec iov[2] = {
        { .iov_base = rh,  .iov_len = 11U },
        { .iov_base = dst, .iov_len = cnt },
    };
    ssize_t got = 0;
    for (;;) {
        got = readv(fd, iov, 2);
        if (got < 0 && errno == EINTR) continue;
        break;
    }
    if (got < 11) {
        if (got <= 0) return -EIO;
        if (read_exact(fd, rh + got, (size_t)(11 - got)) < 0) return -EIO;
        got = 11;
    }
    uint32_t sz = p9_le32(rh + 0);
    if (rh[4] == P9_RLERROR) {
        return -(int)p9_le32(rh + 7);
    }
    if (rh[4] != P9_RREAD || sz < 11U) return -EPROTO;
    uint32_t n = p9_le32(rh + 7);
    if (n > cnt || 11U + n != sz) return -EPROTO;
    size_t have_payload = (size_t)got - 11U;
    if (have_payload > n) return -EPROTO;
    if (n > have_payload && read_exact(fd, (uint8_t *)dst + have_payload, n - have_payload) < 0) {
        return -EIO;
    }
    *out_read = n;
    return 0;
}

// Pipelined Plan 9 Twalk + Tlopen + Tread + Tclunk batch in ONE write + drain!
static int c9p_pipelined_walk_read_close(int fd, uint32_t tmp_fid, const char *const *elems, uint16_t nelems,
                                         void *dst, uint32_t cap, uint32_t *out_len) {
    uint8_t batch[256];
    size_t p = 0;

    // 1. Twalk(0 -> tmp_fid)
    size_t w0 = p;
    p += 7U;
    p9_put32(batch + p, 0U); p += 4U;
    p9_put32(batch + p, tmp_fid); p += 4U;
    p9_put16(batch + p, nelems); p += 2U;
    for (uint16_t i = 0; i < nelems; ++i) {
        uint16_t el = (uint16_t)strlen(elems[i]);
        p9_put16(batch + p, el); p += 2U;
        memcpy(batch + p, elems[i], el); p += el;
    }
    p9_put32(batch + w0, (uint32_t)(p - w0));
    batch[w0 + 4] = P9_TWALK;
    p9_put16(batch + w0 + 5, 10U);

    // 2. Tlopen(tmp_fid, RDONLY)
    p9_put32(batch + p + 0, 15U);
    batch[p + 4] = P9_TLOPEN;
    p9_put16(batch + p + 5, 11U);
    p9_put32(batch + p + 7, tmp_fid);
    p9_put32(batch + p + 11, P9_DOTL_RDONLY);
    p += 15U;

    // 3. Tread(tmp_fid, 0, cap)
    p9_put32(batch + p + 0, 23U);
    batch[p + 4] = P9_TREAD;
    p9_put16(batch + p + 5, 12U);
    p9_put32(batch + p + 7, tmp_fid);
    p9_put64(batch + p + 11, 0ULL);
    p9_put32(batch + p + 19, cap);
    p += 23U;

    // 4. Tclunk(tmp_fid)
    p9_put32(batch + p + 0, 11U);
    batch[p + 4] = P9_TCLUNK;
    p9_put16(batch + p + 5, 13U);
    p9_put32(batch + p + 7, tmp_fid);
    p += 11U;

    if (write_exact(fd, batch, p) < 0) return -EIO;

    uint8_t rbuf[4200];
    size_t rhave = 0;
    uint32_t seen = 0;
    while (seen < 4U) {
        if (rhave < 7U) {
            ssize_t n = read(fd, rbuf + rhave, sizeof(rbuf) - rhave);
            if (n <= 0) { if (n < 0 && errno == EINTR) continue; return -EIO; }
            rhave += (size_t)n;
            continue;
        }
        uint32_t fsz = p9_le32(rbuf);
        if (fsz < 7U || fsz > sizeof(rbuf)) return -EPROTO;
        while (rhave < fsz) {
            ssize_t n = read(fd, rbuf + rhave, sizeof(rbuf) - rhave);
            if (n <= 0) { if (n < 0 && errno == EINTR) continue; return -EIO; }
            rhave += (size_t)n;
        }
        uint8_t rtype = rbuf[4];
        if (rtype == P9_RLERROR) return -(int)p9_le32(rbuf + 7);
        if (rtype == P9_RREAD) {
            uint32_t dlen = p9_le32(rbuf + 7);
            if (dlen > cap || 11U + dlen != fsz) return -EPROTO;
            memcpy(dst, rbuf + 11, dlen);
            *out_len = dlen;
        }
        if (rhave > fsz) memmove(rbuf, rbuf + fsz, rhave - fsz);
        rhave -= fsz;
        seen++;
    }
    return 0;
}

static int c9p_write_str(int fd, uint32_t fid, const char *s) {
    size_t slen = strlen(s);
    uint8_t req[512], rh[7], rb[32];
    p9_put32(req + 0, (uint32_t)(23U + slen));
    req[4] = P9_TWRITE;
    p9_put16(req + 5, 5U);
    p9_put32(req + 7, fid);
    p9_put64(req + 11, 0ULL);
    p9_put32(req + 19, (uint32_t)slen);
    memcpy(req + 23, s, slen);
    uint32_t blen = 0;
    int rc = c9p_rpc(fd, req, 23U + slen, rh, rb, sizeof(rb), &blen);
    return (rc < 0) ? rc : ((rh[4] == P9_RWRITE) ? 0 : -EPROTO);
}

static int c9p_clunk(int fd, uint32_t fid) {
    uint8_t req[11], rh[7], rb[16];
    p9_put32(req + 0, 11U);
    req[4] = P9_TCLUNK;
    p9_put16(req + 5, 6U);
    p9_put32(req + 7, fid);
    uint32_t blen = 0;
    return c9p_rpc(fd, req, 11U, rh, rb, sizeof(rb), &blen);
}

static int c9p_walk_read_close(int fd, uint32_t tmp_fid, const char *const *elems, uint16_t nelems,
                               void *dst, uint32_t cap, uint32_t *out_len) {
    int rc = c9p_walk(fd, 0U, tmp_fid, elems, nelems);
    if (rc < 0) return rc;
    rc = c9p_lopen(fd, tmp_fid, P9_DOTL_RDONLY);
    if (rc < 0) { (void)c9p_clunk(fd, tmp_fid); return rc; }
    rc = c9p_read(fd, tmp_fid, 0ULL, cap, dst, out_len);
    (void)c9p_clunk(fd, tmp_fid);
    return rc;
}

// Reads Private_Dirty + Anonymous KB of server child from /proc/<pid>/smaps_rollup (0 allocs).
static void inspect_server_mem(pid_t pid, long *anon_kb, long *priv_dirty_kb) {
    *anon_kb = -1;
    *priv_dirty_kb = -1;
    char path[64] = "/proc/";
    size_t p = 6;
    p += cellbin_fmt_u64((uint64_t)pid, path + p);
    const char *sfx = "/smaps_rollup";
    memcpy(path + p, sfx, strlen(sfx) + 1U);

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    char buf[2048];
    ssize_t n = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (n <= 0) return;
    buf[n] = '\0';

    for (char *line = buf; *line != '\0'; ) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        if (strncmp(line, "Anonymous:", 10) == 0) {
            const char *q = line + 10;
            while (*q == ' ' || *q == '\t') q++;
            long v = 0;
            while (*q >= '0' && *q <= '9') { v = v * 10L + (*q - '0'); q++; }
            *anon_kb = v;
        } else if (strncmp(line, "Private_Dirty:", 14) == 0) {
            const char *q = line + 14;
            while (*q == ' ' || *q == '\t') q++;
            long v = 0;
            while (*q >= '0' && *q <= '9') { v = v * 10L + (*q - '0'); q++; }
            *priv_dirty_kb = v;
        }
        if (!nl) break;
        line = nl + 1;
    }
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

__attribute__((noinline))
static void run_server_child_loop(int sock_fd, int rdy_fd, const char *cell_path) {
    cap9p_server_t srv;
    if (cap9p_server_init(&srv, cell_path) < 0) _exit(2);
    if (rdy_fd >= 0) {
        char ok = 'R';
        (void)write(rdy_fd, &ok, 1);
        close(rdy_fd);
    }
    while (cap9p_serve_one(&srv, sock_fd) == 0) {}
    cellbin_close_mmap(&srv.pkg_mmap);
    close(sock_fd);
    _exit(0);
}

__attribute__((noinline))
static int read_expected_sha(const char *cell_path, uint8_t expect_sha[32]) {
    cellbin_mmap_t probe_cb;
    if (cellbin_open_mmap(cell_path, &probe_cb) < 0) return -1;
    int32_t target_idx = cellbin_lookup_index(&probe_cb, "pkg/data_042.bin", 16);
    if (target_idx < 0) { cellbin_close_mmap(&probe_cb); return -1; }
    bool ok = cellbin_parse_sha256_prefixed(probe_cb.entries[target_idx].sha256_prefixed, 71U, expect_sha);
    cellbin_close_mmap(&probe_cb);
    return ok ? 0 : -1;
}

// Runs end-to-end hardened cell proof: a CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWNET + cells_seccomp
// sandboxed child mounts and reads its Plan 9 capability tree + zero-copy /pkg binary over AF_UNIX!
static int run_sandboxed_9p_cell_proof(const char *cell_path, uint8_t *stream_buf) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0) return 1;

    pid_t srv_pid = fork();
    if (srv_pid < 0) return 1;
    if (srv_pid == 0) {
        close(sv[1]);
        run_server_child_loop(sv[0], -1, cell_path);
    }
    close(sv[0]);

    pid_t cell_pid = fork();
    if (cell_pid < 0) return 1;
    if (cell_pid == 0) {
        // Isolate namespaces + lock down syscalls via cells_seccomp (network=none, post_pivot=true)!
        (void)syscall((long)CELLS_NR_unshare, 0x10000000 | 0x00020000 | 0x40000000);
        cells_seccomp_policy_t pol = {
            .net_mode       = CELLS_NET_NONE,
            .post_pivot     = true,
            .block_io_uring = true,
        };
        if (cells_seccomp_install(&pol, NULL) < 0) _exit(10);

        // Confirm direct AF_INET socket and mount() are blocked by kernel seccomp-BPF:
        if (socket(AF_INET, SOCK_STREAM, 0) != -1 || errno != EPERM) _exit(11);
        if (syscall((long)CELLS_NR_mount, "tmpfs", "/tmp", "tmpfs", 0UL, NULL) != -1 || errno != EPERM) _exit(12);

        // Mount Plan 9 capability namespace over pre-attached AF_UNIX fd sv[1]!
        uint32_t msize = 0;
        if (c9p_version_attach(sv[1], CAP9P_MAX_MSIZE, &msize) < 0) _exit(13);

        char buf[512];
        uint32_t n = 0;
        const char *p_allow[2] = {"net", "allowlist"};
        if (c9p_walk_read_close(sv[1], 1U, p_allow, 2, buf, sizeof(buf), &n) < 0 || n == 0) _exit(14);

        const char *p_pkg[3] = {"pkg", "bin", "tool_007"};
        if (c9p_walk_read_close(sv[1], 2U, p_pkg, 3, stream_buf, 65536U, &n) < 0 || n != 65536U) _exit(15);

        close(sv[1]);
        _exit(0);
    }
    close(sv[1]);

    int cell_st = 0, srv_st = 0;
    waitpid(cell_pid, &cell_st, 0);
    waitpid(srv_pid, &srv_st, 0);
    if (!WIFEXITED(cell_st) || WEXITSTATUS(cell_st) != 0) {
        printf("SANDBOX_9P_PROOF_FAIL cell_exit=%d\n", WEXITSTATUS(cell_st));
        return 1;
    }
    printf("SANDBOX_9P_PROOF_OK seccomp_locked_cell mounted 9P2000.L (/net/allowlist + 64KiB zero-copy /pkg/bin/tool_007)\n");
    return 0;
}

static uint32_t parse_u32_cli(const char *s) {
    uint32_t v = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10U + (uint32_t)(*s - '0');
        s++;
    }
    return v;
}

int main(int argc, char **argv) {
    if (argc == 4 && strcmp(argv[1], "--serve-fd") == 0) {
        int sock_fd = (int)parse_u32_cli(argv[2]);
        run_server_child_loop(sock_fd, -1, argv[3]);
        return 0;
    }
    if (argc < 2) {
        printf("usage: %s <path-to-32mib.cell> | --serve-fd <fd> <path.cell>\n", argv[0]);
        return 2;
    }
    const char *cell_path = argv[1];

    int sv[2];
    int rdy[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0) return 1;
    if (pipe2(rdy, O_CLOEXEC) < 0) return 1;
    int sndbuf = 524288, rcvbuf = 524288;
    (void)setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    (void)setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    pid_t srv_pid = fork();
    if (srv_pid < 0) return 1;
    if (srv_pid == 0) {
        close(sv[1]);
        close(rdy[0]);
        run_server_child_loop(sv[0], rdy[1], cell_path);
    }
    close(sv[0]);
    close(rdy[1]);

    uint8_t expect_sha[32];
    if (read_expected_sha(cell_path, expect_sha) < 0) {
        printf("CAP9P_FAIL cannot open %s\n", cell_path);
        return 1;
    }

    char rdy_byte = 0;
    if (read_exact(rdy[0], &rdy_byte, 1) < 0) return 1;
    close(rdy[0]);

    // Allocate client-side benchmark buffers AFTER fork so server child BSS stays < 64 KB!
    size_t client_arena_sz = 262144U + 10000U * sizeof(uint64_t);
    uint8_t *client_arena = (uint8_t *)mmap(NULL, client_arena_sz, PROT_READ | PROT_WRITE,
                                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (client_arena == MAP_FAILED) return 1;
    uint8_t  *g_stream_buf = client_arena;
    uint64_t *g_lat        = (uint64_t *)(client_arena + 262144U);

    int cfd = sv[1];

    // 1. Mount (Tversion + Tattach) Latency
    uint64_t m0 = now_ns();
    uint32_t neg_msize = 0;
    if (c9p_version_attach(cfd, CAP9P_MAX_MSIZE, &neg_msize) < 0) return 1;
    uint64_t m1 = now_ns();
    double mount_us = (double)(m1 - m0) / 1000.0;

    // 2. Functional & Capability Security Assertions
    char tbuf[1024];
    uint32_t rlen = 0;

    // (a) Deterministic /clock steering via /ctl
    const char *p_ctl[1] = {"ctl"};
    const char *p_clk[1] = {"clock"};
    if (c9p_walk(cfd, 0U, 1U, p_ctl, 1) < 0) return 1;
    if (c9p_lopen(cfd, 1U, P9_DOTL_RDWR) < 0) return 1;
    if (c9p_write_str(cfd, 1U, "clock freeze 1700000000123") < 0) return 1;
    if (c9p_walk_read_close(cfd, 2U, p_clk, 1, tbuf, sizeof(tbuf) - 1, &rlen) < 0) return 1;
    tbuf[rlen] = '\0';
    if (strcmp(tbuf, "1700000000123\n") != 0) {
        printf("CAP9P_FAIL clock freeze got %s\n", tbuf);
        return 1;
    }
    if (c9p_write_str(cfd, 1U, "clock advance 877") < 0) return 1;
    if (c9p_walk_read_close(cfd, 2U, p_clk, 1, tbuf, sizeof(tbuf) - 1, &rlen) < 0) return 1;
    tbuf[rlen] = '\0';
    if (strcmp(tbuf, "1700000001000\n") != 0) return 1;

    // (b) Monotonic capability limit ratchet: tightening succeeds, raising fails with -EPERM!
    if (c9p_write_str(cfd, 1U, "limit max_pids 256") < 0) return 1;
    if (c9p_write_str(cfd, 1U, "limit max_pids 512") != -EPERM) {
        printf("CAP9P_FAIL monotonic limit ratchet did not return -EPERM\n");
        return 1;
    }

    // (c) /env & /env/PATH read/write
    const char *p_env_var[2] = {"env", "CELLS_TIER"};
    if (c9p_walk_read_close(cfd, 2U, p_env_var, 2, tbuf, sizeof(tbuf) - 1, &rlen) < 0) return 1;
    tbuf[rlen] = '\0';
    if (strcmp(tbuf, "1\n") != 0) return 1;

    // (d) /net/allowlist gateway IP validation (rejects loopback & CGNAT 100.64.0.0/10!) + freeze seal
    const char *p_allow[2] = {"net", "allowlist"};
    if (c9p_walk(cfd, 0U, 3U, p_allow, 2) < 0) return 1;
    if (c9p_lopen(cfd, 3U, P9_DOTL_RDWR) < 0) return 1;
    if (c9p_write_str(cfd, 3U, "https://api.anthropic.com/v1/\n") < 0) return 1;
    if (c9p_write_str(cfd, 3U, "http://127.0.0.1:8080/\n") != -EINVAL) return 1;
    if (c9p_write_str(cfd, 3U, "https://100.64.12.5/meta\n") != -EINVAL) return 1;
    if (c9p_write_str(cfd, 1U, "net freeze") < 0) return 1;
    if (c9p_write_str(cfd, 3U, "https://example.com/\n") != -EPERM) return 1;
    (void)c9p_clunk(cfd, 3U);
    (void)c9p_clunk(cfd, 1U);

    // (e) /pkg/pkg/data_042.bin zero-copy read + SHA-256 verification
    const char *p_pkg42[3] = {"pkg", "pkg", "data_042.bin"};
    if (c9p_walk_read_close(cfd, 4U, p_pkg42, 3, g_stream_buf, 65536U, &rlen) < 0 || rlen != 65536U) {
        printf("CAP9P_FAIL /pkg read len=%u\n", rlen);
        return 1;
    }
    uint8_t got_sha[32];
    ftl_sha256(g_stream_buf, 65536U, got_sha);
    if (memcmp(got_sha, expect_sha, 32) != 0) {
        printf("CAP9P_FAIL /pkg SHA-256 mismatch\n");
        return 1;
    }
    printf("CAP9P_SELF_TEST_OK version=9P2000.L msize=%u ctl_ratchet=OK clock_steer=OK net_cgnat_guard=OK pkg_sha256=OK\n",
           neg_msize);

    // 3. Benchmark A: Full Twalk + Tlopen + Tread + Tclunk roundtrip (/clock & /pkg) across 10,000 ops
    const uint32_t walk_iters = 10000;
    for (uint32_t i = 0; i < walk_iters; ++i) {
        uint64_t t0 = now_ns();
        if (c9p_walk_read_close(cfd, 5U, p_clk, 1, tbuf, 64U, &rlen) < 0) return 1;
        uint64_t t1 = now_ns();
        g_lat[i] = t1 - t0;
    }
    sort_u64(g_lat, walk_iters);
    double walk_clk_p50_us = (double)g_lat[walk_iters / 2] / 1000.0;
    double walk_clk_p95_us = (double)g_lat[(walk_iters * 95) / 100] / 1000.0;
    double walk_clk_p99_us = (double)g_lat[(walk_iters * 99) / 100] / 1000.0;

    // 3-step multi-element Twalk(["pkg","pkg","data_042.bin"]) + Tlopen + Tread(4 KiB) + Tclunk
    const uint32_t pkg_walk_iters = 10000;
    for (uint32_t i = 0; i < pkg_walk_iters; ++i) {
        uint64_t t0 = now_ns();
        if (c9p_walk_read_close(cfd, 6U, p_pkg42, 3, g_stream_buf, 4096U, &rlen) < 0) return 1;
        uint64_t t1 = now_ns();
        g_lat[i] = t1 - t0;
    }
    sort_u64(g_lat, pkg_walk_iters);
    double walk_pkg_p50_us = (double)g_lat[pkg_walk_iters / 2] / 1000.0;
    double walk_pkg_p95_us = (double)g_lat[(pkg_walk_iters * 95) / 100] / 1000.0;

    // 3b. Pipelined Plan 9 Twalk+Tlopen+Tread(4 KiB)+Tclunk batch (/pkg/pkg/data_042.bin)
    for (uint32_t i = 0; i < pkg_walk_iters; ++i) {
        uint64_t t0 = now_ns();
        if (c9p_pipelined_walk_read_close(cfd, 8U, p_pkg42, 3, g_stream_buf, 4096U, &rlen) < 0) return 1;
        uint64_t t1 = now_ns();
        g_lat[i] = t1 - t0;
    }
    sort_u64(g_lat, pkg_walk_iters);
    double pipe_pkg_p50_us = (double)g_lat[pkg_walk_iters / 2] / 1000.0;
    double pipe_pkg_p95_us = (double)g_lat[(pkg_walk_iters * 95) / 100] / 1000.0;

    // 4. Benchmark B: Hot-fid single Tread roundtrip latency (/clock)
    if (c9p_walk(cfd, 0U, 7U, p_clk, 1) < 0 || c9p_lopen(cfd, 7U, P9_DOTL_RDONLY) < 0) return 1;
    for (uint32_t i = 0; i < walk_iters; ++i) {
        uint64_t t0 = now_ns();
        if (c9p_read(cfd, 7U, 0ULL, 64U, tbuf, &rlen) < 0) return 1;
        uint64_t t1 = now_ns();
        g_lat[i] = t1 - t0;
    }
    (void)c9p_clunk(cfd, 7U);
    sort_u64(g_lat, walk_iters);
    double hot_tread_p50_us = (double)g_lat[walk_iters / 2] / 1000.0;
    double hot_tread_p95_us = (double)g_lat[(walk_iters * 95) / 100] / 1000.0;

    // 5. Benchmark C: Zero-Copy /pkg/* Streaming Throughput (4 passes x 32 MiB = 128 MiB streamed via writev)
    static const char *g_dirs[4] = {"bin", "include", "lib", "pkg"};
    static const char *g_pfxs[4] = {"tool_", "hdr_", "mod_", "data_"};
    static const char *g_sfxs[4] = {"", ".h", ".a", ".bin"};
    static const uint32_t g_cnts[4] = {32, 128, 192, 160};

    // Open 16 representative /pkg fids and stream 2,048 x 64 KiB = 128 MiB zero-copy
    for (uint32_t f = 0; f < 16; ++f) {
        char fname[24] = "data_000.bin";
        fname[6] = (char)('0' + ((f / 10U) % 10U));
        fname[7] = (char)('0' + (f % 10U));
        const char *elems[3] = {"pkg", "pkg", fname};
        if (c9p_walk(cfd, 0U, 10U + f, elems, 3) < 0) return 1;
        if (c9p_lopen(cfd, 10U + f, P9_DOTL_RDONLY) < 0) return 1;
    }
    (void)g_dirs; (void)g_pfxs; (void)g_sfxs; (void)g_cnts;

    // Stream 256 MiB using an 8-tag pipelined 9P2000.L readahead window (matching Linux 9p/virtio-9p)
    const uint64_t stream_batches = 512ULL; // 512 batches * (8 * 64 KiB) = 256 MiB!
    uint64_t total_bytes = 0;
    uint8_t req_batch[8U * 23U];
    uint64_t st0 = now_ns();
    for (uint64_t bidx = 0; bidx < stream_batches; ++bidx) {
        for (uint32_t k = 0; k < 8U; ++k) {
            uint8_t *rq = req_batch + k * 23U;
            uint32_t fid = 10U + (uint32_t)(((bidx * 8ULL) + k) & 15ULL);
            p9_put32(rq + 0, 23U);
            rq[4] = P9_TREAD;
            p9_put16(rq + 5, (uint16_t)(100U + k));
            p9_put32(rq + 7, fid);
            p9_put64(rq + 11, 0ULL);
            p9_put32(rq + 19, 65536U);
        }
        if (write_exact(cfd, req_batch, sizeof(req_batch)) < 0) return 1;
        for (uint32_t k = 0; k < 8U; ++k) {
            uint8_t rh[11];
            struct iovec riov[2] = {
                { .iov_base = rh,           .iov_len = 11U },
                { .iov_base = g_stream_buf, .iov_len = 65536U },
            };
            ssize_t got = 0;
            for (;;) {
                got = readv(cfd, riov, 2);
                if (got < 0 && errno == EINTR) continue;
                break;
            }
            if (got < 11) {
                if (got <= 0) return 1;
                if (read_exact(cfd, rh + got, (size_t)(11 - got)) < 0) return 1;
                got = 11;
            }
            if (rh[4] != P9_RREAD) return 1;
            uint32_t n = p9_le32(rh + 7);
            if (n != 65536U) return 1;
            size_t have = (size_t)got - 11U;
            if (n > have && read_exact(cfd, g_stream_buf + have, n - have) < 0) return 1;
            total_bytes += n;
        }
    }
    uint64_t st1 = now_ns();
    double stream_sec = (double)(st1 - st0) / 1e9;
    double stream_mbs = ((double)total_bytes / (1024.0 * 1024.0)) / stream_sec;

    long anon_kb = -1, priv_dirty_kb = -1;
    inspect_server_mem(srv_pid, &anon_kb, &priv_dirty_kb);

    close(cfd);
    int srv_status = 0;
    waitpid(srv_pid, &srv_status, 0);

    printf("BENCH_CAP9P_9P2000L server_struct_bytes=%zu (%.2f KiB < 64 KiB)\n",
           sizeof(cap9p_server_t), (double)sizeof(cap9p_server_t) / 1024.0);
    printf("  namespace_mount_ver_attach:    %.2f us (Tversion + Tattach)\n", mount_us);
    printf("  twalk_lopen_tread_clunk_clk:   p50=%6.2f us   p95=%6.2f us   p99=%6.2f us (4 sequential RPCs/op)\n",
           walk_clk_p50_us, walk_clk_p95_us, walk_clk_p99_us);
    printf("  twalk3_lopen_tread4k_clunk_pkg:p50=%6.2f us   p95=%6.2f us (4 sequential RPCs/op, zero-copy mmap)\n",
           walk_pkg_p50_us, walk_pkg_p95_us);
    printf("  pipelined_walk3_read4k_pkg:    p50=%6.2f us   p95=%6.2f us (1 pipelined 9P2000.L burst)\n",
           pipe_pkg_p50_us, pipe_pkg_p95_us);
    printf("  hot_fid_tread_roundtrip:       p50=%6.2f us   p95=%6.2f us (1 RPC/op)\n",
           hot_tread_p50_us, hot_tread_p95_us);
    printf("  zerocopy_pkg_stream_256mib:    %.1f MiB/s (%.2f GiB/s via writev from CELLBIN mmap)\n",
           stream_mbs, stream_mbs / 1024.0);
    printf("  server_smaps_private_mem:      Anonymous=%ld KB   Private_Dirty=%ld KB\n",
           anon_kb, priv_dirty_kb);

    int proof_rc = run_sandboxed_9p_cell_proof(cell_path, g_stream_buf);
    munmap(client_arena, client_arena_sz);
    return proof_rc;
}
