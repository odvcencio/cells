#include "cells_sys_x86_64.h"

/*
 * Zero-Copy `.cell` (`CELLBIN\x01`) Page-Aligned Read-Only Mount Daemon
 * compiled by `ftlc -std=gnu23 -O3 -Wall -Wextra --facts=...`.
 *
 * Mounts an uncompressed 4096-byte page-aligned `CELLBIN\x01` `.cell` artifact
 * directly via `/dev/fuse` (`fusermount3`) with ZERO payload bytes unpacked to
 * disk:
 *   - `mmap(PROT_READ, MAP_SHARED)` maps the `.cell` file at page granularity.
 *   - Parses the 4096-byte `CELLBIN\x01` header and TOC into a static BSS
 *     inode table (zero heap allocations!).
 *   - `FUSE_READ` issues a 2-element `writev` pointing `iov[1]` directly at
 *     `mmap_base + hdr.payload_offset + entry.offset + read_off` — zero
 *     userspace payload buffer copies!
 *   - Exposes a real kernel VFS mountpoint usable immediately as an `overlayfs`
 *     `lowerdir` across any number of concurrent `cells-shim` / `cells-zygote`
 *     instances (`O(1)` attach, `0` payload bytes copied per cell).
 */

struct __attribute__((packed)) cellbin_hdr {
    uint8_t  magic[8];
    uint32_t version;
    uint32_t flags;
    uint64_t alignment;
    uint64_t manifest_offset;
    uint64_t manifest_length;
    uint64_t toc_offset;
    uint64_t toc_size;
    uint64_t entry_count;
    uint64_t payload_offset;
    uint64_t payload_length;
    uint64_t unpacked_bytes;
    uint8_t  merkle_root[32];
    uint8_t  base_abi_hash[32];
};
static_assert(sizeof(struct cellbin_hdr) == 152, "CELLBIN header wire size");

/* Exact Linux kernel FUSE 7.39 ABI structs (verified against /usr/include/linux/fuse.h) */
enum : uint32_t {
    FUSE_OP_LOOKUP       = 1,
    FUSE_OP_FORGET       = 2,
    FUSE_OP_GETATTR      = 3,
    FUSE_OP_READLINK     = 5,
    FUSE_OP_OPEN         = 14,
    FUSE_OP_READ         = 15,
    FUSE_OP_STATFS       = 17,
    FUSE_OP_RELEASE      = 18,
    FUSE_OP_GETXATTR     = 22,
    FUSE_OP_LISTXATTR    = 23,
    FUSE_OP_FLUSH        = 25,
    FUSE_OP_INIT         = 26,
    FUSE_OP_OPENDIR      = 27,
    FUSE_OP_READDIR      = 28,
    FUSE_OP_RELEASEDIR   = 29,
    FUSE_OP_ACCESS       = 34,
    FUSE_OP_DESTROY      = 38,
    FUSE_OP_BATCH_FORGET = 42,

    FOPEN_KEEP_CACHE     = 1U << 1,
};

struct fuse_in_hdr {
    [[maybe_unused]] uint32_t len;
    [[maybe_unused]] uint32_t opcode;
    [[maybe_unused]] uint64_t unique;
    [[maybe_unused]] uint64_t nodeid;
    [[maybe_unused]] uint32_t uid;
    [[maybe_unused]] uint32_t gid;
    [[maybe_unused]] uint32_t pid;
    [[maybe_unused]] uint16_t total_extlen;
    [[maybe_unused]] uint16_t padding;
};
static_assert(sizeof(struct fuse_in_hdr) == 40, "fuse_in_header size");

struct fuse_out_hdr {
    [[maybe_unused]] uint32_t len;
    [[maybe_unused]] int32_t  error;
    [[maybe_unused]] uint64_t unique;
};
static_assert(sizeof(struct fuse_out_hdr) == 16, "fuse_out_header size");

struct fuse_init_in_s {
    [[maybe_unused]] uint32_t major;
    [[maybe_unused]] uint32_t minor;
    [[maybe_unused]] uint32_t max_readahead;
    [[maybe_unused]] uint32_t flags;
    [[maybe_unused]] uint32_t flags2;
    [[maybe_unused]] uint32_t unused[11];
};
static_assert(sizeof(struct fuse_init_in_s) == 64, "fuse_init_in size");

struct fuse_init_out_s {
    [[maybe_unused]] uint32_t major;
    [[maybe_unused]] uint32_t minor;
    [[maybe_unused]] uint32_t max_readahead;
    [[maybe_unused]] uint32_t flags;
    [[maybe_unused]] uint16_t max_background;
    [[maybe_unused]] uint16_t congestion_threshold;
    [[maybe_unused]] uint32_t max_write;
    [[maybe_unused]] uint32_t time_gran;
    [[maybe_unused]] uint16_t max_pages;
    [[maybe_unused]] uint16_t map_alignment;
    [[maybe_unused]] uint32_t flags2;
    [[maybe_unused]] uint32_t max_stack_depth;
    [[maybe_unused]] uint32_t unused[6];
};
static_assert(sizeof(struct fuse_init_out_s) == 64, "fuse_init_out size");

struct fuse_attr_s {
    [[maybe_unused]] uint64_t ino;
    [[maybe_unused]] uint64_t size;
    [[maybe_unused]] uint64_t blocks;
    [[maybe_unused]] uint64_t atime;
    [[maybe_unused]] uint64_t mtime;
    [[maybe_unused]] uint64_t ctime;
    [[maybe_unused]] uint32_t atimensec;
    [[maybe_unused]] uint32_t mtimensec;
    [[maybe_unused]] uint32_t ctimensec;
    [[maybe_unused]] uint32_t mode;
    [[maybe_unused]] uint32_t nlink;
    [[maybe_unused]] uint32_t uid;
    [[maybe_unused]] uint32_t gid;
    [[maybe_unused]] uint32_t rdev;
    [[maybe_unused]] uint32_t blksize;
    [[maybe_unused]] uint32_t flags;
};

struct fuse_entry_out_s {
    [[maybe_unused]] uint64_t nodeid;
    [[maybe_unused]] uint64_t generation;
    [[maybe_unused]] uint64_t entry_valid;
    [[maybe_unused]] uint64_t attr_valid;
    [[maybe_unused]] uint32_t entry_valid_nsec;
    [[maybe_unused]] uint32_t attr_valid_nsec;
    [[maybe_unused]] struct fuse_attr_s attr;
};
static_assert(sizeof(struct fuse_entry_out_s) == 128, "fuse_entry_out size");

struct fuse_attr_out_s {
    [[maybe_unused]] uint64_t attr_valid;
    [[maybe_unused]] uint32_t attr_valid_nsec;
    [[maybe_unused]] uint32_t dummy;
    [[maybe_unused]] struct fuse_attr_s attr;
};
static_assert(sizeof(struct fuse_attr_out_s) == 104, "fuse_attr_out size");

struct fuse_open_out_s {
    [[maybe_unused]] uint64_t fh;
    [[maybe_unused]] uint32_t open_flags;
    [[maybe_unused]] uint32_t padding;
};
static_assert(sizeof(struct fuse_open_out_s) == 16, "fuse_open_out size");

struct fuse_read_in_s {
    [[maybe_unused]] uint64_t fh;
    [[maybe_unused]] uint64_t offset;
    [[maybe_unused]] uint32_t size;
    [[maybe_unused]] uint32_t read_flags;
    [[maybe_unused]] uint64_t lock_owner;
    [[maybe_unused]] uint32_t flags;
    [[maybe_unused]] uint32_t padding;
};
static_assert(sizeof(struct fuse_read_in_s) == 40, "fuse_read_in size");

struct fuse_kstatfs_s {
    [[maybe_unused]] uint64_t blocks;
    [[maybe_unused]] uint64_t bfree;
    [[maybe_unused]] uint64_t bavail;
    [[maybe_unused]] uint64_t files;
    [[maybe_unused]] uint64_t ffree;
    [[maybe_unused]] uint32_t bsize;
    [[maybe_unused]] uint32_t namelen;
    [[maybe_unused]] uint32_t frsize;
    [[maybe_unused]] uint32_t padding;
    [[maybe_unused]] uint32_t spare[6];
};

struct fuse_dirent_s {
    [[maybe_unused]] uint64_t ino;
    [[maybe_unused]] uint64_t off;
    [[maybe_unused]] uint32_t namelen;
    [[maybe_unused]] uint32_t type;
    /* followed by char name[namelen] padded to 8 bytes */
};
static_assert(sizeof(struct fuse_dirent_s) == 24, "fuse_dirent size");

/* Static BSS inode table (zero heap allocations) */
constexpr uint32_t MAX_CELL_NODES = 8192;
constexpr size_t   NAME_POOL_CAP  = 262144;

struct cell_node {
    uint32_t parent;
    uint32_t first_child;
    uint32_t next_sibling;
    uint32_t name_off;
    uint16_t name_len;
    uint16_t target_len;
    uint32_t target_off;
    uint32_t mode;
    uint32_t nlink;
    uint64_t payload_off;
    uint64_t raw_len;
};

static struct cell_node g_nodes[MAX_CELL_NODES];
static uint32_t         g_node_count = 0;
static char             g_name_pool[NAME_POOL_CAP];
static uint32_t         g_name_pool_len = 0;
static const uint8_t   *g_mmap_base = nullptr;
static size_t           g_mmap_size = 0;
static uint64_t         g_payload_offset = 0;
static uint64_t         g_unpacked_bytes = 0;
static uint32_t         g_host_uid = 0;
static uint32_t         g_host_gid = 0;

static uint32_t pool_store(const char *s, size_t len) {
    if (g_name_pool_len + len + 1 > NAME_POOL_CAP) return 0;
    uint32_t off = g_name_pool_len;
    c_memcpy(&g_name_pool[off], s, len);
    g_name_pool[off + len] = '\0';
    g_name_pool_len += (uint32_t)(len + 1);
    return off;
}

static uint32_t find_child_len(uint32_t parent_ino, const char *name, size_t nlen) {
    uint32_t cur = g_nodes[parent_ino].first_child;
    while (cur != 0) {
        if (g_nodes[cur].name_len == nlen) {
            const char *cn = &g_name_pool[g_nodes[cur].name_off];
            bool eq = true;
            for (size_t i = 0; i < nlen; i++) {
                if (cn[i] != name[i]) {
                    eq = false;
                    break;
                }
            }
            if (eq) return cur;
        }
        cur = g_nodes[cur].next_sibling;
    }
    return 0;
}

static uint32_t add_child_node(uint32_t parent_ino, const char *name, size_t nlen, uint32_t mode) {
    if (g_node_count + 1 >= MAX_CELL_NODES) return 0;
    uint32_t ino = ++g_node_count;
    c_memzero(&g_nodes[ino], sizeof(g_nodes[ino]));
    g_nodes[ino].parent = parent_ino;
    g_nodes[ino].name_off = pool_store(name, nlen);
    g_nodes[ino].name_len = (uint16_t)nlen;
    g_nodes[ino].mode = mode;
    g_nodes[ino].nlink = ((mode & K_S_IFMT) == K_S_IFDIR) ? 2U : 1U;
    g_nodes[ino].next_sibling = g_nodes[parent_ino].first_child;
    g_nodes[parent_ino].first_child = ino;
    if ((mode & K_S_IFMT) == K_S_IFDIR) {
        g_nodes[parent_ino].nlink++;
    }
    return ino;
}

static uint32_t ensure_path_node(const char *rel, size_t rel_len, uint32_t leaf_mode) {
    uint32_t parent = 1;
    size_t i = 0;
    while (i < rel_len && rel[i] == '/') i++;
    while (i < rel_len) {
        size_t start = i;
        while (i < rel_len && rel[i] != '/') i++;
        size_t seg_len = i - start;
        while (i < rel_len && rel[i] == '/') i++;
        bool is_last = (i >= rel_len);
        if (seg_len == 0) break;

        uint32_t existing = find_child_len(parent, rel + start, seg_len);
        if (existing != 0) {
            if (is_last) {
                g_nodes[existing].mode = leaf_mode;
            }
            parent = existing;
        } else {
            uint32_t m = is_last ? leaf_mode : (K_S_IFDIR | 0755U);
            uint32_t child = add_child_node(parent, rel + start, seg_len, m);
            if (child == 0) return 0;
            parent = child;
        }
    }
    return parent;
}

/* Minimal zero-alloc JSON TOC scanner for CELLBIN\x01 Entry objects */
static void skip_ws(const char *buf, size_t end, size_t *pos) {
    while (*pos < end) {
        char c = buf[*pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') (*pos)++;
        else break;
    }
}

static bool parse_json_str(const char *buf, size_t end, size_t *pos, char *out, size_t cap, size_t *out_len) {
    skip_ws(buf, end, pos);
    if (*pos >= end || buf[*pos] != '"') return false;
    (*pos)++;
    size_t n = 0;
    while (*pos < end) {
        char c = buf[(*pos)++];
        if (c == '"') {
            if (n < cap) out[n] = '\0';
            *out_len = n;
            return n < cap;
        }
        if (c == '\\' && *pos < end) {
            char esc = buf[(*pos)++];
            switch (esc) {
                case 'n': c = '\n'; break;
                case 'r': c = '\r'; break;
                case 't': c = '\t'; break;
                default:  c = esc;  break;
            }
        }
        if (n + 1 < cap) out[n] = c;
        n++;
    }
    return false;
}

static bool parse_json_u64(const char *buf, size_t end, size_t *pos, uint64_t *out) {
    skip_ws(buf, end, pos);
    if (*pos >= end || buf[*pos] < '0' || buf[*pos] > '9') return false;
    uint64_t v = 0;
    while (*pos < end && buf[*pos] >= '0' && buf[*pos] <= '9') {
        v = v * 10ULL + (uint64_t)(buf[(*pos)++] - '0');
    }
    *out = v;
    return true;
}

static void skip_json_val(const char *buf, size_t end, size_t *pos) {
    skip_ws(buf, end, pos);
    if (*pos >= end) return;
    char c = buf[*pos];
    if (c == '"') {
        char dummy[4];
        size_t dlen = 0;
        (void)parse_json_str(buf, end, pos, dummy, sizeof(dummy), &dlen);
        return;
    }
    int depth = 0;
    while (*pos < end) {
        char ch = buf[*pos];
        if (ch == '"') {
            (*pos)++;
            while (*pos < end) {
                char q = buf[(*pos)++];
                if (q == '\\' && *pos < end) (*pos)++;
                else if (q == '"') break;
            }
            continue;
        }
        if (ch == '{' || ch == '[') depth++;
        else if (ch == '}' || ch == ']') {
            if (depth == 0) return;
            depth--;
        } else if (ch == ',' && depth == 0) {
            return;
        }
        (*pos)++;
    }
}

static bool load_cellbin_toc(const char *toc, size_t toc_len) {
    g_name_pool[0] = '\0';
    g_name_pool_len = 1;
    g_node_count = 1;
    c_memzero(&g_nodes[1], sizeof(g_nodes[1]));
    g_nodes[1].parent = 1;
    g_nodes[1].mode = K_S_IFDIR | 0755U;
    g_nodes[1].nlink = 2;

    size_t pos = 0;
    skip_ws(toc, toc_len, &pos);
    if (pos >= toc_len || toc[pos] != '[') return false;
    pos++;

    while (pos < toc_len) {
        skip_ws(toc, toc_len, &pos);
        if (pos >= toc_len || toc[pos] == ']') break;
        if (toc[pos] == ',') {
            pos++;
            continue;
        }
        if (toc[pos] != '{') return false;
        pos++;

        char path[512] = {0};
        size_t path_len = 0;
        char kind[32] = {0};
        size_t kind_len = 0;
        char target[512] = {0};
        size_t target_len = 0;
        uint64_t mode = 0;
        uint64_t offset = 0;
        uint64_t packed_len = 0;
        uint64_t raw_len = 0;
        bool compressed = false;

        while (pos < toc_len) {
            skip_ws(toc, toc_len, &pos);
            if (pos >= toc_len || toc[pos] == '}') {
                pos++;
                break;
            }
            if (toc[pos] == ',') {
                pos++;
                continue;
            }
            char key[64];
            size_t klen = 0;
            if (!parse_json_str(toc, toc_len, &pos, key, sizeof(key), &klen)) return false;
            skip_ws(toc, toc_len, &pos);
            if (pos >= toc_len || toc[pos] != ':') return false;
            pos++;
            skip_ws(toc, toc_len, &pos);

            if (c_streq(key, "path")) {
                if (!parse_json_str(toc, toc_len, &pos, path, sizeof(path), &path_len)) return false;
            } else if (c_streq(key, "kind")) {
                if (!parse_json_str(toc, toc_len, &pos, kind, sizeof(kind), &kind_len)) return false;
            } else if (c_streq(key, "target")) {
                if (!parse_json_str(toc, toc_len, &pos, target, sizeof(target), &target_len)) return false;
            } else if (c_streq(key, "mode")) {
                (void)parse_json_u64(toc, toc_len, &pos, &mode);
            } else if (c_streq(key, "offset")) {
                (void)parse_json_u64(toc, toc_len, &pos, &offset);
            } else if (c_streq(key, "packed_len")) {
                (void)parse_json_u64(toc, toc_len, &pos, &packed_len);
            } else if (c_streq(key, "raw_len")) {
                (void)parse_json_u64(toc, toc_len, &pos, &raw_len);
            } else if (c_streq(key, "compressed")) {
                if (pos + 4 <= toc_len && toc[pos] == 't') compressed = true;
                skip_json_val(toc, toc_len, &pos);
            } else {
                skip_json_val(toc, toc_len, &pos);
            }
        }

        if (compressed) {
            /* Zero-copy page-aligned mount requires uncompressed extents */
            return false;
        }
        (void)kind_len;
        (void)packed_len;
        if (path_len == 0) continue;

        uint32_t perm = (uint32_t)(mode & 0777ULL);
        if (c_streq(kind, "dir")) {
            if (perm == 0) perm = 0755U;
            if (ensure_path_node(path, path_len, K_S_IFDIR | perm) == 0) return false;
        } else if (c_streq(kind, "symlink")) {
            uint32_t ino = ensure_path_node(path, path_len, K_S_IFLNK | 0777U);
            if (ino == 0) return false;
            g_nodes[ino].target_off = pool_store(target, target_len);
            g_nodes[ino].target_len = (uint16_t)target_len;
            g_nodes[ino].raw_len = target_len;
        } else if (c_streq(kind, "file")) {
            if (perm == 0) perm = 0644U;
            if (g_payload_offset + offset + raw_len > g_mmap_size) return false;
            uint32_t ino = ensure_path_node(path, path_len, K_S_IFREG | perm);
            if (ino == 0) return false;
            g_nodes[ino].payload_off = g_payload_offset + offset;
            g_nodes[ino].raw_len = raw_len;
        }
    }
    return true;
}

static void fill_fuse_attr(uint32_t ino, struct fuse_attr_s *a) {
    c_memzero(a, sizeof(*a));
    const struct cell_node *n = &g_nodes[ino];
    a->ino = ino;
    a->mode = n->mode;
    a->nlink = n->nlink;
    a->uid = g_host_uid;
    a->gid = g_host_gid;
    a->blksize = 4096;
    if ((n->mode & K_S_IFMT) == K_S_IFDIR) {
        a->size = 4096;
        a->blocks = 8;
    } else {
        a->size = n->raw_len;
        a->blocks = (n->raw_len + 511ULL) / 512ULL;
    }
}

static void fuse_reply(int ffd, uint64_t unique, int32_t neg_err, const void *body, size_t body_len) {
    struct fuse_out_hdr oh = {
        .len = (uint32_t)(sizeof(oh) + body_len),
        .error = neg_err,
        .unique = unique,
    };
    if (body && body_len > 0) {
        struct linux_iovec iov[2] = {
            {.iov_base = &oh,  .iov_len = sizeof(oh)},
            {.iov_base = body, .iov_len = body_len},
        };
        (void)sys3(NR_writev, ffd, (long)iov, 2);
    } else {
        (void)sys3(NR_write, ffd, (long)&oh, (long)sizeof(oh));
    }
}

/* Spawn fusermount3 and receive /dev/fuse fd over _FUSE_COMMFD SCM_RIGHTS */
static int mount_via_fusermount3(const char *mountpoint, char **envp) {
    int sv[2] = {-1, -1};
    if (sys4(NR_socketpair, K_AF_UNIX, K_SOCK_STREAM, 0, (long)sv) < 0) return -1;

    long pid = sys5(NR_clone, K_SIGCHLD, 0, 0, 0, 0);
    if (pid < 0) {
        sys1(NR_close, sv[0]);
        sys1(NR_close, sv[1]);
        return -1;
    }
    if (pid == 0) {
        sys1(NR_close, sv[0]);
        char comm_kv[48];
        size_t p = buf_append(comm_kv, sizeof(comm_kv), 0, "_FUSE_COMMFD=");
        (void)buf_append_u64(comm_kv, sizeof(comm_kv), p, (uint64_t)sv[1]);

        const char *new_env[64];
        size_t eo = 0;
        for (size_t i = 0; envp && envp[i] && eo + 2 < 64; i++) {
            if (!c_starts_with(envp[i], "_FUSE_COMMFD=")) {
                new_env[eo++] = envp[i];
            }
        }
        new_env[eo++] = comm_kv;
        new_env[eo] = nullptr;

        const char *args[] = {
            "/usr/bin/fusermount3",
            "-o", "ro,nosuid,nodev,fsname=cellbin,subtype=cellbin",
            "--",
            mountpoint,
            nullptr,
        };
        sys3(NR_execve, (long)"/usr/bin/fusermount3", (long)args, (long)new_env);
        sys3(NR_execve, (long)"/bin/fusermount3", (long)args, (long)new_env);
        sys1(NR_exit_group, 127);
    }

    sys1(NR_close, sv[1]);

    struct cmsg_fd1 {
        [[maybe_unused]] size_t cmsg_len;
        [[maybe_unused]] int    cmsg_level;
        [[maybe_unused]] int    cmsg_type;
        [[maybe_unused]] int    fd;
    };
    struct msghdr_s {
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

    uint8_t dummy[16];
    struct linux_iovec iov = {.iov_base = dummy, .iov_len = sizeof(dummy)};
    alignas(8) uint8_t cbuf[64];
    c_memzero(cbuf, sizeof(cbuf));
    struct msghdr_s msg = {
        .msg_name = nullptr,
        .msg_namelen = 0,
        .msg_iov = &iov,
        .msg_iovlen = 1,
        .msg_control = cbuf,
        .msg_controllen = sizeof(cbuf),
        .msg_flags = 0,
    };

    int fuse_fd = -1;
    long n = sys3(NR_recvmsg, sv[0], (long)&msg, 0x40000000 /* MSG_CMSG_CLOEXEC */);
    if (n > 0 && msg.msg_controllen >= 20) {
        const struct cmsg_fd1 *cm = (const struct cmsg_fd1 *)cbuf;
        if (cm->cmsg_level == 1 && cm->cmsg_type == 1) {
            fuse_fd = cm->fd;
        }
    }
    sys1(NR_close, sv[0]);

    int st = 0;
    sys4(NR_wait4, pid, (long)&st, 0, 0);
    if (st != 0 && fuse_fd >= 0) {
        sys1(NR_close, fuse_fd);
        fuse_fd = -1;
    }
    return fuse_fd;
}

static int parse_i32(const char *s) {
    int v = 0;
    for (size_t i = 0; s[i] >= '0' && s[i] <= '9'; i++) {
        v = v * 10 + (s[i] - '0');
    }
    return v;
}

int main(int argc, char **argv, char **envp) {
    (void)sys5(NR_prctl, K_PR_SET_PDEATHSIG, K_SIGKILL, 0, 0, 0);

    const char *cell_path = nullptr;
    const char *mountpoint = nullptr;
    int ready_fd = -1;

    for (int i = 1; i < argc; i++) {
        if (c_streq(argv[i], "--ready-fd") && i + 1 < argc) {
            ready_fd = parse_i32(argv[++i]);
        } else if (!cell_path) {
            cell_path = argv[i];
        } else if (!mountpoint) {
            mountpoint = argv[i];
        }
    }

    if (!cell_path || !mountpoint) {
        const char usage[] = "usage: cells-cellmount <artifact.cell> <mountpoint> [--ready-fd FD]\n";
        (void)write_all(2, usage, sizeof(usage) - 1);
        return 2;
    }

    g_host_uid = (uint32_t)sys0(NR_getuid);
    g_host_gid = (uint32_t)sys0(NR_getgid);

    long cfd = sys4(NR_openat, K_AT_FDCWD, (long)cell_path, K_O_RDONLY | K_O_CLOEXEC, 0);
    if (cfd < 0) return 1;
    struct linux_stat st;
    if (sys2(NR_fstat, cfd, (long)&st) < 0 || st.st_size < 4096) {
        sys1(NR_close, cfd);
        return 1;
    }
    g_mmap_size = (size_t)st.st_size;
    long mptr = sys6(NR_mmap, 0, (long)g_mmap_size, K_PROT_READ, K_MAP_SHARED, cfd, 0);
    sys1(NR_close, cfd);
    if (mptr < 0 && mptr >= -4095) return 1;
    g_mmap_base = (const uint8_t *)mptr;

    const struct cellbin_hdr *hdr = (const struct cellbin_hdr *)g_mmap_base;
    if (hdr->magic[0] != 'C' || hdr->magic[1] != 'E' || hdr->magic[2] != 'L' || hdr->magic[3] != 'L' ||
        hdr->magic[4] != 'B' || hdr->magic[5] != 'I' || hdr->magic[6] != 'N' || hdr->magic[7] != 1 ||
        hdr->version != 1 || (hdr->flags & 1U) != 0 ||
        (hdr->payload_offset % 4096ULL) != 0 ||
        hdr->toc_offset + hdr->toc_size > g_mmap_size ||
        hdr->payload_offset + hdr->payload_length > g_mmap_size) {
        const char bad[] = "cells-cellmount: invalid or compressed CELLBIN header (require 4096-aligned uncompressed)\n";
        (void)write_all(2, bad, sizeof(bad) - 1);
        return 1;
    }

    g_payload_offset = hdr->payload_offset;
    g_unpacked_bytes = hdr->unpacked_bytes;
    if (!load_cellbin_toc((const char *)(g_mmap_base + hdr->toc_offset), (size_t)hdr->toc_size)) {
        const char bad[] = "cells-cellmount: failed to index CELLBIN TOC\n";
        (void)write_all(2, bad, sizeof(bad) - 1);
        return 1;
    }

    int fuse_fd = mount_via_fusermount3(mountpoint, envp);
    if (fuse_fd < 0) {
        const char bad[] = "cells-cellmount: fusermount3 mount failed\n";
        (void)write_all(2, bad, sizeof(bad) - 1);
        return 1;
    }

    if (ready_fd >= 0) {
        (void)write_all(ready_fd, "OK\n", 3);
        sys1(NR_close, ready_fd);
    }

    static alignas(16) uint8_t req_buf[135168];
    static alignas(8)  uint8_t dir_buf[65536];

    while (true) {
        long rn = sys3(NR_read, fuse_fd, (long)req_buf, (long)sizeof(req_buf));
        if (rn < 0) {
            if (rn == -K_EINTR) continue;
            break; /* ENODEV when unmounted */
        }
        if ((size_t)rn < sizeof(struct fuse_in_hdr)) break;

        const struct fuse_in_hdr *in = (const struct fuse_in_hdr *)req_buf;
        const uint8_t *body = req_buf + sizeof(struct fuse_in_hdr);
        uint32_t ino = (uint32_t)in->nodeid;

        switch (in->opcode) {
            case FUSE_OP_INIT: {
                const struct fuse_init_in_s *ii = (const struct fuse_init_in_s *)body;
                struct fuse_init_out_s io;
                c_memzero(&io, sizeof(io));
                io.major = 7;
                io.minor = (ii->minor < 39U) ? ii->minor : 39U;
                io.max_readahead = 131072;
                io.max_write = 131072;
                io.time_gran = 1;
                fuse_reply(fuse_fd, in->unique, 0, &io, sizeof(io));
                break;
            }
            case FUSE_OP_FORGET:
            case FUSE_OP_BATCH_FORGET:
                /* No reply for FORGET */
                break;
            case FUSE_OP_LOOKUP: {
                if (ino == 0 || ino > g_node_count) {
                    fuse_reply(fuse_fd, in->unique, -K_ENOENT, nullptr, 0);
                    break;
                }
                const char *name = (const char *)body;
                size_t nlen = c_strlen(name);
                uint32_t child = find_child_len(ino, name, nlen);
                if (child == 0) {
                    fuse_reply(fuse_fd, in->unique, -K_ENOENT, nullptr, 0);
                    break;
                }
                struct fuse_entry_out_s eo;
                c_memzero(&eo, sizeof(eo));
                eo.nodeid = child;
                eo.generation = 1;
                eo.entry_valid = 3600;
                eo.attr_valid = 3600;
                fill_fuse_attr(child, &eo.attr);
                fuse_reply(fuse_fd, in->unique, 0, &eo, sizeof(eo));
                break;
            }
            case FUSE_OP_GETATTR: {
                if (ino == 0 || ino > g_node_count) {
                    fuse_reply(fuse_fd, in->unique, -K_ENOENT, nullptr, 0);
                    break;
                }
                struct fuse_attr_out_s ao;
                c_memzero(&ao, sizeof(ao));
                ao.attr_valid = 3600;
                fill_fuse_attr(ino, &ao.attr);
                fuse_reply(fuse_fd, in->unique, 0, &ao, sizeof(ao));
                break;
            }
            case FUSE_OP_READLINK: {
                if (ino == 0 || ino > g_node_count ||
                    (g_nodes[ino].mode & K_S_IFMT) != K_S_IFLNK) {
                    fuse_reply(fuse_fd, in->unique, -K_EINVAL, nullptr, 0);
                    break;
                }
                const char *t = &g_name_pool[g_nodes[ino].target_off];
                fuse_reply(fuse_fd, in->unique, 0, t, g_nodes[ino].target_len);
                break;
            }
            case FUSE_OP_OPEN:
            case FUSE_OP_OPENDIR: {
                if (ino == 0 || ino > g_node_count) {
                    fuse_reply(fuse_fd, in->unique, -K_ENOENT, nullptr, 0);
                    break;
                }
                struct fuse_open_out_s oo = {
                    .fh = ino,
                    .open_flags = (in->opcode == FUSE_OP_OPEN) ? FOPEN_KEEP_CACHE : 0,
                    .padding = 0,
                };
                fuse_reply(fuse_fd, in->unique, 0, &oo, sizeof(oo));
                break;
            }
            case FUSE_OP_READ: {
                if (ino == 0 || ino > g_node_count ||
                    (g_nodes[ino].mode & K_S_IFMT) != K_S_IFREG) {
                    fuse_reply(fuse_fd, in->unique, -K_EISDIR, nullptr, 0);
                    break;
                }
                const struct fuse_read_in_s *ri = (const struct fuse_read_in_s *)body;
                uint64_t fsize = g_nodes[ino].raw_len;
                if (ri->offset >= fsize) {
                    fuse_reply(fuse_fd, in->unique, 0, nullptr, 0);
                    break;
                }
                uint64_t avail = fsize - ri->offset;
                size_t slice_len = (avail < (uint64_t)ri->size) ? (size_t)avail : (size_t)ri->size;
                /* Zero-copy scatter-gather writev directly from mmap'd 4096-aligned CELLBIN pages */
                const void *ptr = g_mmap_base + g_nodes[ino].payload_off + ri->offset;
                fuse_reply(fuse_fd, in->unique, 0, ptr, slice_len);
                break;
            }
            case FUSE_OP_READDIR: {
                if (ino == 0 || ino > g_node_count ||
                    (g_nodes[ino].mode & K_S_IFMT) != K_S_IFDIR) {
                    fuse_reply(fuse_fd, in->unique, -K_ENOTDIR, nullptr, 0);
                    break;
                }
                const struct fuse_read_in_s *ri = (const struct fuse_read_in_s *)body;
                size_t max_out = ri->size;
                if (max_out > sizeof(dir_buf)) max_out = sizeof(dir_buf);
                size_t out_off = 0;
                uint64_t idx = 0;

                for (int dot = 0; dot < 2; dot++) {
                    const char *dn = (dot == 0) ? "." : "..";
                    size_t dn_len = (dot == 0) ? 1 : 2;
                    uint32_t dino = (dot == 0) ? ino : g_nodes[ino].parent;
                    if (idx >= ri->offset) {
                        size_t rec_len = (sizeof(struct fuse_dirent_s) + dn_len + 7ULL) & ~7ULL;
                        if (out_off + rec_len > max_out) goto readdir_done;
                        struct fuse_dirent_s *de = (struct fuse_dirent_s *)(dir_buf + out_off);
                        c_memzero(de, rec_len);
                        de->ino = dino;
                        de->off = idx + 1;
                        de->namelen = (uint32_t)dn_len;
                        de->type = 4; /* DT_DIR */
                        c_memcpy((uint8_t *)de + sizeof(*de), dn, dn_len);
                        out_off += rec_len;
                    }
                    idx++;
                }

                uint32_t cur = g_nodes[ino].first_child;
                while (cur != 0) {
                    if (idx >= ri->offset) {
                        const char *cn = &g_name_pool[g_nodes[cur].name_off];
                        size_t cn_len = g_nodes[cur].name_len;
                        size_t rec_len = (sizeof(struct fuse_dirent_s) + cn_len + 7ULL) & ~7ULL;
                        if (out_off + rec_len > max_out) break;
                        struct fuse_dirent_s *de = (struct fuse_dirent_s *)(dir_buf + out_off);
                        c_memzero(de, rec_len);
                        de->ino = cur;
                        de->off = idx + 1;
                        de->namelen = (uint32_t)cn_len;
                        uint32_t fmt = g_nodes[cur].mode & K_S_IFMT;
                        de->type = (fmt == K_S_IFDIR) ? 4U : ((fmt == K_S_IFLNK) ? 10U : 8U);
                        c_memcpy((uint8_t *)de + sizeof(*de), cn, cn_len);
                        out_off += rec_len;
                    }
                    idx++;
                    cur = g_nodes[cur].next_sibling;
                }
readdir_done:
                fuse_reply(fuse_fd, in->unique, 0, dir_buf, out_off);
                break;
            }
            case FUSE_OP_STATFS: {
                struct fuse_kstatfs_s stfs;
                c_memzero(&stfs, sizeof(stfs));
                stfs.blocks = (g_unpacked_bytes + 4095ULL) / 4096ULL;
                stfs.files = g_node_count;
                stfs.bsize = 4096;
                stfs.frsize = 4096;
                stfs.namelen = 255;
                fuse_reply(fuse_fd, in->unique, 0, &stfs, sizeof(stfs));
                break;
            }
            case FUSE_OP_RELEASE:
            case FUSE_OP_RELEASEDIR:
            case FUSE_OP_FLUSH:
            case FUSE_OP_ACCESS:
                fuse_reply(fuse_fd, in->unique, 0, nullptr, 0);
                break;
            case FUSE_OP_GETXATTR:
            case FUSE_OP_LISTXATTR:
                /* Returning -ENOSYS makes Linux FUSE set fc->no_getxattr=1 (zero future xattr roundtrips!) */
                fuse_reply(fuse_fd, in->unique, -K_ENOSYS, nullptr, 0);
                break;
            case FUSE_OP_DESTROY:
                fuse_reply(fuse_fd, in->unique, 0, nullptr, 0);
                goto done;
            default:
                fuse_reply(fuse_fd, in->unique, -K_ENOSYS, nullptr, 0);
                break;
        }
    }

done:
    sys1(NR_close, fuse_fd);
    sys2(NR_munmap, (long)g_mmap_base, (long)g_mmap_size);
    return 0;
}
