// Zero-Copy CELLBIN\x01 Page-Aligned mmap Reader, TOC Indexer & Content Verifier.
// Matches format/format.go wire layout byte-for-byte.
// Zero heap allocations (verified by ftlc --facts).
#ifndef CELLBIN_VFS_H_
#define CELLBIN_VFS_H_

#include <errno.h>
#include <fcntl.h>
#include <ftl/sha256.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define CELLBIN_HEADER_SIZE       4096ULL
#define CELLBIN_FORMAT_VERSION    1U
#define CELLBIN_MAX_MANIFEST      (64ULL << 20)
#define CELLBIN_MAX_TOC           (64ULL << 20)
#define CELLBIN_MAX_ENTRY_BYTES   (512ULL << 20)
#ifndef CELLBIN_MAX_ENTRIES
#define CELLBIN_MAX_ENTRIES       2048U
#endif

#define CELLBIN_FLAG_GZIP         (1U << 0)
#define CELLBIN_FLAG_CELLPACK     (1U << 1)
#define CELLBIN_FLAG_HUGEPAGE     (1U << 2)

typedef enum : uint8_t {
    CELLBIN_ENTRY_DIR      = 0,
    CELLBIN_ENTRY_FILE     = 1,
    CELLBIN_ENTRY_SYMLINK  = 2,
    CELLBIN_ENTRY_WHITEOUT = 3,
} cellbin_entry_kind_t;

// Wire-decoded 152-byte CELLBIN\x01 header (residing in 4096-byte page 0).
typedef struct {
    uint8_t  magic[8];
    uint32_t version;
    uint32_t flags;
    uint64_t alignment;
    uint64_t manifest_offset;
    uint64_t manifest_length;
    uint64_t entry_toc_offset; // bytes [40..48) per encodeHeader in format.go
    uint64_t entry_toc_size;   // bytes [48..56) per encodeHeader in format.go
    uint64_t entry_count;
    uint64_t payload_offset;
    uint64_t payload_length;
    uint64_t unpacked_bytes;
    uint8_t  merkle_root[32];
    uint8_t  base_abi_hash[32];
} cellbin_header_t;

// Zero-copy view into an mmap'd TOC entry and payload slice (56 bytes/entry).
typedef struct {
    const char          *path;            // points directly into mmap'd TOC JSON
    const char          *target;          // symlink target in mmap'd TOC (if any)
    const char          *sha256_prefixed; // points directly to "sha256:<64hex>" in mmap'd TOC
    uint64_t             offset;          // relative to header.payload_offset
    uint64_t             raw_len;
    uint32_t             path_len;
    uint32_t             target_len;
    uint32_t             mode;
    cellbin_entry_kind_t kind;
    bool                 has_sha256;
    bool                 compressed;
    bool                 page_aligned;
} cellbin_entry_view_t;

typedef struct {
    const uint8_t       *map_base;
    size_t               map_size;
    const uint8_t       *payload_base;
    cellbin_header_t     header;
    uint32_t             entry_count;
    uint32_t             page_aligned_files;
    uint32_t             total_files;
    cellbin_entry_view_t entries[CELLBIN_MAX_ENTRIES];
    uint64_t             verified_bits[(CELLBIN_MAX_ENTRIES + 63U) / 64U];
} cellbin_mmap_t;

static inline uint32_t cellbin_le32(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static inline uint64_t cellbin_le64(const uint8_t *p) {
    return (uint64_t)p[0]
         | ((uint64_t)p[1] << 8)
         | ((uint64_t)p[2] << 16)
         | ((uint64_t)p[3] << 24)
         | ((uint64_t)p[4] << 32)
         | ((uint64_t)p[5] << 40)
         | ((uint64_t)p[6] << 48)
         | ((uint64_t)p[7] << 56);
}

static inline void cellbin_put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static inline void cellbin_put_le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = (uint8_t)(v >> (8 * i));
    }
}

static inline int cellbin_ct_memeq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static inline int cellbin_decode_header(const uint8_t *src, size_t len, cellbin_header_t *out) {
    static const uint8_t k_magic[8] = {'C','E','L','L','B','I','N',0x01};
    if (len < CELLBIN_HEADER_SIZE) {
        return -EINVAL;
    }
    memcpy(out->magic, src + 0, 8);
    if (!cellbin_ct_memeq(out->magic, k_magic, 8)) {
        return -EBADMSG;
    }
    out->version = cellbin_le32(src + 8);
    if (out->version != CELLBIN_FORMAT_VERSION) {
        return -EPROTONOSUPPORT;
    }
    out->flags            = cellbin_le32(src + 12);
    out->alignment        = cellbin_le64(src + 16);
    out->manifest_offset  = cellbin_le64(src + 24);
    out->manifest_length  = cellbin_le64(src + 32);
    out->entry_toc_offset = cellbin_le64(src + 40);
    out->entry_toc_size   = cellbin_le64(src + 48);
    out->entry_count      = cellbin_le64(src + 56);
    out->payload_offset   = cellbin_le64(src + 64);
    out->payload_length   = cellbin_le64(src + 72);
    out->unpacked_bytes   = cellbin_le64(src + 80);
    memcpy(out->merkle_root,   src + 88,  32);
    memcpy(out->base_abi_hash, src + 120, 32);
    return 0;
}

static inline void cellbin_encode_header(uint8_t dst[4096], const cellbin_header_t *h) {
    memset(dst, 0, 4096);
    memcpy(dst + 0, h->magic, 8);
    cellbin_put_le32(dst + 8,  h->version);
    cellbin_put_le32(dst + 12, h->flags);
    cellbin_put_le64(dst + 16, h->alignment);
    cellbin_put_le64(dst + 24, h->manifest_offset);
    cellbin_put_le64(dst + 32, h->manifest_length);
    cellbin_put_le64(dst + 40, h->entry_toc_offset);
    cellbin_put_le64(dst + 48, h->entry_toc_size);
    cellbin_put_le64(dst + 56, h->entry_count);
    cellbin_put_le64(dst + 64, h->payload_offset);
    cellbin_put_le64(dst + 72, h->payload_length);
    cellbin_put_le64(dst + 80, h->unpacked_bytes);
    memcpy(dst + 88,  h->merkle_root,   32);
    memcpy(dst + 120, h->base_abi_hash, 32);
}

static inline int cellbin_slice_cmp(const char *a, size_t alen, const char *b, size_t blen) {
    size_t min_len = (alen < blen) ? alen : blen;
    int c = (min_len > 0) ? memcmp(a, b, min_len) : 0;
    if (c != 0) return c;
    if (alen < blen) return -1;
    if (alen > blen) return 1;
    return 0;
}

static inline bool cellbin_path_is_safe(const char *p, size_t len) {
    if (len == 0 || p[0] == '/') return false;
    if (len == 1 && p[0] == '.') return false;
    size_t seg_start = 0;
    for (size_t i = 0; i <= len; ++i) {
        if (i == len || p[i] == '/') {
            size_t seg_len = i - seg_start;
            if (seg_len == 0) return false;
            if (seg_len == 1 && p[seg_start] == '.') return false;
            if (seg_len == 2 && p[seg_start] == '.' && p[seg_start + 1] == '.') return false;
            seg_start = i + 1;
        } else if ((uint8_t)p[i] < 0x20U || p[i] == '\\') {
            return false;
        }
    }
    return true;
}

static inline int cellbin_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static inline bool cellbin_parse_sha256_prefixed(const char *s, size_t len, uint8_t out[32]) {
    if (len != 71 || memcmp(s, "sha256:", 7) != 0) return false;
    const char *hex = s + 7;
    for (int i = 0; i < 32; ++i) {
        int hi = cellbin_hex_nibble(hex[2 * i + 0]);
        int lo = cellbin_hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static inline void cellbin_skip_ws(const char *buf, size_t end, size_t *pos) {
    while (*pos < end) {
        char c = buf[*pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            (*pos)++;
        } else {
            break;
        }
    }
}

// Parses a non-escaped JSON string slice directly inside the mmap'd TOC buffer.
static inline bool cellbin_json_str(const char *buf, size_t end, size_t *pos,
                                    const char **str_out, uint32_t *len_out) {
    cellbin_skip_ws(buf, end, pos);
    if (*pos >= end || buf[*pos] != '"') return false;
    (*pos)++;
    size_t start = *pos;
    while (*pos < end) {
        char c = buf[*pos];
        if (c == '\\') return false; // fail-closed on escape sequences in sealed paths
        if (c == '"') {
            *str_out = buf + start;
            *len_out = (uint32_t)(*pos - start);
            (*pos)++;
            return true;
        }
        (*pos)++;
    }
    return false;
}

static inline bool cellbin_json_u64(const char *buf, size_t end, size_t *pos, uint64_t *out) {
    cellbin_skip_ws(buf, end, pos);
    if (*pos >= end || buf[*pos] < '0' || buf[*pos] > '9') return false;
    uint64_t v = 0;
    while (*pos < end && buf[*pos] >= '0' && buf[*pos] <= '9') {
        uint64_t d = (uint64_t)(buf[*pos] - '0');
        if (v > (UINT64_MAX - d) / 10ULL) return false;
        v = v * 10ULL + d;
        (*pos)++;
    }
    *out = v;
    return true;
}

static inline bool cellbin_json_bool(const char *buf, size_t end, size_t *pos, bool *out) {
    cellbin_skip_ws(buf, end, pos);
    if (end - *pos >= 4 && memcmp(buf + *pos, "true", 4) == 0) {
        *pos += 4;
        *out = true;
        return true;
    }
    if (end - *pos >= 5 && memcmp(buf + *pos, "false", 5) == 0) {
        *pos += 5;
        *out = false;
        return true;
    }
    return false;
}

static inline bool cellbin_json_skip_value(const char *buf, size_t end, size_t *pos) {
    cellbin_skip_ws(buf, end, pos);
    if (*pos >= end) return false;
    char c = buf[*pos];
    if (c == '"') {
        (*pos)++;
        while (*pos < end) {
            if (buf[*pos] == '\\') {
                *pos += 2;
                continue;
            }
            if (buf[*pos] == '"') {
                (*pos)++;
                return true;
            }
            (*pos)++;
        }
        return false;
    }
    while (*pos < end) {
        char ch = buf[*pos];
        if (ch == ',' || ch == '}' || ch == ']') return true;
        (*pos)++;
    }
    return false;
}

// Single-pass zero-allocation TOC parser over mmap'd JSON Entry array.
static inline int cellbin_parse_toc_inplace(cellbin_mmap_t *cb) {
    const char *buf = (const char *)(cb->map_base + cb->header.entry_toc_offset);
    size_t end = (size_t)cb->header.entry_toc_size;
    size_t pos = 0;

    cellbin_skip_ws(buf, end, &pos);
    if (pos >= end || buf[pos] != '[') return -EBADMSG;
    pos++;

    uint32_t count = 0;
    uint32_t aligned_files = 0;
    uint32_t total_files = 0;
    uint64_t total_unpacked = 0;

    cellbin_skip_ws(buf, end, &pos);
    if (pos < end && buf[pos] == ']') {
        pos++;
        cb->entry_count = 0;
        return (cb->header.entry_count == 0) ? 0 : -EBADMSG;
    }

    while (pos < end) {
        if (count >= CELLBIN_MAX_ENTRIES) return -E2BIG;
        cellbin_skip_ws(buf, end, &pos);
        if (pos >= end || buf[pos] != '{') return -EBADMSG;
        pos++;

        cellbin_entry_view_t ent;
        memset(&ent, 0, sizeof(ent));
        uint64_t packed_len = 0;
        bool have_packed_len = false;
        bool have_path = false;
        bool have_kind = false;

        while (pos < end) {
            const char *key = NULL;
            uint32_t klen = 0;
            if (!cellbin_json_str(buf, end, &pos, &key, &klen)) return -EBADMSG;
            cellbin_skip_ws(buf, end, &pos);
            if (pos >= end || buf[pos] != ':') return -EBADMSG;
            pos++;

            if (klen == 4 && memcmp(key, "path", 4) == 0) {
                if (!cellbin_json_str(buf, end, &pos, &ent.path, &ent.path_len)) return -EBADMSG;
                if (!cellbin_path_is_safe(ent.path, ent.path_len)) return -EINVAL;
                have_path = true;
            } else if (klen == 4 && memcmp(key, "kind", 4) == 0) {
                const char *ks = NULL;
                uint32_t kslen = 0;
                if (!cellbin_json_str(buf, end, &pos, &ks, &kslen)) return -EBADMSG;
                if (kslen == 4 && memcmp(ks, "file", 4) == 0) ent.kind = CELLBIN_ENTRY_FILE;
                else if (kslen == 3 && memcmp(ks, "dir", 3) == 0) ent.kind = CELLBIN_ENTRY_DIR;
                else if (kslen == 7 && memcmp(ks, "symlink", 7) == 0) ent.kind = CELLBIN_ENTRY_SYMLINK;
                else if (kslen == 8 && memcmp(ks, "whiteout", 8) == 0) ent.kind = CELLBIN_ENTRY_WHITEOUT;
                else return -EBADMSG;
                have_kind = true;
            } else if (klen == 4 && memcmp(key, "mode", 4) == 0) {
                uint64_t m = 0;
                if (!cellbin_json_u64(buf, end, &pos, &m) || m > UINT32_MAX) return -EBADMSG;
                ent.mode = (uint32_t)m;
            } else if (klen == 6 && memcmp(key, "target", 6) == 0) {
                if (!cellbin_json_str(buf, end, &pos, &ent.target, &ent.target_len)) return -EBADMSG;
            } else if (klen == 6 && memcmp(key, "offset", 6) == 0) {
                if (!cellbin_json_u64(buf, end, &pos, &ent.offset)) return -EBADMSG;
            } else if (klen == 10 && memcmp(key, "packed_len", 10) == 0) {
                if (!cellbin_json_u64(buf, end, &pos, &packed_len)) return -EBADMSG;
                have_packed_len = true;
            } else if (klen == 7 && memcmp(key, "raw_len", 7) == 0) {
                if (!cellbin_json_u64(buf, end, &pos, &ent.raw_len)) return -EBADMSG;
            } else if (klen == 6 && memcmp(key, "sha256", 6) == 0) {
                const char *hs = NULL;
                uint32_t hslen = 0;
                if (!cellbin_json_str(buf, end, &pos, &hs, &hslen)) return -EBADMSG;
                if (hslen > 0) {
                    if (hslen != 71U || memcmp(hs, "sha256:", 7) != 0) return -EBADMSG;
                    ent.sha256_prefixed = hs;
                    ent.has_sha256 = true;
                }
            } else if (klen == 10 && memcmp(key, "compressed", 10) == 0) {
                if (!cellbin_json_bool(buf, end, &pos, &ent.compressed)) return -EBADMSG;
            } else {
                if (!cellbin_json_skip_value(buf, end, &pos)) return -EBADMSG;
            }

            cellbin_skip_ws(buf, end, &pos);
            if (pos >= end) return -EBADMSG;
            if (buf[pos] == ',') {
                pos++;
                continue;
            }
            if (buf[pos] == '}') {
                pos++;
                break;
            }
            return -EBADMSG;
        }

        if (!have_path || !have_kind) return -EBADMSG;
        if (!have_packed_len) packed_len = ent.raw_len;
        if (packed_len > CELLBIN_MAX_ENTRY_BYTES || ent.raw_len > CELLBIN_MAX_ENTRY_BYTES) {
            return -EFBIG;
        }
        if (count > 0) {
            const cellbin_entry_view_t *prev = &cb->entries[count - 1];
            if (cellbin_slice_cmp(prev->path, prev->path_len, ent.path, ent.path_len) >= 0) {
                return -EINVAL; // duplicate or unsorted TOC rejected fail-closed
            }
        }
        if (ent.kind == CELLBIN_ENTRY_FILE) {
            if (ent.compressed || packed_len != ent.raw_len || !ent.has_sha256) {
                return -EOPNOTSUPP; // zero-copy mmap requires uncompressed file entries
            }
            if (ent.offset > cb->header.payload_length ||
                packed_len > cb->header.payload_length - ent.offset) {
                return -ERANGE;
            }
            if (total_unpacked > UINT64_MAX - ent.raw_len) return -EOVERFLOW;
            total_unpacked += ent.raw_len;
            uint64_t abs_off = cb->header.payload_offset + ent.offset;
            ent.page_aligned = ((abs_off & 4095ULL) == 0ULL);
            if (ent.page_aligned) aligned_files++;
            total_files++;
        }

        cb->entries[count++] = ent;
        cellbin_skip_ws(buf, end, &pos);
        if (pos >= end) return -EBADMSG;
        if (buf[pos] == ',') {
            pos++;
            continue;
        }
        if (buf[pos] == ']') {
            pos++;
            break;
        }
        return -EBADMSG;
    }

    if ((uint64_t)count != cb->header.entry_count) return -EBADMSG;
    if (total_unpacked != cb->header.unpacked_bytes) return -EBADMSG;
    cb->entry_count = count;
    cb->page_aligned_files = aligned_files;
    cb->total_files = total_files;
    return 0;
}

// Opens and mmaps a .cell artifact read-only with 0 heap allocations and 0 disk writes.
static inline int cellbin_open_mmap(const char *path, cellbin_mmap_t *cb) {
    memset(cb, 0, sizeof(*cb));
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;

    struct stat st;
    if (fstat(fd, &st) < 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    if (st.st_size < (off_t)CELLBIN_HEADER_SIZE) {
        close(fd);
        return -EINVAL;
    }

    size_t file_size = (size_t)st.st_size;
    void *mapped = mmap(NULL, file_size, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    if (mapped == MAP_FAILED) {
        return -errno;
    }
    // Hint sequential/willneed on header + TOC pages only; payload pages fault on demand.
    size_t meta_hint = (file_size < (128ULL << 10)) ? file_size : (128ULL << 10);
    (void)madvise(mapped, meta_hint, MADV_WILLNEED);

    cb->map_base = (const uint8_t *)mapped;
    cb->map_size = file_size;

    int rc = cellbin_decode_header(cb->map_base, cb->map_size, &cb->header);
    if (rc < 0) {
        munmap(mapped, file_size);
        cb->map_base = NULL;
        return rc;
    }

    const cellbin_header_t *h = &cb->header;
    if (h->manifest_length > CELLBIN_MAX_MANIFEST ||
        h->entry_toc_size > CELLBIN_MAX_TOC ||
        h->entry_count > CELLBIN_MAX_ENTRIES) {
        munmap(mapped, file_size);
        cb->map_base = NULL;
        return -E2BIG;
    }
    if (h->manifest_offset > file_size || h->manifest_length > file_size - h->manifest_offset ||
        h->entry_toc_offset > file_size || h->entry_toc_size > file_size - h->entry_toc_offset ||
        h->payload_offset > file_size || h->payload_length > file_size - h->payload_offset) {
        munmap(mapped, file_size);
        cb->map_base = NULL;
        return -ERANGE;
    }
    if ((h->payload_offset & 4095ULL) != 0ULL) {
        munmap(mapped, file_size);
        cb->map_base = NULL;
        return -EINVAL;
    }

    cb->payload_base = cb->map_base + h->payload_offset;
    rc = cellbin_parse_toc_inplace(cb);
    if (rc < 0) {
        munmap(mapped, file_size);
        cb->map_base = NULL;
        return rc;
    }
    return 0;
}

static inline void cellbin_close_mmap(cellbin_mmap_t *cb) {
    if (cb->map_base != NULL && cb->map_size > 0) {
        munmap((void *)cb->map_base, cb->map_size);
    }
    cb->map_base = NULL;
    cb->map_size = 0;
}

// O(log N) zero-copy binary search over the sorted mmap'd TOC.
static inline int32_t cellbin_lookup_index(const cellbin_mmap_t *cb, const char *path, size_t path_len) {
    int32_t lo = 0;
    int32_t hi = (int32_t)cb->entry_count - 1;
    while (lo <= hi) {
        int32_t mid = lo + ((hi - lo) >> 1);
        const cellbin_entry_view_t *e = &cb->entries[mid];
        int cmp = cellbin_slice_cmp(e->path, e->path_len, path, path_len);
        if (cmp == 0) return mid;
        if (cmp < 0) lo = mid + 1;
        else hi = mid - 1;
    }
    return -1;
}

static inline size_t cellbin_fmt_octal(uint32_t val, char *dst) {
    if (val == 0) {
        dst[0] = '0';
        return 1;
    }
    char tmp[16];
    size_t n = 0;
    while (val > 0) {
        tmp[n++] = (char)('0' + (val & 7U));
        val >>= 3;
    }
    for (size_t i = 0; i < n; ++i) {
        dst[i] = tmp[n - 1 - i];
    }
    return n;
}

static inline size_t cellbin_fmt_u64(uint64_t val, char *dst) {
    if (val == 0) {
        dst[0] = '0';
        return 1;
    }
    char tmp[24];
    size_t n = 0;
    while (val > 0) {
        tmp[n++] = (char)('0' + (val % 10ULL));
        val /= 10ULL;
    }
    for (size_t i = 0; i < n; ++i) {
        dst[i] = tmp[n - 1 - i];
    }
    return n;
}

// Recomputes exact cells MerkleRoot ("%s|%s|%o|%d|%s|%s\n") with zero heap allocations.
static inline int cellbin_verify_merkle(const cellbin_mmap_t *cb) {
    ftl_sha256_ctx_t ctx;
    ftl_sha256_init(&ctx);

    char line[1024];
    for (uint32_t i = 0; i < cb->entry_count; ++i) {
        const cellbin_entry_view_t *e = &cb->entries[i];
        const char *kstr = "file";
        size_t klen = 4;
        if (e->kind == CELLBIN_ENTRY_DIR) { kstr = "dir"; klen = 3; }
        else if (e->kind == CELLBIN_ENTRY_SYMLINK) { kstr = "symlink"; klen = 7; }
        else if (e->kind == CELLBIN_ENTRY_WHITEOUT) { kstr = "whiteout"; klen = 8; }

        if (klen + e->path_len + e->target_len + 128U > sizeof(line)) {
            return -ENAMETOOLONG;
        }
        size_t p = 0;
        memcpy(line + p, kstr, klen); p += klen;
        line[p++] = '|';
        memcpy(line + p, e->path, e->path_len); p += e->path_len;
        line[p++] = '|';
        p += cellbin_fmt_octal(e->mode, line + p);
        line[p++] = '|';
        p += cellbin_fmt_u64(e->raw_len, line + p);
        line[p++] = '|';
        if (e->has_sha256) {
            memcpy(line + p, e->sha256_prefixed, 71U);
            p += 71U;
        }
        line[p++] = '|';
        if (e->target_len > 0) {
            memcpy(line + p, e->target, e->target_len); p += e->target_len;
        }
        line[p++] = '\n';
        ftl_sha256_update(&ctx, line, p);
    }

    uint8_t got_root[32];
    ftl_sha256_finish(&ctx, got_root);
    return cellbin_ct_memeq(got_root, cb->header.merkle_root, 32) ? 0 : -EBADMSG;
}

// On-demand zero-copy page content verification for one TOC entry.
static inline int cellbin_verify_entry(cellbin_mmap_t *cb, uint32_t idx, bool portable_only) {
    if (idx >= cb->entry_count) return -EINVAL;
    const cellbin_entry_view_t *e = &cb->entries[idx];
    if (e->kind != CELLBIN_ENTRY_FILE) return 0;

    uint64_t mask = 1ULL << (idx & 63U);
    if ((cb->verified_bits[idx >> 6] & mask) != 0ULL) {
        return 0;
    }

    uint8_t expect[32];
    if (!e->has_sha256 || !cellbin_parse_sha256_prefixed(e->sha256_prefixed, 71U, expect)) {
        return -EBADMSG;
    }
    const uint8_t *slice = cb->payload_base + e->offset;
    uint8_t got[32];
    if (portable_only) {
        ftl_sha256_portable(slice, (size_t)e->raw_len, got);
    } else {
        ftl_sha256(slice, (size_t)e->raw_len, got);
    }
    if (!cellbin_ct_memeq(got, expect, 32)) {
        return -EIO; // tamper detected!
    }
    cb->verified_bits[idx >> 6] |= mask;
    return 0;
}

static inline const uint8_t *cellbin_entry_data(cellbin_mmap_t *cb, uint32_t idx,
                                                bool verify_on_demand, uint64_t *len_out) {
    if (idx >= cb->entry_count) return NULL;
    const cellbin_entry_view_t *e = &cb->entries[idx];
    if (e->kind != CELLBIN_ENTRY_FILE) return NULL;
    if (verify_on_demand) {
        if (cellbin_verify_entry(cb, idx, false) < 0) {
            return NULL;
        }
    }
    if (len_out) *len_out = e->raw_len;
    return cb->payload_base + e->offset;
}

static inline int cellbin_verify_all(cellbin_mmap_t *cb, bool portable_only) {
    int rc = cellbin_verify_merkle(cb);
    if (rc < 0) return rc;
    memset(cb->verified_bits, 0, sizeof(cb->verified_bits));
    for (uint32_t i = 0; i < cb->entry_count; ++i) {
        rc = cellbin_verify_entry(cb, i, portable_only);
        if (rc < 0) return rc;
    }
    return 0;
}

#endif // CELLBIN_VFS_H_
