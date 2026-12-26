// Component A: Zero-Copy CELLBIN\x01 Page-Aligned mmap Reader, Generator & Content Verifier.
// Compiled via: ftlc -std=gnu23 -O3 -march=native -Wall -Wextra -I include --facts=cellbin_mmap_facts.json
// Zero heap allocations across the entire binary.

#define _GNU_SOURCE
#include "cellbin_vfs.h"

#include <stdio.h>
#include <sys/resource.h>
#include <time.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int write_all(int fd, const void *buf, size_t len) {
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

typedef struct {
    char     path[48];
    uint32_t path_len;
    uint32_t mode;
    bool     is_dir;
    uint64_t offset;
    uint64_t size;
    uint8_t  sha256[32];
} gen_entry_t;

// Static BSS slabs so --gen uses 0 heap allocations as well.
static gen_entry_t g_gen_entries[520];
static char        g_toc_buf[131072];
static uint8_t     g_file_buf[65536];
static cellbin_mmap_t g_cb;

static size_t append_str(char *dst, size_t pos, const char *s) {
    size_t n = strlen(s);
    memcpy(dst + pos, s, n);
    return pos + n;
}

static size_t append_u64(char *dst, size_t pos, uint64_t v) {
    return pos + cellbin_fmt_u64(v, dst + pos);
}

static void fill_deterministic_payload(uint8_t *dst, size_t len, uint32_t file_idx) {
    uint64_t s = 0x9E3779B97F4A7C15ULL ^ ((uint64_t)file_idx * 0xBF58476D1CE4E5B9ULL);
    uint64_t *w = (uint64_t *)dst;
    size_t words = len >> 3;
    for (size_t i = 0; i < words; ++i) {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        w[i] = s * 0x2545F4914F6CDD1DULL;
    }
}

static void format_3dig(uint32_t idx, char out[3]) {
    out[0] = (char)('0' + ((idx / 100U) % 10U));
    out[1] = (char)('0' + ((idx / 10U) % 10U));
    out[2] = (char)('0' + (idx % 10U));
}

// Generates a real 32 MiB (512 files x 64 KiB + 4 dirs = 516 entries) CELLBIN\x01 .cell file.
// Every file entry starts on a 4096-byte page boundary and matches cells/format.Verify 100%.
static int generate_32mib_cell(const char *out_path) {
    static const char *dirs[4] = {"bin", "include", "lib", "pkg"};
    static const char *prefixes[4] = {"bin/tool_", "include/hdr_", "lib/mod_", "pkg/data_"};
    static const char *suffixes[4] = {"", ".h", ".a", ".bin"};
    static const uint32_t counts[4] = {32, 128, 192, 160}; // sum = 512 files * 64 KiB = 32 MiB
    static const uint32_t modes[4]  = {0755U, 0644U, 0644U, 0644U};

    uint32_t idx = 0;
    uint64_t cur_offset = 0;
    uint32_t file_serial = 0;

    for (int g = 0; g < 4; ++g) {
        // Directory entry precedes its children in lexicographical order ("bin" < "bin/...")
        gen_entry_t *de = &g_gen_entries[idx++];
        memset(de, 0, sizeof(*de));
        de->path_len = (uint32_t)strlen(dirs[g]);
        memcpy(de->path, dirs[g], de->path_len);
        de->mode = 0755U;
        de->is_dir = true;

        size_t pfx_len = strlen(prefixes[g]);
        size_t sfx_len = strlen(suffixes[g]);
        for (uint32_t k = 0; k < counts[g]; ++k) {
            gen_entry_t *fe = &g_gen_entries[idx++];
            memset(fe, 0, sizeof(*fe));
            memcpy(fe->path, prefixes[g], pfx_len);
            format_3dig(k, fe->path + pfx_len);
            if (sfx_len > 0) {
                memcpy(fe->path + pfx_len + 3, suffixes[g], sfx_len);
            }
            fe->path_len = (uint32_t)(pfx_len + 3 + sfx_len);
            fe->path[fe->path_len] = '\0';
            fe->mode = modes[g];
            fe->is_dir = false;
            fe->offset = cur_offset; // 64 KiB is an exact multiple of 4096-byte OS page
            fe->size = 65536ULL;

            fill_deterministic_payload(g_file_buf, 65536U, file_serial++);
            ftl_sha256(g_file_buf, 65536U, fe->sha256);
            cur_offset += 65536ULL;
        }
    }

    const uint32_t total_entries = idx; // 516
    const uint64_t payload_bytes = cur_offset; // 33,554,432 (32 MiB)

    // Compute exact cells MerkleRoot: "%s|%s|%o|%d|%s|%s\n"
    ftl_sha256_ctx_t merkle_ctx;
    ftl_sha256_init(&merkle_ctx);
    char mline[256];
    for (uint32_t i = 0; i < total_entries; ++i) {
        const gen_entry_t *e = &g_gen_entries[i];
        size_t p = 0;
        if (e->is_dir) {
            p = append_str(mline, p, "dir|");
        } else {
            p = append_str(mline, p, "file|");
        }
        memcpy(mline + p, e->path, e->path_len); p += e->path_len;
        mline[p++] = '|';
        p += cellbin_fmt_octal(e->mode, mline + p);
        mline[p++] = '|';
        p = append_u64(mline, p, e->size);
        mline[p++] = '|';
        if (!e->is_dir) {
            p = append_str(mline, p, "sha256:");
            char hex[65];
            ftl_sha256_hex(e->sha256, hex);
            memcpy(mline + p, hex, 64); p += 64;
        }
        mline[p++] = '|';
        mline[p++] = '\n';
        ftl_sha256_update(&merkle_ctx, mline, p);
    }
    uint8_t merkle_root[32];
    ftl_sha256_finish(&merkle_ctx, merkle_root);

    // Compute BaseABIHash matching ComputeBaseABIHash("linux", "amd64", "linux-amd64/v1")
    static const char k_abi_str[] = "linux/amd64:linux-amd64/v1";
    uint8_t base_abi_hash[32];
    ftl_sha256(k_abi_str, sizeof(k_abi_str) - 1, base_abi_hash);

    // Serialize Manifest JSON
    char manifest[512];
    size_t mpos = 0;
    mpos = append_str(manifest, mpos,
        "{\"name\":\"cells-32m-pkg\",\"kind\":\"cell\",\"goos\":\"linux\",\"goarch\":\"amd64\","
        "\"abi\":\"linux-amd64/v1\",\"toolchain\":\"ftlc-0.4.23\","
        "\"profile\":{\"name\":\"dev\",\"max_ram_bytes\":2147483648,\"max_disk_bytes\":2147483648,"
        "\"max_cpu_millis\":8000,\"max_pids\":1024},"
        "\"created_at\":\"2026-12-26T00:00:00Z\",\"entry_count\":");
    mpos = append_u64(manifest, mpos, total_entries);
    mpos = append_str(manifest, mpos, ",\"packed_bytes\":");
    mpos = append_u64(manifest, mpos, payload_bytes);
    mpos = append_str(manifest, mpos, "}");

    // Serialize sorted Entry TOC JSON
    size_t tpos = 0;
    g_toc_buf[tpos++] = '[';
    for (uint32_t i = 0; i < total_entries; ++i) {
        if (i > 0) g_toc_buf[tpos++] = ',';
        const gen_entry_t *e = &g_gen_entries[i];
        tpos = append_str(g_toc_buf, tpos, "{\"path\":\"");
        memcpy(g_toc_buf + tpos, e->path, e->path_len); tpos += e->path_len;
        tpos = append_str(g_toc_buf, tpos, "\",\"kind\":\"");
        tpos = append_str(g_toc_buf, tpos, e->is_dir ? "dir" : "file");
        tpos = append_str(g_toc_buf, tpos, "\",\"mode\":");
        tpos = append_u64(g_toc_buf, tpos, e->mode);
        tpos = append_str(g_toc_buf, tpos, ",\"offset\":");
        tpos = append_u64(g_toc_buf, tpos, e->offset);
        tpos = append_str(g_toc_buf, tpos, ",\"packed_len\":");
        tpos = append_u64(g_toc_buf, tpos, e->size);
        tpos = append_str(g_toc_buf, tpos, ",\"raw_len\":");
        tpos = append_u64(g_toc_buf, tpos, e->size);
        if (!e->is_dir) {
            tpos = append_str(g_toc_buf, tpos, ",\"sha256\":\"sha256:");
            char hex[65];
            ftl_sha256_hex(e->sha256, hex);
            memcpy(g_toc_buf + tpos, hex, 64); tpos += 64;
            g_toc_buf[tpos++] = '"';
        }
        g_toc_buf[tpos++] = '}';
    }
    g_toc_buf[tpos++] = ']';

    uint64_t manifest_off = CELLBIN_HEADER_SIZE;
    uint64_t toc_off = manifest_off + (uint64_t)mpos;
    uint64_t raw_payload_start = toc_off + (uint64_t)tpos;
    uint64_t payload_off = (raw_payload_start + 4095ULL) & ~4095ULL;

    cellbin_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.magic, "CELLBIN\x01", 8);
    hdr.version          = CELLBIN_FORMAT_VERSION;
    hdr.flags            = 0;
    hdr.alignment        = CELLBIN_HEADER_SIZE;
    hdr.manifest_offset  = manifest_off;
    hdr.manifest_length  = (uint64_t)mpos;
    hdr.entry_toc_offset = toc_off;
    hdr.entry_toc_size   = (uint64_t)tpos;
    hdr.entry_count      = total_entries;
    hdr.payload_offset   = payload_off;
    hdr.payload_length   = payload_bytes;
    hdr.unpacked_bytes   = payload_bytes;
    memcpy(hdr.merkle_root,   merkle_root,   32);
    memcpy(hdr.base_abi_hash, base_abi_hash, 32);

    uint8_t page0[4096];
    cellbin_encode_header(page0, &hdr);

    int fd = open(out_path, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;

    int rc = write_all(fd, page0, sizeof(page0));
    if (rc == 0) rc = write_all(fd, manifest, mpos);
    if (rc == 0) rc = write_all(fd, g_toc_buf, tpos);
    if (rc == 0 && payload_off > raw_payload_start) {
        static uint8_t zero_pad[4096];
        rc = write_all(fd, zero_pad, (size_t)(payload_off - raw_payload_start));
    }
    file_serial = 0;
    for (uint32_t i = 0; i < total_entries && rc == 0; ++i) {
        if (g_gen_entries[i].is_dir) continue;
        fill_deterministic_payload(g_file_buf, 65536U, file_serial++);
        rc = write_all(fd, g_file_buf, 65536U);
    }
    close(fd);
    if (rc < 0) return rc;

    char root_hex[65];
    ftl_sha256_hex(merkle_root, root_hex);
    printf("GEN_OK path=%s entries=%u files=512 payload_off=%lu unpacked_mib=32 merkle=sha256:%s\n",
           out_path, total_entries, (unsigned long)payload_off, root_hex);
    return 0;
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

static int run_verify_and_tamper_test(const char *path) {
    int rc = cellbin_open_mmap(path, &g_cb);
    if (rc < 0) {
        printf("VERIFY_FAIL open rc=%d\n", rc);
        return 1;
    }
    rc = cellbin_verify_all(&g_cb, false);
    if (rc < 0) {
        printf("VERIFY_FAIL content rc=%d\n", rc);
        cellbin_close_mmap(&g_cb);
        return 1;
    }
    // Also cross-verify with FTLC built-in portable __ftl_sha256 on entry 0 file
    for (uint32_t i = 0; i < g_cb.entry_count; ++i) {
        if (g_cb.entries[i].kind == CELLBIN_ENTRY_FILE) {
            g_cb.verified_bits[i >> 6] &= ~(1ULL << (i & 63U));
            if (cellbin_verify_entry(&g_cb, i, true) < 0) {
                printf("VERIFY_FAIL portable_sha_mismatch\n");
                cellbin_close_mmap(&g_cb);
                return 1;
            }
            break;
        }
    }

    char root_hex[65];
    ftl_sha256_hex(g_cb.header.merkle_root, root_hex);
    printf("VERIFY_OK path=%s entries=%u page_aligned=%u/%u unpacked_bytes=%lu merkle=sha256:%s\n",
           path, g_cb.entry_count, g_cb.page_aligned_files, g_cb.total_files,
           (unsigned long)g_cb.header.unpacked_bytes, root_hex);
    cellbin_close_mmap(&g_cb);
    return 0;
}

// Tests fail-closed tamper detection on a MAP_PRIVATE copy-on-write page fault (0 disk writes!).
static int run_tamper_self_test(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 1;
    struct stat st;
    if (fstat(fd, &st) < 0) { close(fd); return 1; }
    size_t sz = (size_t)st.st_size;
    uint8_t *priv = (uint8_t *)mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    close(fd);
    if (priv == MAP_FAILED) return 1;

    memset(&g_cb, 0, sizeof(g_cb));
    g_cb.map_base = priv;
    g_cb.map_size = sz;
    if (cellbin_decode_header(priv, sz, &g_cb.header) < 0) { munmap(priv, sz); return 1; }
    g_cb.payload_base = priv + g_cb.header.payload_offset;
    if (cellbin_parse_toc_inplace(&g_cb) < 0) { munmap(priv, sz); return 1; }

    // Flip 1 bit in the first file's payload inside our private CoW page
    uint32_t target_idx = UINT32_MAX;
    for (uint32_t i = 0; i < g_cb.entry_count; ++i) {
        if (g_cb.entries[i].kind == CELLBIN_ENTRY_FILE && g_cb.entries[i].raw_len > 0) {
            target_idx = i;
            break;
        }
    }
    if (target_idx == UINT32_MAX) { munmap(priv, sz); return 1; }
    priv[g_cb.header.payload_offset + g_cb.entries[target_idx].offset] ^= 0x01U;

    int rc = cellbin_verify_entry(&g_cb, target_idx, false);
    munmap(priv, sz);
    if (rc != -EIO) {
        printf("TAMPER_TEST_FAIL expected -EIO got %d\n", rc);
        return 1;
    }
    printf("TAMPER_TEST_OK 1-bit flip rejected fail-closed with -EIO (0 disk writes)\n");
    return 0;
}

static uint64_t g_lat[256];

static int run_benchmarks(const char *path, uint32_t iters) {
    if (iters == 0) iters = 50;
    if (iters > 256) iters = 256;

    // Warmup
    if (cellbin_open_mmap(path, &g_cb) < 0) return 1;
    if (cellbin_verify_all(&g_cb, false) < 0) { cellbin_close_mmap(&g_cb); return 1; }
    uint64_t unpacked = g_cb.header.unpacked_bytes;
    uint32_t n_entries = g_cb.entry_count;
    cellbin_close_mmap(&g_cb);

    // 1. mmap attach + Header decode + zero-copy TOC index
    for (uint32_t it = 0; it < iters; ++it) {
        uint64_t t0 = now_ns();
        if (cellbin_open_mmap(path, &g_cb) < 0) return 1;
        uint64_t t1 = now_ns();
        g_lat[it] = t1 - t0;
        cellbin_close_mmap(&g_cb);
    }
    sort_u64(g_lat, iters);
    double attach_p50_us = (double)g_lat[iters / 2] / 1000.0;
    double attach_p95_us = (double)g_lat[(iters * 95) / 100] / 1000.0;

    // 2. mmap attach + TOC index + MerkleRoot verification + on-demand 1-file (64 KiB) verify
    static const char k_probe_file[] = "pkg/data_042.bin";
    volatile uint8_t sink = 0;
    for (uint32_t it = 0; it < iters; ++it) {
        uint64_t t0 = now_ns();
        if (cellbin_open_mmap(path, &g_cb) < 0) return 1;
        if (cellbin_verify_merkle(&g_cb) < 0) return 1;
        int32_t idx = cellbin_lookup_index(&g_cb, k_probe_file, sizeof(k_probe_file) - 1);
        if (idx < 0) return 1;
        uint64_t flen = 0;
        const uint8_t *ptr = cellbin_entry_data(&g_cb, (uint32_t)idx, true, &flen);
        if (!ptr || flen != 65536ULL) return 1;
        sink ^= ptr[0] ^ ptr[4096];
        uint64_t t1 = now_ns();
        g_lat[it] = t1 - t0;
        cellbin_close_mmap(&g_cb);
    }
    sort_u64(g_lat, iters);
    double ondemand_p50_us = (double)g_lat[iters / 2] / 1000.0;
    double ondemand_p95_us = (double)g_lat[(iters * 95) / 100] / 1000.0;

    // 3. O(log N) TOC binary search latency across all 516 entries x 2000 rounds
    if (cellbin_open_mmap(path, &g_cb) < 0) return 1;
    const uint32_t bsearch_rounds = 2000;
    uint64_t b0 = now_ns();
    uint64_t hit_acc = 0;
    for (uint32_t r = 0; r < bsearch_rounds; ++r) {
        for (uint32_t i = 0; i < n_entries; ++i) {
            int32_t found = cellbin_lookup_index(&g_cb, g_cb.entries[i].path, g_cb.entries[i].path_len);
            hit_acc += (uint64_t)(uint32_t)found;
        }
    }
    uint64_t b1 = now_ns();
    double bsearch_ns = (double)(b1 - b0) / (double)((uint64_t)bsearch_rounds * n_entries);

    // 4. Full 32 MiB zero-copy mmap SHA-256 verification (Intel SHA-NI)
    for (uint32_t it = 0; it < iters; ++it) {
        uint64_t t0 = now_ns();
        if (cellbin_verify_all(&g_cb, false) < 0) return 1;
        uint64_t t1 = now_ns();
        g_lat[it] = t1 - t0;
    }
    sort_u64(g_lat, iters);
    double full_shani_p50_ms = (double)g_lat[iters / 2] / 1000000.0;
    double full_shani_p95_ms = (double)g_lat[(iters * 95) / 100] / 1000000.0;
    double full_shani_gbs = ((double)unpacked / (1024.0 * 1024.0 * 1024.0)) / (full_shani_p50_ms / 1000.0);

    // 5. Full 32 MiB zero-copy mmap SHA-256 verification (portable FTLC __ftl_sha256)
    uint32_t port_iters = (iters > 10) ? 10 : iters;
    for (uint32_t it = 0; it < port_iters; ++it) {
        uint64_t t0 = now_ns();
        if (cellbin_verify_all(&g_cb, true) < 0) return 1;
        uint64_t t1 = now_ns();
        g_lat[it] = t1 - t0;
    }
    sort_u64(g_lat, port_iters);
    double full_port_p50_ms = (double)g_lat[port_iters / 2] / 1000000.0;
    double full_port_mbs = ((double)unpacked / (1024.0 * 1024.0)) / (full_port_p50_ms / 1000.0);

    cellbin_close_mmap(&g_cb);

    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);

    printf("BENCH_CELLBIN_MMAP entries=%u unpacked_mib=%.2f sink=%u\n",
           n_entries, (double)unpacked / (1024.0 * 1024.0), (unsigned)sink + (unsigned)(hit_acc & 1U));
    printf("  mmap_attach_toc_index:         p50=%7.2f us   p95=%7.2f us   disk_writes=0 B\n",
           attach_p50_us, attach_p95_us);
    printf("  attach_merkle_ondemand_64k:    p50=%7.2f us   p95=%7.2f us   disk_writes=0 B\n",
           ondemand_p50_us, ondemand_p95_us);
    printf("  toc_bsearch_lookup_516:        mean=%6.2f ns/op\n",
           bsearch_ns);
    printf("  full_32mib_verify_mmap_shani:  p50=%7.3f ms   p95=%7.3f ms   throughput=%.2f GiB/s   disk_writes=0 B\n",
           full_shani_p50_ms, full_shani_p95_ms, full_shani_gbs);
    printf("  full_32mib_verify_mmap_port:   p50=%7.3f ms   throughput=%.1f MiB/s   disk_writes=0 B\n",
           full_port_p50_ms, full_port_mbs);
    printf("  process_max_rss_kb:            %ld KB (includes mapped 32 MiB pages)\n", ru.ru_maxrss);
    return 0;
}

static uint32_t parse_u32_arg(const char *s) {
    uint32_t v = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10U + (uint32_t)(*s - '0');
        s++;
    }
    return v;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        printf("usage: %s <--gen|--verify|--bench> <path.cell> [iters]\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "--gen") == 0) {
        int rc = generate_32mib_cell(argv[2]);
        return (rc == 0) ? 0 : 1;
    }
    if (strcmp(argv[1], "--verify") == 0) {
        if (run_verify_and_tamper_test(argv[2]) != 0) return 1;
        return run_tamper_self_test(argv[2]);
    }
    if (strcmp(argv[1], "--bench") == 0) {
        uint32_t iters = (argc >= 4) ? parse_u32_arg(argv[3]) : 50U;
        if (run_verify_and_tamper_test(argv[2]) != 0) return 1;
        if (run_tamper_self_test(argv[2]) != 0) return 1;
        return run_benchmarks(argv[2], iters);
    }
    return 2;
}
