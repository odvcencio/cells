// C23 <ftl/sha256.h> wrapper for FTLC built-in SHA-256 runtime + native x86-64 SHA-NI fast-path.
// Zero heap allocations; zero register spills in hardware SHA-NI block loop.
#ifndef FTL_SHA256_H_
#define FTL_SHA256_H_

#include <stddef.h>
#include <stdint.h>
#include <string.h>

// FTLC built-in C runtime SHA-256 symbols (always linked statically by ftlc).
struct __ftl_sha256_ctx {
    unsigned int h[8];
    unsigned long n;
    unsigned char b[64];
};

extern void __ftl_sha256(const void *data, unsigned long len, unsigned char *out);
extern void __ftl_sha256_init(struct __ftl_sha256_ctx *s);
extern void __ftl_sha256_update(struct __ftl_sha256_ctx *s, const void *data, unsigned long len);
extern void __ftl_sha256_finish(struct __ftl_sha256_ctx *s, unsigned char *out);

typedef struct __ftl_sha256_ctx ftl_sha256_ctx_t;

static inline void ftl_sha256_portable(const void *data, size_t len, uint8_t out[32]) {
    __ftl_sha256(data, (unsigned long)len, out);
}

static inline void ftl_sha256_init(ftl_sha256_ctx_t *ctx) {
    __ftl_sha256_init(ctx);
}

static inline void ftl_sha256_update(ftl_sha256_ctx_t *ctx, const void *data, size_t len) {
    __ftl_sha256_update(ctx, data, (unsigned long)len);
}

static inline void ftl_sha256_finish(ftl_sha256_ctx_t *ctx, uint8_t out[32]) {
    __ftl_sha256_finish(ctx, out);
}

#if defined(__x86_64__) && defined(__SHA__)
// Pure register-resident Intel SHA-NI block transform (0 stack spills, 100% XMM resident).
// Processes `num_blocks` 64-byte SHA-256 blocks directly from `data` (e.g., mmap'd pages).
__attribute__((noinline))
static void ftl_sha256_blocks_shani(uint32_t state[8], const uint8_t *data, size_t num_blocks) {
    static const uint32_t k256[64] __attribute__((aligned(16))) = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
        0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
        0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
        0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
        0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
        0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
        0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
        0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
    };
    static const uint8_t bswap_mask[16] __attribute__((aligned(16))) = {
        3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12
    };

    const uint32_t *kp = k256;
    const uint8_t *mp = bswap_mask;

    __asm__ volatile (
        "movdqu  0(%[st]), %%xmm1\n\t"
        "movdqu 16(%[st]), %%xmm2\n\t"
        "movdqa  0(%[mask]), %%xmm10\n\t"
        "pshufd  $0xB1, %%xmm1, %%xmm1\n\t"
        "pshufd  $0x1B, %%xmm2, %%xmm2\n\t"
        "movdqa  %%xmm1, %%xmm3\n\t"
        "palignr $8, %%xmm2, %%xmm1\n\t"       // xmm1 = state0 [a,b,e,f]
        "pblendw $0xF0, %%xmm3, %%xmm2\n\t"    // xmm2 = state1 [c,d,g,h]

        "1:\n\t"
        "movdqa  %%xmm1, %%xmm8\n\t"           // abef_save
        "movdqa  %%xmm2, %%xmm9\n\t"           // cdgh_save

        "movdqu   0(%[p]), %%xmm4\n\t"
        "movdqu  16(%[p]), %%xmm5\n\t"
        "movdqu  32(%[p]), %%xmm6\n\t"
        "movdqu  48(%[p]), %%xmm7\n\t"
        "pshufb  %%xmm10, %%xmm4\n\t"
        "pshufb  %%xmm10, %%xmm5\n\t"
        "pshufb  %%xmm10, %%xmm6\n\t"
        "pshufb  %%xmm10, %%xmm7\n\t"

        // Rounds 0-3
        "movdqa  %%xmm4, %%xmm0\n\t"
        "paddd     0(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm1, %%xmm2\n\t"
        "pshufd  $0x0E, %%xmm0, %%xmm0\n\t"
        "sha256rnds2 %%xmm2, %%xmm1\n\t"

        // Rounds 4-7
        "movdqa  %%xmm5, %%xmm0\n\t"
        "paddd    16(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm1, %%xmm2\n\t"
        "pshufd  $0x0E, %%xmm0, %%xmm0\n\t"
        "sha256rnds2 %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm5, %%xmm4\n\t"

        // Rounds 8-11
        "movdqa  %%xmm6, %%xmm0\n\t"
        "paddd    32(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm1, %%xmm2\n\t"
        "pshufd  $0x0E, %%xmm0, %%xmm0\n\t"
        "sha256rnds2 %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm6, %%xmm5\n\t"

        // Rounds 12-15
        "movdqa  %%xmm7, %%xmm0\n\t"
        "paddd    48(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm1, %%xmm2\n\t"
        "movdqa  %%xmm7, %%xmm3\n\t"
        "palignr $4, %%xmm6, %%xmm3\n\t"
        "paddd   %%xmm3, %%xmm4\n\t"
        "sha256msg2 %%xmm7, %%xmm4\n\t"
        "pshufd  $0x0E, %%xmm0, %%xmm0\n\t"
        "sha256rnds2 %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm7, %%xmm6\n\t"

        // Rounds 16-19
        "movdqa  %%xmm4, %%xmm0\n\t"
        "paddd    64(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm1, %%xmm2\n\t"
        "movdqa  %%xmm4, %%xmm3\n\t"
        "palignr $4, %%xmm7, %%xmm3\n\t"
        "paddd   %%xmm3, %%xmm5\n\t"
        "sha256msg2 %%xmm4, %%xmm5\n\t"
        "pshufd  $0x0E, %%xmm0, %%xmm0\n\t"
        "sha256rnds2 %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm4, %%xmm7\n\t"

        // Rounds 20-23
        "movdqa  %%xmm5, %%xmm0\n\t"
        "paddd    80(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm1, %%xmm2\n\t"
        "movdqa  %%xmm5, %%xmm3\n\t"
        "palignr $4, %%xmm4, %%xmm3\n\t"
        "paddd   %%xmm3, %%xmm6\n\t"
        "sha256msg2 %%xmm5, %%xmm6\n\t"
        "pshufd  $0x0E, %%xmm0, %%xmm0\n\t"
        "sha256rnds2 %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm5, %%xmm4\n\t"

        // Rounds 24-27
        "movdqa  %%xmm6, %%xmm0\n\t"
        "paddd    96(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm1, %%xmm2\n\t"
        "movdqa  %%xmm6, %%xmm3\n\t"
        "palignr $4, %%xmm5, %%xmm3\n\t"
        "paddd   %%xmm3, %%xmm7\n\t"
        "sha256msg2 %%xmm6, %%xmm7\n\t"
        "pshufd  $0x0E, %%xmm0, %%xmm0\n\t"
        "sha256rnds2 %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm6, %%xmm5\n\t"

        // Rounds 28-31
        "movdqa  %%xmm7, %%xmm0\n\t"
        "paddd   112(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm1, %%xmm2\n\t"
        "movdqa  %%xmm7, %%xmm3\n\t"
        "palignr $4, %%xmm6, %%xmm3\n\t"
        "paddd   %%xmm3, %%xmm4\n\t"
        "sha256msg2 %%xmm7, %%xmm4\n\t"
        "pshufd  $0x0E, %%xmm0, %%xmm0\n\t"
        "sha256rnds2 %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm7, %%xmm6\n\t"

        // Rounds 32-35
        "movdqa  %%xmm4, %%xmm0\n\t"
        "paddd   128(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm1, %%xmm2\n\t"
        "movdqa  %%xmm4, %%xmm3\n\t"
        "palignr $4, %%xmm7, %%xmm3\n\t"
        "paddd   %%xmm3, %%xmm5\n\t"
        "sha256msg2 %%xmm4, %%xmm5\n\t"
        "pshufd  $0x0E, %%xmm0, %%xmm0\n\t"
        "sha256rnds2 %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm4, %%xmm7\n\t"

        // Rounds 36-39
        "movdqa  %%xmm5, %%xmm0\n\t"
        "paddd   144(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm1, %%xmm2\n\t"
        "movdqa  %%xmm5, %%xmm3\n\t"
        "palignr $4, %%xmm4, %%xmm3\n\t"
        "paddd   %%xmm3, %%xmm6\n\t"
        "sha256msg2 %%xmm5, %%xmm6\n\t"
        "pshufd  $0x0E, %%xmm0, %%xmm0\n\t"
        "sha256rnds2 %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm5, %%xmm4\n\t"

        // Rounds 40-43
        "movdqa  %%xmm6, %%xmm0\n\t"
        "paddd   160(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm1, %%xmm2\n\t"
        "movdqa  %%xmm6, %%xmm3\n\t"
        "palignr $4, %%xmm5, %%xmm3\n\t"
        "paddd   %%xmm3, %%xmm7\n\t"
        "sha256msg2 %%xmm6, %%xmm7\n\t"
        "pshufd  $0x0E, %%xmm0, %%xmm0\n\t"
        "sha256rnds2 %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm6, %%xmm5\n\t"

        // Rounds 44-47
        "movdqa  %%xmm7, %%xmm0\n\t"
        "paddd   176(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm1, %%xmm2\n\t"
        "movdqa  %%xmm7, %%xmm3\n\t"
        "palignr $4, %%xmm6, %%xmm3\n\t"
        "paddd   %%xmm3, %%xmm4\n\t"
        "sha256msg2 %%xmm7, %%xmm4\n\t"
        "pshufd  $0x0E, %%xmm0, %%xmm0\n\t"
        "sha256rnds2 %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm7, %%xmm6\n\t"

        // Rounds 48-51
        "movdqa  %%xmm4, %%xmm0\n\t"
        "paddd   192(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm1, %%xmm2\n\t"
        "movdqa  %%xmm4, %%xmm3\n\t"
        "palignr $4, %%xmm7, %%xmm3\n\t"
        "paddd   %%xmm3, %%xmm5\n\t"
        "sha256msg2 %%xmm4, %%xmm5\n\t"
        "pshufd  $0x0E, %%xmm0, %%xmm0\n\t"
        "sha256rnds2 %%xmm2, %%xmm1\n\t"
        "sha256msg1 %%xmm4, %%xmm7\n\t"

        // Rounds 52-55
        "movdqa  %%xmm5, %%xmm0\n\t"
        "paddd   208(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm1, %%xmm2\n\t"
        "movdqa  %%xmm5, %%xmm3\n\t"
        "palignr $4, %%xmm4, %%xmm3\n\t"
        "paddd   %%xmm3, %%xmm6\n\t"
        "sha256msg2 %%xmm5, %%xmm6\n\t"
        "pshufd  $0x0E, %%xmm0, %%xmm0\n\t"
        "sha256rnds2 %%xmm2, %%xmm1\n\t"

        // Rounds 56-59
        "movdqa  %%xmm6, %%xmm0\n\t"
        "paddd   224(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm1, %%xmm2\n\t"
        "movdqa  %%xmm6, %%xmm3\n\t"
        "palignr $4, %%xmm5, %%xmm3\n\t"
        "paddd   %%xmm3, %%xmm7\n\t"
        "sha256msg2 %%xmm6, %%xmm7\n\t"
        "pshufd  $0x0E, %%xmm0, %%xmm0\n\t"
        "sha256rnds2 %%xmm2, %%xmm1\n\t"

        // Rounds 60-63
        "movdqa  %%xmm7, %%xmm0\n\t"
        "paddd   240(%[k]), %%xmm0\n\t"
        "sha256rnds2 %%xmm1, %%xmm2\n\t"
        "pshufd  $0x0E, %%xmm0, %%xmm0\n\t"
        "sha256rnds2 %%xmm2, %%xmm1\n\t"

        "paddd   %%xmm8, %%xmm1\n\t"
        "paddd   %%xmm9, %%xmm2\n\t"
        "addq    $64, %[p]\n\t"
        "decq    %[nb]\n\t"
        "jnz     1b\n\t"

        "pshufd  $0x1B, %%xmm1, %%xmm3\n\t"
        "pshufd  $0xB1, %%xmm2, %%xmm4\n\t"
        "movdqa  %%xmm3, %%xmm5\n\t"
        "pblendw $0xF0, %%xmm4, %%xmm5\n\t"
        "palignr $8, %%xmm3, %%xmm4\n\t"
        "movdqu  %%xmm5,  0(%[st])\n\t"
        "movdqu  %%xmm4, 16(%[st])\n\t"
        : [p] "+r"(data), [nb] "+r"(num_blocks)
        : [st] "r"(state), [k] "r"(kp), [mask] "r"(mp)
        : "cc", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10"
    );
}
#endif

static inline void ftl_sha256(const void *data, size_t len, uint8_t out[32]) {
#if defined(__x86_64__) && defined(__SHA__)
    uint32_t state[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    const uint8_t *p = (const uint8_t *)data;
    size_t full_blocks = len >> 6;
    if (full_blocks > 0) {
        ftl_sha256_blocks_shani(state, p, full_blocks);
        p += full_blocks << 6;
    }
    size_t rem = len & 63U;
    uint8_t pad[128];
    memset(pad, 0, sizeof(pad));
    if (rem > 0) {
        memcpy(pad, p, rem);
    }
    pad[rem] = 0x80U;
    size_t pad_blocks = (rem < 56U) ? 1U : 2U;
    uint64_t bit_len = (uint64_t)len * 8ULL;
    size_t len_off = (pad_blocks << 6) - 8U;
    for (int i = 0; i < 8; ++i) {
        pad[len_off + (size_t)i] = (uint8_t)(bit_len >> (56 - 8 * i));
    }
    ftl_sha256_blocks_shani(state, pad, pad_blocks);
    for (int i = 0; i < 8; ++i) {
        uint32_t w = state[i];
        out[4 * i + 0] = (uint8_t)(w >> 24);
        out[4 * i + 1] = (uint8_t)(w >> 16);
        out[4 * i + 2] = (uint8_t)(w >> 8);
        out[4 * i + 3] = (uint8_t)w;
    }
#else
    __ftl_sha256(data, (unsigned long)len, out);
#endif
}

static inline void ftl_sha256_hex(const uint8_t digest[32], char hex_out[65]) {
    static const char lut[16] = {
        '0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'
    };
    for (int i = 0; i < 32; ++i) {
        hex_out[2 * i + 0] = lut[digest[i] >> 4];
        hex_out[2 * i + 1] = lut[digest[i] & 0x0FU];
    }
    hex_out[64] = '\0';
}

#endif // FTL_SHA256_H_
