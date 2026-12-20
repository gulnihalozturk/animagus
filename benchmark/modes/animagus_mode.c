/* Adapter for this repository's Animagus library, used unchanged. SHA-3 has a
 * hardware backend only on AArch64, so on x86-64 there is one variant per key
 * size. */
#include "animagus.h"
#include "animagus_internal.h"
#include "animagus_testvecs.h"
#include "mode_bench.h"

#include <string.h>

static void setkey(animagus_ctx *ctx, const uint8_t *key, size_t key_len,
                   enum sha3_backend sha3)
{
    if (animagus_init_backends(ctx, key, key_len, ANIMAGUS_AES_HARDWARE,
                               sha3) != ANIMAGUS_OK) {
        bench_fail("Animagus key setup failed; the CPU lacks the AES or "
                   "SHA-3 instructions");
    }
}

#define ANIMAGUS_SETKEY(kind, sha3, bits)                                     \
    static void setkey_##kind##_##bits(void *ctx, const uint8_t *key,         \
                                       size_t message_len)                    \
    {                                                                         \
        (void)message_len;                                                    \
        setkey(ctx, key, (bits) / 8U, sha3);                                  \
    }

#ifdef __aarch64__
ANIMAGUS_SETKEY(hw, SHA3_HARDWARE, 128)
ANIMAGUS_SETKEY(hw, SHA3_HARDWARE, 256)
#endif
ANIMAGUS_SETKEY(sw, SHA3_PORTABLE, 128)
ANIMAGUS_SETKEY(sw, SHA3_PORTABLE, 256)

static void encrypt(const void *ctx, uint8_t *dst, const uint8_t *src,
                    size_t len, const uint8_t *tweak)
{
    if (animagus_encrypt(ctx, dst, src, len, tweak) != ANIMAGUS_OK) {
        bench_fail("Animagus encryption failed");
    }
}

static void decrypt(const void *ctx, uint8_t *dst, const uint8_t *src,
                    size_t len, const uint8_t *tweak)
{
    if (animagus_decrypt(ctx, dst, src, len, tweak) != ANIMAGUS_OK) {
        bench_fail("Animagus decryption failed");
    }
}

static size_t check(const struct animagus_testvec *tv, size_t count,
                    enum sha3_backend sha3)
{
    static uint8_t out[65536];
    static animagus_ctx ctx;
    size_t i;

    for (i = 0; i < count; ++i) {
        size_t len = tv[i].plaintext.len;

        if (len > sizeof(out) || tv[i].tweak.len != ANIMAGUS_TWEAK_SIZE) {
            bench_fail("unexpected Animagus test vector");
        }
        setkey(&ctx, tv[i].key.data, tv[i].key.len, sha3);
        encrypt(&ctx, out, tv[i].plaintext.data, len, tv[i].tweak.data);
        if (memcmp(out, tv[i].ciphertext.data, len) != 0) {
            bench_fail("Animagus encryption test vector failed");
        }
        decrypt(&ctx, out, tv[i].ciphertext.data, len, tv[i].tweak.data);
        if (memcmp(out, tv[i].plaintext.data, len) != 0) {
            bench_fail("Animagus decryption test vector failed");
        }
    }
    return count;
}

static size_t check_all(enum sha3_backend sha3)
{
    return check(animagus_aes128_tv, animagus_aes128_tv_count, sha3) +
           check(animagus_aes192_tv, animagus_aes192_tv_count, sha3) +
           check(animagus_aes256_tv, animagus_aes256_tv_count, sha3);
}

size_t bench_known_answer_tests(void)
{
#ifdef __aarch64__
    check_all(SHA3_HARDWARE);
#endif
    return check_all(SHA3_PORTABLE);
}

#define ANIMAGUS_MODE(kind, label, bits)                                      \
    { "animagus", label, bits, (bits) / 8U, ANIMAGUS_TWEAK_SIZE,              \
      sizeof(animagus_ctx), setkey_##kind##_##bits, encrypt, decrypt }

const struct bench_mode bench_modes[] = {
#ifdef __aarch64__
    ANIMAGUS_MODE(hw, "hardware", 128),
    ANIMAGUS_MODE(hw, "hardware", 256),
#endif
    ANIMAGUS_MODE(sw, "software", 128),
    ANIMAGUS_MODE(sw, "software", 256),
};
const size_t bench_mode_count = sizeof(bench_modes) / sizeof(bench_modes[0]);
