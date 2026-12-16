/* Adapter for this repository's Animagus library, used unchanged. SHA-3 has
 * no hardware backend on x86-64, so there is one variant per key size. */
#include "animagus.h"
#include "animagus_testvecs.h"
#include "mode_bench.h"

#include <string.h>

static void setkey(animagus_ctx *ctx, const uint8_t *key, size_t key_len)
{
    if (animagus_init_ex(ctx, key, key_len, ANIMAGUS_BACKEND_HARDWARE) !=
        ANIMAGUS_OK) {
        bench_fail("Animagus key setup failed; AES-NI is required");
    }
}

static void setkey_128(void *ctx, const uint8_t *key, size_t message_len)
{
    (void)message_len;
    setkey(ctx, key, 16U);
}

static void setkey_256(void *ctx, const uint8_t *key, size_t message_len)
{
    (void)message_len;
    setkey(ctx, key, 32U);
}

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

static size_t check(const struct animagus_testvec *tv, size_t count)
{
    static uint8_t out[65536];
    static animagus_ctx ctx;
    size_t i;

    for (i = 0; i < count; ++i) {
        size_t len = tv[i].plaintext.len;

        if (len > sizeof(out) || tv[i].tweak.len != ANIMAGUS_TWEAK_SIZE) {
            bench_fail("unexpected Animagus test vector");
        }
        setkey(&ctx, tv[i].key.data, tv[i].key.len);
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

size_t bench_known_answer_tests(void)
{
    return check(animagus_aes128_tv, animagus_aes128_tv_count) +
           check(animagus_aes192_tv, animagus_aes192_tv_count) +
           check(animagus_aes256_tv, animagus_aes256_tv_count);
}

const struct bench_mode bench_modes[] = {
    { "animagus", "software", 128, 16U, 16U, sizeof(animagus_ctx),
      setkey_128, encrypt, decrypt },
    { "animagus", "software", 256, 32U, 16U, sizeof(animagus_ctx),
      setkey_256, encrypt, decrypt },
};
const size_t bench_mode_count = sizeof(bench_modes) / sizeof(bench_modes[0]);
