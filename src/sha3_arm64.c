/*
 * Keccak-f[1600] with the Armv8.2 SHA-3 instructions EOR3, RAX1, XAR and
 * BCAX. Every lane is kept in the low half of its own vector register. The
 * caller checks at run time that the CPU has the instructions.
 */
#include "sha3.h"

#include <arm_neon.h>

/* Allow the instructions in this file only, so that the compiler cannot use
 * them in the portable code. */
#if defined(__clang__)
#define SHA3_TARGET __attribute__((target("sha3")))
#else
#define SHA3_TARGET __attribute__((target("arch=armv8.2-a+sha3")))
#endif

/* BCAX computes x ^ (y & ~z). */
#define CHI_ROW(v, w, x, y, z)                                                \
    do {                                                                      \
        saved = v;                                                            \
        saved2 = w;                                                           \
        v = vbcaxq_u64(v, x, w);                                              \
        w = vbcaxq_u64(w, y, x);                                              \
        x = vbcaxq_u64(x, z, y);                                              \
        y = vbcaxq_u64(y, saved, z);                                          \
        z = vbcaxq_u64(z, saved2, saved);                                     \
    } while (0)

SHA3_TARGET
void animagus_keccak_f1600_arm64(uint64_t state[25],
                                 const uint64_t round_constants[24])
{
    uint64x2_t a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12;
    uint64x2_t a13, a14, a15, a16, a17, a18, a19, a20, a21, a22, a23, a24;
    uint64x2_t c0, c1, c2, c3, c4, d0, d1, d2, d3, d4, saved, saved2;
    size_t round;

    a0 = vdupq_n_u64(state[0]);
    a1 = vdupq_n_u64(state[1]);
    a2 = vdupq_n_u64(state[2]);
    a3 = vdupq_n_u64(state[3]);
    a4 = vdupq_n_u64(state[4]);
    a5 = vdupq_n_u64(state[5]);
    a6 = vdupq_n_u64(state[6]);
    a7 = vdupq_n_u64(state[7]);
    a8 = vdupq_n_u64(state[8]);
    a9 = vdupq_n_u64(state[9]);
    a10 = vdupq_n_u64(state[10]);
    a11 = vdupq_n_u64(state[11]);
    a12 = vdupq_n_u64(state[12]);
    a13 = vdupq_n_u64(state[13]);
    a14 = vdupq_n_u64(state[14]);
    a15 = vdupq_n_u64(state[15]);
    a16 = vdupq_n_u64(state[16]);
    a17 = vdupq_n_u64(state[17]);
    a18 = vdupq_n_u64(state[18]);
    a19 = vdupq_n_u64(state[19]);
    a20 = vdupq_n_u64(state[20]);
    a21 = vdupq_n_u64(state[21]);
    a22 = vdupq_n_u64(state[22]);
    a23 = vdupq_n_u64(state[23]);
    a24 = vdupq_n_u64(state[24]);
    for (round = 0; round < 24U; ++round) {
        /* theta: the column parities; d is added together with rho */
        c0 = veor3q_u64(veor3q_u64(a0, a5, a10), a15, a20);
        c1 = veor3q_u64(veor3q_u64(a1, a6, a11), a16, a21);
        c2 = veor3q_u64(veor3q_u64(a2, a7, a12), a17, a22);
        c3 = veor3q_u64(veor3q_u64(a3, a8, a13), a18, a23);
        c4 = veor3q_u64(veor3q_u64(a4, a9, a14), a19, a24);
        d0 = vrax1q_u64(c4, c1);
        d1 = vrax1q_u64(c0, c2);
        d2 = vrax1q_u64(c1, c3);
        d3 = vrax1q_u64(c2, c4);
        d4 = vrax1q_u64(c3, c0);

        /* theta, rho and pi: XAR adds d and rotates right by 64 minus the
         * rotation of the lane; the order follows the single cycle of pi */
        a0 = veorq_u64(a0, d0);
        saved = a1;
        a1 = vxarq_u64(a6, d1, 20);
        a6 = vxarq_u64(a9, d4, 44);
        a9 = vxarq_u64(a22, d2, 3);
        a22 = vxarq_u64(a14, d4, 25);
        a14 = vxarq_u64(a20, d0, 46);
        a20 = vxarq_u64(a2, d2, 2);
        a2 = vxarq_u64(a12, d2, 21);
        a12 = vxarq_u64(a13, d3, 39);
        a13 = vxarq_u64(a19, d4, 56);
        a19 = vxarq_u64(a23, d3, 8);
        a23 = vxarq_u64(a15, d0, 23);
        a15 = vxarq_u64(a4, d4, 37);
        a4 = vxarq_u64(a24, d4, 50);
        a24 = vxarq_u64(a21, d1, 62);
        a21 = vxarq_u64(a8, d3, 9);
        a8 = vxarq_u64(a16, d1, 19);
        a16 = vxarq_u64(a5, d0, 28);
        a5 = vxarq_u64(a3, d3, 36);
        a3 = vxarq_u64(a18, d3, 43);
        a18 = vxarq_u64(a17, d2, 49);
        a17 = vxarq_u64(a11, d1, 54);
        a11 = vxarq_u64(a7, d2, 58);
        a7 = vxarq_u64(a10, d0, 61);
        a10 = vxarq_u64(saved, d1, 63);

        /* chi */
        CHI_ROW(a0, a1, a2, a3, a4);
        CHI_ROW(a5, a6, a7, a8, a9);
        CHI_ROW(a10, a11, a12, a13, a14);
        CHI_ROW(a15, a16, a17, a18, a19);
        CHI_ROW(a20, a21, a22, a23, a24);

        /* iota */
        a0 = veorq_u64(a0, vdupq_n_u64(round_constants[round]));
    }
    vst1q_lane_u64(&state[0], a0, 0);
    vst1q_lane_u64(&state[1], a1, 0);
    vst1q_lane_u64(&state[2], a2, 0);
    vst1q_lane_u64(&state[3], a3, 0);
    vst1q_lane_u64(&state[4], a4, 0);
    vst1q_lane_u64(&state[5], a5, 0);
    vst1q_lane_u64(&state[6], a6, 0);
    vst1q_lane_u64(&state[7], a7, 0);
    vst1q_lane_u64(&state[8], a8, 0);
    vst1q_lane_u64(&state[9], a9, 0);
    vst1q_lane_u64(&state[10], a10, 0);
    vst1q_lane_u64(&state[11], a11, 0);
    vst1q_lane_u64(&state[12], a12, 0);
    vst1q_lane_u64(&state[13], a13, 0);
    vst1q_lane_u64(&state[14], a14, 0);
    vst1q_lane_u64(&state[15], a15, 0);
    vst1q_lane_u64(&state[16], a16, 0);
    vst1q_lane_u64(&state[17], a17, 0);
    vst1q_lane_u64(&state[18], a18, 0);
    vst1q_lane_u64(&state[19], a19, 0);
    vst1q_lane_u64(&state[20], a20, 0);
    vst1q_lane_u64(&state[21], a21, 0);
    vst1q_lane_u64(&state[22], a22, 0);
    vst1q_lane_u64(&state[23], a23, 0);
    vst1q_lane_u64(&state[24], a24, 0);
}
