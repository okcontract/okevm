/* Copyright (C) 2026 OKcontract Pte. Ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "blst.h"

/* Zig checks lengths and canonical 64-byte field encodings before entry.
 * Only byte arrays, sizes and result codes cross this ABI. Scratch is owned
 * by Zig, aligned to uint64_t, and never retained by the backend. */
_Static_assert(_Alignof(blst_p1_affine) <= 8, "G1 scratch alignment");
_Static_assert(_Alignof(blst_p2_affine) <= 8, "G2 scratch alignment");

static int all_zero(const unsigned char *bytes, size_t n) {
    unsigned char combined = 0;
    for (size_t i = 0; i < n; ++i) combined |= bytes[i];
    return combined == 0;
}
static void read_fp(blst_fp *out, const unsigned char *bytes) {
    blst_fp_from_bendian(out, bytes + 16);
}
static void write_fp(unsigned char *out, const blst_fp *value) {
    memset(out, 0, 16);
    blst_bendian_from_fp(out + 16, value);
}
static int read_g1(blst_p1_affine *out, const unsigned char *bytes) {
    if (all_zero(bytes, 128)) { memset(out, 0, sizeof(*out)); return 1; }
    read_fp(&out->x, bytes);
    read_fp(&out->y, bytes + 64);
    return blst_p1_affine_on_curve(out);
}
static int read_g2(blst_p2_affine *out, const unsigned char *bytes) {
    if (all_zero(bytes, 256)) { memset(out, 0, sizeof(*out)); return 1; }
    read_fp(&out->x.fp[0], bytes);
    read_fp(&out->x.fp[1], bytes + 64);
    read_fp(&out->y.fp[0], bytes + 128);
    read_fp(&out->y.fp[1], bytes + 192);
    return blst_p2_affine_on_curve(out);
}
static int subgroup_g1(const blst_p1_affine *p) {
    return blst_p1_affine_is_inf(p) || blst_p1_affine_in_g1(p);
}
static int subgroup_g2(const blst_p2_affine *p) {
    return blst_p2_affine_is_inf(p) || blst_p2_affine_in_g2(p);
}
static void write_g1(unsigned char *out, const blst_p1 *point) {
    if (blst_p1_is_inf(point)) { memset(out, 0, 128); return; }
    blst_p1_affine affine;
    blst_p1_to_affine(&affine, point);
    write_fp(out, &affine.x);
    write_fp(out + 64, &affine.y);
}
static void write_g2(unsigned char *out, const blst_p2 *point) {
    if (blst_p2_is_inf(point)) { memset(out, 0, 256); return; }
    blst_p2_affine affine;
    blst_p2_to_affine(&affine, point);
    write_fp(out, &affine.x.fp[0]);
    write_fp(out + 64, &affine.x.fp[1]);
    write_fp(out + 128, &affine.y.fp[0]);
    write_fp(out + 192, &affine.y.fp[1]);
}

int okevm_bls_add(unsigned int group, const unsigned char *in, unsigned char *out) {
    /* Addition requires curve membership, without a subgroup check. */
    if (group == 1) {
        blst_p1_affine a, b;
        blst_p1 result;
        if (!read_g1(&a, in) || !read_g1(&b, in + 128)) return 0;
        blst_p1_from_affine(&result, &a);
        blst_p1_add_or_double_affine(&result, &result, &b);
        write_g1(out, &result);
    } else if (group == 2) {
        blst_p2_affine a, b;
        blst_p2 result;
        if (!read_g2(&a, in) || !read_g2(&b, in + 256)) return 0;
        blst_p2_from_affine(&result, &a);
        blst_p2_add_or_double_affine(&result, &result, &b);
        write_g2(out, &result);
    } else return -1;
    return 1;
}

size_t okevm_bls_scratch(unsigned int operation, size_t count) {
    size_t per_point, extra = 0;
    if (operation == 12 || operation == 14) {
        per_point = (operation == 12 ? sizeof(blst_p1_affine) : sizeof(blst_p2_affine)) + sizeof(blst_scalar);
        if (count == 0 || count > SIZE_MAX / per_point) return 0;
        if (count != 1)
            extra = operation == 12 ? blst_p1s_mult_pippenger_scratch_sizeof(count) : blst_p2s_mult_pippenger_scratch_sizeof(count);
    } else if (operation == 15) {
        per_point = sizeof(blst_p1_affine) + sizeof(blst_p2_affine) + 2 * sizeof(void *);
    } else return 0;
    if (count == 0 || count > (SIZE_MAX - extra) / per_point) return 0;
    return count * per_point + extra;
}

int okevm_bls_msm(unsigned int group, const unsigned char *in, size_t count,
                 void *work, unsigned char *out) {
    if (group == 1) {
        blst_p1_affine *points = work;
        blst_scalar *scalars = (blst_scalar *)(points + count);
        limb_t *scratch = (limb_t *)(scalars + count);
        for (size_t i = 0; i < count; ++i) {
            if (!read_g1(&points[i], in + 160 * i) || !subgroup_g1(&points[i])) return 0;
            /* Zero after reduction is valid; ignore the boolean return. */
            blst_scalar_from_be_bytes(&scalars[i], in + 160 * i + 128, 32);
        }
        const blst_p1_affine *pointers[2] = {points, NULL};
        const unsigned char *scalar_pointers[2] = {scalars[0].b, NULL};
        blst_p1 result;
        if (count == 1) {
            /* This point has already passed the subgroup check. The reduced
             * scalar lets BLST use its single-point GLV multiplier; its MSM
             * entry instead selects a generic window multiplier for n=1. */
            blst_p1_from_affine(&result, points);
            blst_p1_mult(&result, &result, scalars[0].b, 255);
        } else {
            blst_p1s_mult_pippenger(&result, pointers, count, scalar_pointers, 255, scratch);
        }
        write_g1(out, &result);
    } else if (group == 2) {
        blst_p2_affine *points = work;
        blst_scalar *scalars = (blst_scalar *)(points + count);
        limb_t *scratch = (limb_t *)(scalars + count);
        for (size_t i = 0; i < count; ++i) {
            if (!read_g2(&points[i], in + 288 * i) || !subgroup_g2(&points[i])) return 0;
            blst_scalar_from_be_bytes(&scalars[i], in + 288 * i + 256, 32);
        }
        const blst_p2_affine *pointers[2] = {points, NULL};
        const unsigned char *scalar_pointers[2] = {scalars[0].b, NULL};
        blst_p2 result;
        if (count == 1) {
            blst_p2_from_affine(&result, points);
            blst_p2_mult(&result, &result, scalars[0].b, 255);
        } else {
            blst_p2s_mult_pippenger(&result, pointers, count, scalar_pointers, 255, scratch);
        }
        write_g2(out, &result);
    } else return -1;
    return 1;
}

int okevm_bls_pair(const unsigned char *in, size_t count, void *work, unsigned char out[32]) {
    blst_p1_affine *p = work;
    blst_p2_affine *q = (blst_p2_affine *)(p + count);
    const blst_p1_affine **ps = (const blst_p1_affine **)(q + count);
    const blst_p2_affine **qs = (const blst_p2_affine **)(ps + count);
    size_t active = 0;
    for (size_t i = 0; i < count; ++i) {
        /* Validate both points even when their pairing is the identity. */
        if (!read_g1(&p[active], in + 384 * i) || !read_g2(&q[active], in + 384 * i + 128)
            || !subgroup_g1(&p[active]) || !subgroup_g2(&q[active])) return 0;
        if (blst_p1_affine_is_inf(&p[active]) || blst_p2_affine_is_inf(&q[active])) continue;
        ps[active] = &p[active]; qs[active] = &q[active]; ++active;
    }
    memset(out, 0, 32);
    if (active == 0) { out[31] = 1; return 1; }
    blst_fp12 product, result;
    blst_miller_loop_n(&product, qs, ps, active);
    blst_final_exp(&result, &product);
    out[31] = blst_fp12_is_one(&result) ? 1 : 0;
    return 1;
}

int okevm_bls_map(unsigned int group, const unsigned char *in, unsigned char *out) {
    if (group == 1) {
        blst_fp u;
        blst_p1 result;
        read_fp(&u, in);
        blst_map_to_g1(&result, &u, NULL);
        write_g1(out, &result);
    } else if (group == 2) {
        blst_fp2 u;
        blst_p2 result;
        read_fp(&u.fp[0], in);
        read_fp(&u.fp[1], in + 64);
        blst_map_to_g2(&result, &u, NULL);
        write_g2(out, &result);
    } else return -1;
    return 1;
}
