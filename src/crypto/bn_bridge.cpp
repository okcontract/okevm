/* Copyright (C) 2026 OKcontract Pte. Ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#include <mcl/bn.h>
#include <string.h>

/* All coordinates are canonical big-endian Fp elements, checked by Zig before
 * entering this adapter. MCL's *Mod setters alone do not enforce this rule.
 * The initialization is serialized by Zig and the curve is immutable afterward.
 * Ethereum's alt_bn128 is SNARK1, not MCL's different BN254 parameter set. */
extern "C" int okevm_bn_init(void) {
    if (mclBn_init(MCL_BN_SNARK1, MCLBN_COMPILED_TIME_VAR) != 0) return 0;
    mclBn_verifyOrderG1(0); /* G1 has cofactor one. */
    mclBn_verifyOrderG2(1); /* isValid includes the required subgroup check. */
    return 1;
}

static int read_g1(mclBnG1 *point, const unsigned char input[64]) {
    if (mclBnFp_setBigEndianMod(&point->x, input, 32) != 0 ||
        mclBnFp_setBigEndianMod(&point->y, input + 32, 32) != 0) return 0;
    if (mclBnFp_isZero(&point->x) && mclBnFp_isZero(&point->y)) {
        mclBnG1_clear(point);
        return 1;
    }
    mclBnFp_setInt32(&point->z, 1);
    return mclBnG1_isValid(point);
}

static int read_g2(mclBnG2 *point, const unsigned char input[128]) {
    /* Ethereum encodes imaginary then real; MCL stores real then imaginary. */
    if (mclBnFp_setBigEndianMod(&point->x.d[1], input, 32) != 0 ||
        mclBnFp_setBigEndianMod(&point->x.d[0], input + 32, 32) != 0 ||
        mclBnFp_setBigEndianMod(&point->y.d[1], input + 64, 32) != 0 ||
        mclBnFp_setBigEndianMod(&point->y.d[0], input + 96, 32) != 0) return 0;
    if (mclBnFp2_isZero(&point->x) && mclBnFp2_isZero(&point->y)) {
        mclBnG2_clear(point);
        return 1;
    }
    mclBnFp_setInt32(&point->z.d[0], 1);
    mclBnFp_clear(&point->z.d[1]);
    return mclBnG2_isValid(point);
}

static int write_fp(unsigned char output[32], const mclBnFp *value) {
    unsigned char little[32] = {0};
    size_t length = mclBnFp_getLittleEndian(little, sizeof(little), value);
    if (length == 0 || length > sizeof(little)) return 0;
    for (size_t i = 0; i < 32; ++i) output[i] = little[31 - i];
    return 1;
}

static int write_g1(unsigned char output[64], const mclBnG1 *point) {
    if (mclBnG1_isZero(point)) {
        memset(output, 0, 64);
        return 1;
    }
    mclBnG1 normalized;
    mclBnG1_normalize(&normalized, point);
    return write_fp(output, &normalized.x) && write_fp(output + 32, &normalized.y);
}

extern "C" int okevm_bn_add(const unsigned char input[128], unsigned char output[64]) {
    mclBnG1 a, b, result;
    if (!read_g1(&a, input) || !read_g1(&b, input + 64)) return 0;
    mclBnG1_add(&result, &a, &b);
    return write_g1(output, &result) ? 1 : -1;
}

extern "C" int okevm_bn_mul(const unsigned char input[96], unsigned char output[64]) {
    mclBnG1 point, result;
    mclBnFr scalar;
    if (!read_g1(&point, input)) return 0;
    /* Every u256 scalar is allowed; reduction modulo the group order is valid. */
    if (mclBnFr_setBigEndianMod(&scalar, input + 64, 32) != 0) return -1;
    mclBnG1_mul(&result, &point, &scalar);
    return write_g1(output, &result) ? 1 : -1;
}

extern "C" int okevm_bn_pair(const unsigned char *input, size_t length,
                              unsigned char output[32]) {
    mclBnGT product;
    mclBnGT_setInt32(&product, 1);
    for (size_t offset = 0; offset < length; offset += 192) {
        mclBnG1 a;
        mclBnG2 b;
        if (!read_g1(&a, input + offset) || !read_g2(&b, input + offset + 64)) return 0;
        /* Validate both points even when the other is infinity. */
        if (mclBnG1_isZero(&a) || mclBnG2_isZero(&b)) continue;
        mclBnGT value;
        mclBn_millerLoop(&value, &a, &b);
        mclBnGT_mul(&product, &product, &value);
    }
    mclBnGT result;
    mclBn_finalExp(&result, &product);
    memset(output, 0, 32);
    output[31] = mclBnGT_isOne(&result) ? 1 : 0;
    return 1;
}
