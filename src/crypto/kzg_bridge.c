/* Copyright (C) 2026 OKcontract Pte. Ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ckzg.h"

/* Zig owns this opaque context's lifetime. Keep C layout, allocator pairing and
 * partial-load cleanup on the C side; only lengths, bytes and integers cross. */
int okevm_kzg_load(const unsigned char *g1_monomial, size_t g1_monomial_length,
                  const unsigned char *g1_lagrange, size_t g1_lagrange_length,
                  const unsigned char *g2_monomial, size_t g2_monomial_length,
                  void **output) {
    *output = NULL;
    KZGSettings *settings = malloc(sizeof(KZGSettings));
    if (settings == NULL) return C_KZG_MALLOC;
    C_KZG_RET ret = load_trusted_setup(settings, g1_monomial, g1_monomial_length,
        g1_lagrange, g1_lagrange_length, g2_monomial, g2_monomial_length, 0);
    if (ret != C_KZG_OK) {
        /* The upstream loader already freed all partial native allocations. */
        free(settings);
        return ret;
    }
    *output = settings;
    return C_KZG_OK;
}

void okevm_kzg_free(void *context) {
    if (context == NULL) return;
    free_trusted_setup(context);
    free(context);
}

int okevm_kzg_verify(const void *context, const unsigned char commitment[48],
                    const unsigned char z[32], const unsigned char y[32],
                    const unsigned char proof[48], int *valid) {
    Bytes48 commitment_bytes, proof_bytes;
    Bytes32 z_bytes, y_bytes;
    memcpy(commitment_bytes.bytes, commitment, 48);
    memcpy(proof_bytes.bytes, proof, 48);
    memcpy(z_bytes.bytes, z, 32);
    memcpy(y_bytes.bytes, y, 32);
    bool result = false;
    C_KZG_RET ret = verify_kzg_proof(&result, &commitment_bytes, &z_bytes, &y_bytes,
                                   &proof_bytes, context);
    *valid = result ? 1 : 0;
    return ret;
}
