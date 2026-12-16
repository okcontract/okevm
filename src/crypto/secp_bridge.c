/* Copyright (C) 2026 OKcontract Pte. Ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#include <string.h>
#include "secp256k1.h"
#include "secp256k1_preallocated.h"
#include "secp256k1_recovery.h"

/* The static context and public recovery operations allocate no heap memory. */
int okevm_secp_recover(const unsigned char hash[32], const unsigned char signature[64],
                      int parity, unsigned char output[64]) {
    secp256k1_ecdsa_recoverable_signature parsed;
    secp256k1_pubkey public_key;
    unsigned char serialized[65];
    size_t length = sizeof(serialized);
    const secp256k1_context *context = secp256k1_context_static;
    if (!secp256k1_ecdsa_recoverable_signature_parse_compact(context, &parsed, signature, parity)) return 0;
    if (!secp256k1_ecdsa_recover(context, &public_key, &parsed, hash)) return 0;
    if (!secp256k1_ec_pubkey_serialize(context, serialized, &length, &public_key, SECP256K1_EC_UNCOMPRESSED)) return 0;
    if (length != sizeof(serialized)) return 0;
    memcpy(output, serialized + 1, 64);
    return 1;
}

/* Test workers supply aligned storage for one signing context. The context
 * does not retain the test scalar or the message passed to a call. */
size_t okevm_test_secp_size(void) {
    return secp256k1_context_preallocated_size(SECP256K1_CONTEXT_NONE);
}

secp256k1_context *okevm_test_secp_init(void *storage) {
    return secp256k1_context_preallocated_create(storage, SECP256K1_CONTEXT_NONE);
}

int okevm_test_secp_public(const secp256k1_context *ctx, const unsigned char key[32],
                           unsigned char output[65]) {
    secp256k1_pubkey pubkey;
    size_t length = 65;
    if (!secp256k1_ec_pubkey_create(ctx, &pubkey, key)) return 0;
    return secp256k1_ec_pubkey_serialize(ctx, output, &length, &pubkey,
                                        SECP256K1_EC_UNCOMPRESSED) && length == 65;
}

int okevm_test_secp_sign(const secp256k1_context *ctx, const unsigned char key[32],
                         const unsigned char hash[32], unsigned char output[64],
                         int *recovery_id) {
    secp256k1_ecdsa_recoverable_signature signature;
    if (!secp256k1_ecdsa_sign_recoverable(ctx, &signature, hash, key, NULL, NULL)) return 0;
    return secp256k1_ecdsa_recoverable_signature_serialize_compact(ctx, output, recovery_id, &signature);
}
