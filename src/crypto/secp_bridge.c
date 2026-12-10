/* Copyright (C) 2026 OKcontract Pte. Ltd.
 * SPDX-License-Identifier: Apache-2.0 */
#include <string.h>
#include "secp256k1.h"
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
