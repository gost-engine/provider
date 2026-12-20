/*
 * Copyright (c) 2005-2006 Cryptocom LTD
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on gost_keywrap.h and gost_cryptopro_keybag.h of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * CryptoPro-specific mechanisms (source/cryptopro/): the RFC 4357
 * key wrap and the proprietary PKCS#12 shrouded keybag.
 * NOT part of the public API and not installed. Requires OpenSSL.
 *
 * Each section names the source file that defines what it
 * declares.
 */

#ifndef GOST_CRYPTOPRO_H
#define GOST_CRYPTOPRO_H

#include <openssl/core.h>
#include <gost/crypto.h>

/**********************************************************************
 *    source/cryptopro/cryptopro_keywrap.c: CryptoPro key wrap        *
 *    (RFC 4357)                                                      *
 **********************************************************************/

/*-
 * Diversifies key using random UserKey Material
 * Implements RFC 4357 p 6.5 key diversification algorithm
 *
 * inputKey - 32-byte key to be diversified
 * ukm - 8-byte user key material
 * outputKey - 32-byte buffer to store diversified key
 *
 * Returns 1, and 0 without random bytes for the key masks
 */
int keyDiversifyCryptoPro(gost_ctx *ctx,
    const unsigned char *inputKey,
    const unsigned char *ukm,
    unsigned char *outputKey);

/*-
 * Wraps key using RFC 4357 6.3
 * ctx - gost encryption context, initialized with some S-boxes
 * keyExchangeKey (KEK) 32-byte (256-bit) shared key
 * ukm - 8 byte (64 bit) user key material,
 * sessionKey - 32-byte (256-bit) key to be wrapped
 * wrappedKey - 44-byte buffer to store wrapped key
 *
 * Returns 1, and 0 without random bytes for the key masks
 */
int keyWrapCryptoPro(gost_ctx *ctx,
    const unsigned char *keyExchangeKey,
    const unsigned char *ukm,
    const unsigned char *sessionKey,
    unsigned char *wrappedKey);

/*-
 * Unwraps key using RFC 4357 6.4
 * ctx - gost encryption context, initialized with some S-boxes
 * keyExchangeKey 32-byte shared key
 * wrappedKey - 44-byte key to be unwrapped (concatenation of 8-byte UKM,
 * 32-byte encrypted key and 4-byte MAC)
 *
 * sessionKey - 32-byte buffer to store sessionKey in
 * Returns 1 if key is decrypted successfully, and 0 if MAC doesn't match
 * (sessionKey is then wiped). Returns 0 also without random bytes for the
 * key masks, sessionKey is not written then
 */
int keyUnwrapCryptoPro(gost_ctx *ctx,
    const unsigned char *keyExchangeKey,
    const unsigned char *wrappedKey,
    unsigned char *sessionKey);

/**********************************************************************
 *    source/cryptopro/keybag.c: PKCS#12 shrouded keybag (decode)     *
 **********************************************************************/

/* OID literals -- single source of truth. */
#define OID_PBE_CRYPTOPRO_KEYBAG "1.2.840.113549.1.12.1.80"
#define SN_PBE_CRYPTOPRO_KEYBAG "pbe-cryptopro-keybag"
#define LN_PBE_CRYPTOPRO_KEYBAG "CryptoPro shrouded-keybag PBE"

#define OID_CRYPTOPRO_KEYBAG_UNWRAP "1.2.643.7.1.99.1.1"
#define SN_CRYPTOPRO_KEYBAG_UNWRAP "cryptopro-keybag-unwrap"
#define LN_CRYPTOPRO_KEYBAG_UNWRAP "CryptoPro shrouded-keybag CEK unwrap"

/*
 * OID/NID registration. Resolves both `pbe-cryptopro-keybag` and
 * `cryptopro-keybag-unwrap` into NIDs (creating them if absent, looking
 * them up if `OBJ_create` reports `OBJ_R_OID_EXISTS` from a prior load).
 * Idempotent -- safe to invoke twice in the same process if the provider
 * is loaded under two names. Must be called from `OSSL_provider_init`
 * BEFORE `register_cryptopro_keybag_pbe` because the latter consumes the
 * NIDs cached here.
 */
int bind_cryptopro_keybag_oids(void);

/*
 * PBE algorithm registration. Wires the OID `1.2.840.113549.1.12.1.80`
 * to `EVP_PBE_TYPE_OUTER` with a libcrypto-global keygen that derives K
 * via `legacy_pbe_kdf` from the password+salt+iters in `bagParams`, then
 * injects K and salt[:8] into the `cryptopro-keybag-unwrap` cipher's
 * per-ctx state via `EVP_CipherInit_ex2`. Called from
 * `OSSL_provider_init` after `bind_cryptopro_keybag_oids`. Registration
 * does not fetch the cipher: the keygen fetches it later, when it runs.
 */
int register_cryptopro_keybag_pbe(void);

/*
 * Provider cipher dispatch table for `cryptopro-keybag-unwrap`
 * (NID resolved via OID 1.2.643.7.1.99.1.1). Decrypt-only.
 * Callbacks live in source/cryptopro/keybag.c; this declaration
 * lets ciphers/cipher.c reference the table from its cipher list
 * without seeing the per-ctx struct.
 */
extern const OSSL_DISPATCH cryptopro_keybag_unwrap_cipher_functions[];

#endif /* GOST_CRYPTOPRO_H */
