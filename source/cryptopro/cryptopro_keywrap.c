/*
 * Copyright (c) 2005-2006 Cryptocom LTD
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on gost_keywrap.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * Implementation of CryptoPro key wrap algorithm, as defined in
 * RFC 4357 p 6.3 and 6.4.
 */

#include <string.h>
#include <openssl/crypto.h>
#include <gost/cryptopro.h>
#include <gost/crypto.h>

/*-
 * Diversifies key using random UserKey Material
 * Implements RFC 4357 p 6.5 key diversification algorithm
 *
 * inputKey - 32byte key to be diversified
 * ukm - 8byte user key material
 * outputKey - 32byte buffer to store diversified key
 *
 */
int keyDiversifyCryptoPro(gost_ctx *ctx, const unsigned char *inputKey,
                          const unsigned char *ukm, unsigned char *outputKey)
{
    int i, ret = 1;
    memcpy(outputKey, inputKey, 32);
    for (i = 0; i < 8; i++) {
        u4 s1 = 0;
        u4 s2 = 0;
        int j, mask;
        unsigned char S[8];
        /* Make array of integers from key */
        /* Compute IV S */
        for (j = 0, mask = 1; j < 8; j++, mask <<= 1) {
            u4 k;
            k = ((u4) outputKey[4 * j]) | ((u4) outputKey[4 * j + 1] << 8) |
                ((u4) outputKey[4 * j + 2] << 16) | ((u4) outputKey[4 * j + 3] << 24);
            if (mask & ukm[i]) {
                s1 += k;
            } else {
                s2 += k;
            }
        }
        S[0] = (unsigned char)(s1 & 0xff);
        S[1] = (unsigned char)((s1 >> 8) & 0xff);
        S[2] = (unsigned char)((s1 >> 16) & 0xff);
        S[3] = (unsigned char)((s1 >> 24) & 0xff);
        S[4] = (unsigned char)(s2 & 0xff);
        S[5] = (unsigned char)((s2 >> 8) & 0xff);
        S[6] = (unsigned char)((s2 >> 16) & 0xff);
        S[7] = (unsigned char)((s2 >> 24) & 0xff);
        if (!gost_key(ctx, outputKey))
            ret = 0;
        gost_enc_cfb(ctx, S, outputKey, outputKey, 4);
        OPENSSL_cleanse(S, sizeof(S));
    }
    return ret;
}

/*-
 * Wraps key using RFC 4357 6.3
 * ctx - gost encryption context, initialized with some S-boxes
 * keyExchangeKey (KEK) 32-byte (256-bit) shared key
 * ukm - 8 byte (64 bit) user key material,
 * sessionKey - 32-byte (256-bit) key to be wrapped
 * wrappedKey - 44-byte buffer to store wrapped key
 */

int keyWrapCryptoPro(gost_ctx *ctx, const unsigned char *keyExchangeKey,
                     const unsigned char *ukm,
                     const unsigned char *sessionKey,
                     unsigned char *wrappedKey)
{
    unsigned char kek_ukm[32];
    int ret = 0;

    if (keyDiversifyCryptoPro(ctx, keyExchangeKey, ukm, kek_ukm) > 0
        && gost_key(ctx, kek_ukm) > 0) {
        memcpy(wrappedKey, ukm, 8);
        gost_enc(ctx, sessionKey, wrappedKey + 8, 4);
        gost_mac_iv(ctx, 32, ukm, sessionKey, 32, wrappedKey + 40);
        ret = 1;
    }

    OPENSSL_cleanse(kek_ukm, sizeof(kek_ukm));
    return ret;
}

/*-
 * Unwraps key using RFC 4357 6.4
 * ctx - gost encryption context, initialized with some S-boxes
 * keyExchangeKey 32-byte shared key
 * wrappedKey  44 byte key to be unwrapped (concatenation of 8-byte UKM,
 * 32 byte  encrypted key and 4 byte MAC
 *
 * sessionKEy - 32byte buffer to store sessionKey in
 * Returns 1 if key is decrypted successfully, and 0 if MAC doesn't match:
 * then sessionKey is wiped. Returns 0 also without random bytes for the key
 * masks, sessionKey is not written then
 */

int keyUnwrapCryptoPro(gost_ctx *ctx, const unsigned char *keyExchangeKey,
                       const unsigned char *wrappedKey,
                       unsigned char *sessionKey)
{
    unsigned char kek_ukm[32], cek_mac[4];
    int ret = 0;

    if (keyDiversifyCryptoPro(ctx, keyExchangeKey, wrappedKey
                              /* First 8 bytes of wrapped Key is ukm */
                              , kek_ukm) > 0
        && gost_key(ctx, kek_ukm) > 0) {
        gost_dec(ctx, wrappedKey + 8, sessionKey, 4);
        gost_mac_iv(ctx, 32, wrappedKey, sessionKey, 32, cek_mac);
        if (CRYPTO_memcmp(cek_mac, wrappedKey + 40, sizeof(cek_mac)) != 0) {
            /* Do not leave an unauthenticated key in the caller's buffer */
            OPENSSL_cleanse(sessionKey, 32);
        } else {
            ret = 1;
        }
        OPENSSL_cleanse(cek_mac, sizeof(cek_mac));
    }

    OPENSSL_cleanse(kek_ukm, sizeof(kek_ukm));
    return ret;
}
