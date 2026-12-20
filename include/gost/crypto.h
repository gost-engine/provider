/*
 * Copyright (c) 2005-2006 Cryptocom LTD
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on gost89.h of gost-engine (https://github.com/gost-engine/engine).
 */

/*
 * Symmetric part of the provider (source/ciphers/): the GOST
 * 28147-89 / Magma block cipher primitive, its parameter sets,
 * sizes, and the infrastructure shared by the provider ciphers
 * (cipher descriptor, padding).
 * NOT part of the public API and not installed.
 *
 * Must stay free of OpenSSL headers: source/ciphers/gost89.c and
 * source/digests/gosthash.c include it and are built without
 * OpenSSL into apps/gostsum (see CMakeLists.txt).
 *
 * Each section names the source file that defines what it
 * declares.
 */

#ifndef GOST_CRYPTO_H
#define GOST_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/**********************************************************************
 *    source/ciphers/gost89.c: GOST 28147-89 / Magma block cipher     *
 **********************************************************************/

/* Substitution block (S-box set); its layout is private to gost89.c */
typedef struct gost_subst_block_st GOST_SBOX;

/* Number of key masks requested from RAND at once */
#define GOST_MASK_POOL 8

/* Cipher context: key and S-box tables expanded by gost_init() */
typedef struct {
    uint32_t key[8];
    uint32_t mask[8];
    /* Constant s-boxes -- set up in gost_init(). */
    uint32_t k87[256], k65[256], k43[256], k21[256];
    /*
     * Unused key masks, filled from RAND in batches. Key meshing (every
     * 1 KB in CNT and CFB modes, every section in CTR-ACPKM) takes a new
     * mask; one RAND call per mask would cost about as much as encrypting
     * the section itself. Emptied by gost_init(), gost_destroy() and
     * gost_ctx_forget_masks().
     */
    struct {
        uint32_t masks[8 * GOST_MASK_POOL];
        unsigned int left; /* masks[0 .. 8 * left) are unused */
    } pool;
} gost_ctx;

/* Typedef for unsigned 32-bit integer */
#if __LONG_MAX__ > 2147483647L
typedef unsigned int u4;
#else
typedef unsigned long u4;
#endif
/* Typedef for unsigned 8-bit integer */
typedef unsigned char byte;
typedef unsigned int word32;

/* Parameter sets specified in RFC 4357 */
extern const GOST_SBOX GostR3411_94_TestParamSet;
extern const GOST_SBOX GostR3411_94_CryptoProParamSet;
extern const GOST_SBOX Gost28147_TestParamSet;
extern const GOST_SBOX Gost28147_CryptoProParamSetA;
extern const GOST_SBOX Gost28147_CryptoProParamSetB;
extern const GOST_SBOX Gost28147_CryptoProParamSetC;
extern const GOST_SBOX Gost28147_CryptoProParamSetD;
extern const GOST_SBOX Gost28147_TC26ParamSetZ;

/* Set S-blocks into context */
void gost_init(gost_ctx *c, const GOST_SBOX *b);
/*
 * Set key into context. Returns 0 if there are no random bytes for a new key
 * mask: the key is set and gives right results, but with the previous mask
 * (no mask in a new context). It is an error for a key of the user; inside of
 * a message, where the previous mask is random, the change of the key goes on.
 */
int gost_key(gost_ctx *c, const byte *k);
/* Set key into context without key mask */
void gost_key_nomask(gost_ctx *c, const byte *k);
/* Set key into context, returns 0 as gost_key() does */
int magma_key(gost_ctx *c, const byte *k);
/* Clean up context */
void gost_destroy(gost_ctx *c);
/* Drop the unused key masks of c, a copy of another context */
void gost_ctx_forget_masks(gost_ctx *c);

/*
 * Note: encrypt and decrypt expect full blocks--padding blocks is caller's
 * responsibility. All bulk encryption is done in ECB mode by these calls.
 * Other modes may be added easily enough.
 */
/* Encrypt several full blocks in ECB mode */
void gost_enc(gost_ctx *c, const byte *clear, byte *cipher, int blocks);
/* Decrypt several full blocks in ECB mode */
void gost_dec(gost_ctx *c, const byte *cipher, byte *clear, int blocks);
/* Encrypts several full blocks in CFB mode using 8byte IV */
void gost_enc_cfb(gost_ctx *ctx, const byte *iv, const byte *clear,
    byte *cipher, int blocks);

/* Encrypt one block */
void gostcrypt(gost_ctx *c, const byte *in, byte *out);
/* Decrypt one block */
void gostdecrypt(gost_ctx *c, const byte *in, byte *out);
/* Encrypt one block */
void magmacrypt(gost_ctx *c, const byte *in, byte *out);
/* Decrypt one block */
void magmadecrypt(gost_ctx *c, const byte *in, byte *out);
/* GOST R 34.11-94 encryption transformation: out = E_key(in), one block */
void gost_encrypt_block(const gost_ctx *c, const unsigned char *key,
    const unsigned char *in, unsigned char *out);

/* Compute MAC of given length in bits from data */
int gost_mac(gost_ctx *ctx, int mac_len, const unsigned char *data,
    unsigned int data_len, unsigned char *mac);
/*
 * Compute MAC of given length in bits from data, using non-zero 8-byte IV
 * (non-standard, for use in CryptoPro key transport only)
 */
int gost_mac_iv(gost_ctx *ctx, int mac_len, const unsigned char *iv,
    const unsigned char *data, unsigned int data_len,
    unsigned char *mac);
/* Perform one step of MAC calculation like gostcrypt */
void mac_block(gost_ctx *c, byte *buffer, const byte *block);
/* Extracts MAC value from mac state buffer */
void get_mac(byte *buffer, int nbits, byte *out);

/* Implements cryptopro key meshing algorithm. Expect IV to be 8-byte size */
void cryptopro_key_meshing(gost_ctx *ctx, unsigned char *iv);

/* For tests only (tests/test_gost89.c) */
void kboxinit(gost_ctx *c, const GOST_SBOX *b);
void magma_get_key(gost_ctx *c, byte *k);
void acpkm_magma_key_meshing(gost_ctx *ctx);

/**********************************************************************
 *    source/ciphers/cipher.c: GOST 28147-89 parameter sets           *
 **********************************************************************/

/* Structure to map parameter NID to S-block */
struct gost_cipher_info {
    int nid;
    const GOST_SBOX *sblock;
    int key_meshing;
};

/*
 * Find encryption params. The provider context is passed by its struct
 * tag (== PROVIDER_CTX, <gost/provider.h>) so that this header does not
 * pull in <gost/provider.h> and, through it, OpenSSL.
 */
struct gost_provider_ctx_st;
const struct gost_cipher_info *get_encryption_params_by_nid(int nid);
const struct gost_cipher_info *get_encryption_params(
    struct gost_provider_ctx_st *provctx, int nid);

/**********************************************************************
 *    Sizes                                                           *
 **********************************************************************/

#define GOST89_BLOCK_SIZE 8
#define GOST89_KEY_SIZE 32
#define MAGMA_BLOCK_SIZE GOST89_BLOCK_SIZE

/* Key length of the GOST MACs (gost-mac, magma-mac, grasshopper-mac, OMAC) */
#define GOST_MAC_KEYLEN 32

/**********************************************************************
 *    Provider ciphers: descriptor (ciphers/cipher.c, magma/,         *
 *    grasshopper/) and padding (source/ciphers/padding.c)            *
 **********************************************************************/

/* Cipher algorithm descriptor */
typedef struct gost_cipher_st GOST_cipher;

struct gost_cipher_st {
    int nid; /* cipher nid */
    int param; /* paramset nid */
    unsigned int mode; /* cipher mode */
    size_t keylen; /* key length */
    size_t ivlen; /* IV length */
    size_t blocksize; /* block size */
    int padding; /* padding */
};

#define CIPHER_CTX_WITH_IV(ctx) ((ctx)->alg->ivlen > 0)

#define EVP_NO_PADDING 0

int gost_pad_block(unsigned char *block, size_t blocksize,
    int type, size_t datalen);
int gost_unpad_block(unsigned char *block, size_t blocksize,
    int type, size_t *datalen);

#endif /* GOST_CRYPTO_H */
