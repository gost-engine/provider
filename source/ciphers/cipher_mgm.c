/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdint.h>
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <gost/errors.h>
#include <gost/kdf.h>
#include <gost/crypto.h>
#include <gost/math.h>
#include <gost/provider.h>
#include "grasshopper/grasshopper_cipher.h"
#include "grasshopper/grasshopper_core.h"
#include "grasshopper/grasshopper_math.h"

/* Largest of the two block sizes MGM is defined for here (Kuznyechik's
 * 128-bit block); sizes buffers shared between both algorithms. */
#define GOST_MGM_MAX_BLOCK GRASSHOPPER_BLOCK_SIZE
#define GOST_MGM_KEY_LEN 32

/*
 * Running MGM protocol state -- pure state, no algorithm binding: the
 * block size and which block cipher to call are never read out of
 * this struct. Every function that touches it is one of the
 * magma_mgm_*()/grasshopper_mgm_*() pairs below, each compiled with
 * its block size (8 / 16) as a literal constant and its key schedule
 * passed in explicitly, rather than a single generic engine reading a
 * runtime block-size field and calling through a stored function
 * pointer.
 */
typedef struct {
    unsigned char nonce[GOST_MGM_MAX_BLOCK]; /* ICN: the caller-supplied IV */
    unsigned char Yi[GOST_MGM_MAX_BLOCK];    /* confidentiality counter: Y_i */
    unsigned char Zi[GOST_MGM_MAX_BLOCK];    /* MAC-chain counter: Z_i */
    unsigned char EKi[GOST_MGM_MAX_BLOCK];   /* keystream block: E_K(Y_i) */
    unsigned char ACi[GOST_MGM_MAX_BLOCK]; /* pending AAD (A_i) or ciphertext (C_i) block */
    unsigned char sum[GOST_MGM_MAX_BLOCK]; /* running Galois accumulator: sum */
    unsigned char tag[GOST_MGM_MAX_BLOCK]; /* derived tag: E_K(sum) */

    uint64_t alen, mlen;       /* bytes of AAD / of plain-/ciphertext seen */
    unsigned int ares, mres;   /* fill count of the pending ACi block */
} GOST_MGM_CTX;

/* Provider-level per-instance context. block_len (8 for magma-mgm, 16
 * for kuznyechik-mgm) is a plain value set once by newctx -- not a
 * pointer to a shared per-algorithm descriptor -- since nothing past
 * this struct's own get_ctx_params()/set_iv() needs to know which
 * algorithm it belongs to: the encrypt/decrypt/update/final functions
 * wired into each cipher's OSSL_DISPATCH table already are the
 * algorithm selection. */
typedef struct {
    PROVIDER_CTX *provctx;
    size_t block_len;

    union {
        gost_ctx magma;
        gost_grasshopper_cipher_ctx grasshopper;
    } ks;
    GOST_MGM_CTX mgm;

    unsigned char key[GOST_MGM_KEY_LEN]; /* master key */
    int key_set;
    unsigned char nonce[GOST_MGM_MAX_BLOCK];
    int iv_set;
    int encrypt;
    int started; /* key schedule bound and engine nonce/state reset */
    struct {
        unsigned char key[GOST_MGM_KEY_LEN];
        int key_set;
        int mode;   /* TLSTREE_MODE_NONE / _S / _L */
    } tlstree;

    unsigned char tag[GOST_MGM_MAX_BLOCK];
    int tag_set;    /* decrypt: expected tag supplied */
    int tag_ready;  /* encrypt: tag computed, gettable */
} GOST_CIPHER_CTX;

/* ====================================================================
 * OSSL_FUNC_* forward declarations for the functions shared between
 * both ciphers. magma_mgm_update/_final and grasshopper_mgm_update/
 * _final (algorithm-specific, so not shared) are declared next to
 * their definitions further down instead.
 * ==================================================================== */
static OSSL_FUNC_cipher_freectx_fn gost_mgm_freectx;
static OSSL_FUNC_cipher_dupctx_fn gost_mgm_dupctx;
static OSSL_FUNC_cipher_encrypt_init_fn gost_mgm_encrypt_init;
static OSSL_FUNC_cipher_decrypt_init_fn gost_mgm_decrypt_init;
static OSSL_FUNC_cipher_gettable_params_fn gost_mgm_gettable_params;
static OSSL_FUNC_cipher_get_ctx_params_fn gost_mgm_get_ctx_params;
static OSSL_FUNC_cipher_gettable_ctx_params_fn gost_mgm_gettable_ctx_params;
static OSSL_FUNC_cipher_set_ctx_params_fn gost_mgm_set_ctx_params;
static OSSL_FUNC_cipher_settable_ctx_params_fn gost_mgm_settable_ctx_params;

/* ====================================================================
 * Functions shared between both ciphers: none of these touch the MGM
 * engine state or run per protocol block, so specializing them by
 * algorithm would only duplicate bookkeeping for no benefit (matches
 * how magma_cbc/grasshopper_cbc's own newctx/freectx-style plumbing
 * isn't specialized any further than this either).
 * ==================================================================== */
static const OSSL_PARAM *gost_mgm_gettable_params(void *provctx)
{
    static const OSSL_PARAM gettable[] = {
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_AEAD, NULL),
        OSSL_PARAM_END
    };

    (void)provctx;  /* mark as unused */
    return gettable;
}

static int gost_mgm_get_params(OSSL_PARAM params[], size_t block_len)
{
    OSSL_PARAM *p;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_MODE);
    /* MGM has no dedicated EVP_CIPH_*_MODE of its own; CTR is the
     * closest fit for the confidentiality layer, matching how
     * ctr-acpkm-omac (also a combined mode) reports itself. */
    if (p != NULL && !OSSL_PARAM_set_uint(p, EVP_CIPH_CTR_MODE))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, GOST_MGM_KEY_LEN))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, block_len))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_BLOCK_SIZE);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, 1))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD);
    if (p != NULL && !OSSL_PARAM_set_int(p, 1))
        return OSSL_ERR;

    return OSSL_OK;
}

#define IMPLEMENT_CIPHER_MGM_GET_PARAMS(name, blocklen)             \
static OSSL_FUNC_cipher_get_params_fn name##_mgm_get_params;        \
static int name##_mgm_get_params(OSSL_PARAM *params)                \
{                                                                    \
    return gost_mgm_get_params(params, (blocklen));                 \
}

static const OSSL_PARAM *gost_mgm_gettable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM gettable[] = {
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_AEAD_TAGLEN, NULL),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, NULL, 0),
        OSSL_PARAM_END
    };

    (void)cctx;      /* mark as unused */
    (void)provctx;   /* mark as unused */
    return gettable;
}

static int gost_mgm_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)vctx;
    OSSL_PARAM *p;

    if (ctx == NULL)
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, GOST_MGM_KEY_LEN))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->block_len))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAGLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->block_len))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAG);
    if (p != NULL) {
        if (!ctx->tag_ready)
            return OSSL_ERR;
        if (!OSSL_PARAM_set_octet_string(p, ctx->tag, ctx->block_len))
            return OSSL_ERR;
    }

    return OSSL_OK;
}

static const OSSL_PARAM *gost_mgm_settable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM settable[] = {
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_CIPHER_PARAM_TLSTREE_MODE, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_TLSTREE, NULL, 0),
        OSSL_PARAM_END
    };

    (void)cctx;     /* mark as unused */
    (void)provctx;  /* mark as unused */
    return settable;
}

static int gost_mgm_tlstree_derive(GOST_CIPHER_CTX *ctx,
                                   const unsigned char *seq, size_t seqlen)
{
    int ok = (ctx->block_len == 8)
        ? gost_tlstree_magma_mgm(ctx->key, sizeof(ctx->key), seq, seqlen,
                                 ctx->tlstree.mode,
                                 ctx->tlstree.key, sizeof(ctx->tlstree.key))
        : gost_tlstree_grasshopper_mgm(ctx->key, sizeof(ctx->key), seq, seqlen,
                                       ctx->tlstree.mode,
                                       ctx->tlstree.key, sizeof(ctx->tlstree.key));
    if (!ok)
        return OSSL_ERR;

    ctx->tlstree.key_set = 1;
    ctx->started = 0; /* key changed -- re-run the key schedule on next use */
    return OSSL_OK;
}

/* The key actually scheduled into the block cipher: the TLSTREE-derived
 * per-record key when TLS 1.3 TLSTREE diversification is active, the
 * master key otherwise. Used by magma_mgm_start()/grasshopper_mgm_start()
 * below. */
static const unsigned char *gost_mgm_active_key(const GOST_CIPHER_CTX *ctx)
{
    return ctx->tlstree.key_set ? ctx->tlstree.key : ctx->key;
}

static int gost_mgm_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)vctx;
    const OSSL_PARAM *p;

    if (ctx == NULL)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TAG);
    if (p != NULL) {
        const void *tmp = NULL;
        size_t tmplen = 0;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &tmp, &tmplen))
            return OSSL_ERR;
        if (tmplen != ctx->block_len) {
            GOST_error(GOST_R_INVALID_MAC_SIZE);
            return OSSL_ERR;
        }
        memcpy(ctx->tag, tmp, tmplen);
        ctx->tag_set = 1;
    }

    /* Set once per epoch by tls13_set_crypto_state()'s EVP_CTRL_SET_
     * TLSTREE_PARAMS translation ("strong"/"light"). */
    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLSTREE_MODE);
    if (p != NULL) {
        const char *mode = NULL;

        if (!OSSL_PARAM_get_utf8_string_ptr(p, &mode))
            return OSSL_ERR;
        if (strcmp(mode, "strong") == 0)
            ctx->tlstree.mode = TLSTREE_MODE_S;
        else if (strcmp(mode, "light") == 0)
            ctx->tlstree.mode = TLSTREE_MODE_L;
        else {
            GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
            return OSSL_ERR;
        }
    }

    /* Set on every record by tls13_cipher()'s EVP_CTRL_TLSTREE
     * translation: the 8-byte record sequence number. Derives this
     * record's session key from the master key (ctx->key) and the
     * sequence number -- never from a previous tlstree.key, see the
     * struct comment on tlstree above. */
    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLSTREE);
    if (p != NULL) {
        const void *seq = NULL;
        size_t seqlen = 0;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &seq, &seqlen))
            return OSSL_ERR;
        if (ctx->tlstree.mode == TLSTREE_MODE_NONE) {
            GOST_error(GOST_R_INVALID_CIPHER_PARAMS);
            return OSSL_ERR;
        }
        if (gost_mgm_tlstree_derive(ctx, seq, seqlen) != OSSL_OK)
            return OSSL_ERR;
    }

    return OSSL_OK;
}

static void *gost_mgm_newctx(void *provctx, size_t block_len)
{
    GOST_CIPHER_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

    if (ctx == NULL)
        return NULL;
    ctx->provctx = (PROVIDER_CTX *)provctx;
    ctx->block_len = block_len;
    return ctx;
}

#define IMPLEMENT_CIPHER_MGM_NEWCTX(name, blocklen)   \
static OSSL_FUNC_cipher_newctx_fn name##_mgm_newctx;  \
static void *name##_mgm_newctx(void *provctx)         \
{                                                     \
    return gost_mgm_newctx(provctx, (blocklen));      \
}

static void gost_mgm_freectx(void *vctx)
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)vctx;
    if (ctx != NULL)
        OPENSSL_clear_free(ctx, sizeof(*ctx));
}

static void *gost_mgm_dupctx(void *vctx)
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)vctx;
    GOST_CIPHER_CTX *dst;

    if (ctx == NULL)
        return NULL;

    dst = OPENSSL_malloc(sizeof(*dst));
    if (dst == NULL)
        return NULL;
    *dst = *ctx;
    /* ks is a union: only magma-mgm has a gost_ctx in it */
    if (dst->block_len == 8)
        gost_ctx_forget_masks(&dst->ks.magma);
    return dst;
}

static int gost_mgm_set_key(GOST_CIPHER_CTX *ctx,
                            const unsigned char *key, size_t keylen)
{
    if (key == NULL)
        return OSSL_OK; /* two-phase init: nothing to do yet */

    if (keylen != GOST_MGM_KEY_LEN) {
        GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
        return OSSL_ERR;
    }
    memcpy(ctx->key, key, keylen);
    ctx->key_set = 1;
    ctx->started = 0;
    ctx->tlstree.mode = TLSTREE_MODE_NONE;
    ctx->tlstree.key_set = 0;
    return OSSL_OK;
}

static int gost_mgm_set_iv(GOST_CIPHER_CTX *ctx,
                           const unsigned char *iv, size_t ivlen)
{
    if (iv == NULL)
        return OSSL_OK; /* two-phase init: nothing to do yet */

    if (ivlen != ctx->block_len) {
        GOST_error(GOST_R_INVALID_IV_LENGTH);
        return OSSL_ERR;
    }
    memcpy(ctx->nonce, iv, ivlen);
    ctx->iv_set = 1;
    ctx->started = 0;
    return OSSL_OK;
}

static int gost_mgm_init(void *vctx, int enc,
                         const unsigned char *key, size_t keylen,
                         const unsigned char *iv, size_t ivlen,
                         const OSSL_PARAM params[])
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)vctx;

    if (ctx == NULL)
        return OSSL_ERR;

    ctx->encrypt = enc;
    ctx->tag_set = 0;
    ctx->tag_ready = 0;

    if (gost_mgm_set_key(ctx, key, keylen) != OSSL_OK)
        return OSSL_ERR;

    if (gost_mgm_set_iv(ctx, iv, ivlen) != OSSL_OK)
        return OSSL_ERR;

    return gost_mgm_set_ctx_params(vctx, params);
}

static int gost_mgm_encrypt_init(void *vctx,
                                 const unsigned char *key, size_t keylen,
                                 const unsigned char *iv, size_t ivlen,
                                 const OSSL_PARAM params[])
{
    return gost_mgm_init(vctx, 1, key, keylen, iv, ivlen, params);
}

static int gost_mgm_decrypt_init(void *vctx,
                                 const unsigned char *key, size_t keylen,
                                 const unsigned char *iv, size_t ivlen,
                                 const OSSL_PARAM params[])
{
    return gost_mgm_init(vctx, 0, key, keylen, iv, ivlen, params);
}

/* ====================================================================
 * Magma engine (block size fixed at 8 bytes).
 * ==================================================================== */

static int magma_mgm_setiv(GOST_MGM_CTX *e, const unsigned char *iv, size_t ivlen)
{
    if (ivlen != MAGMA_BLOCK_SIZE)
        return OSSL_ERR;

    e->alen = e->mlen = 0;
    e->ares = e->mres = 0;
    memset(e->sum, 0, MAGMA_BLOCK_SIZE);
    memset(e->ACi, 0, MAGMA_BLOCK_SIZE);
    memcpy(e->nonce, iv, MAGMA_BLOCK_SIZE);
    e->nonce[0] &= 0x7f; /* ICN: top bit reserved, must be 0 */
    return OSSL_OK;
}

/* Per the standard, each direction's byte/length counter is limited so
 * its bit-length still fits the length block built in magma_mgm_finish()
 * (a 32-bit half). */
static int magma_mgm_check_len(uint64_t total)
{
    return total <= ((uint64_t)1 << (MAGMA_BLOCK_SIZE * 4 - 3)) ? OSSL_OK : OSSL_ERR;
}

/* Fold the pending ACi block (AAD or ciphertext, zero-padded by the
 * caller if partial) into the running sum, and advance Z for the next
 * block: H_i = E_K(Z_i); sum ^= H_i (x) ACi; Z_{i+1} = incr_l(Z_i). */
static void magma_mgm_absorb(GOST_MGM_CTX *e, gost_ctx *ks)
{
    unsigned char Hi[MAGMA_BLOCK_SIZE], mul[MAGMA_BLOCK_SIZE];

    magmacrypt(ks, e->Zi, Hi);
    gf_mul64(Hi, e->ACi, mul);
    gf_add64(e->sum, mul);
    ctr_inc(e->Zi, MAGMA_BLOCK_SIZE / 2); /* left half advances the MAC chain */
}

static int magma_mgm_aad(GOST_MGM_CTX *e, gost_ctx *ks,
                         const unsigned char *aad, size_t len)
{
    unsigned int n;

    if (e->mlen != 0)
        return OSSL_ERR; /* AAD must precede ciphertext */

    if (e->alen == 0) {
        unsigned char n1[MAGMA_BLOCK_SIZE];
        memcpy(n1, e->nonce, MAGMA_BLOCK_SIZE);
        n1[0] |= 0x80;
        magmacrypt(ks, n1, e->Zi); /* Z_1 = E_K(1 || ICN) */
    }

    if (magma_mgm_check_len(e->alen + len) != OSSL_OK)
        return OSSL_ERR;
    e->alen += len;

    /* Finish a partial ACi block left over from the previous call. */
    n = e->ares;
    if (n) {
        unsigned int i;

        for (i = n; i < MAGMA_BLOCK_SIZE && len > 0; i++, aad++, len--)
            e->ACi[i] = *aad;
        if (i == MAGMA_BLOCK_SIZE) {
            magma_mgm_absorb(e, ks);
        } else {
            e->ares = i;
            return OSSL_OK;
        }
    }

    while (len >= MAGMA_BLOCK_SIZE) {
        memcpy(e->ACi, aad, MAGMA_BLOCK_SIZE);
        magma_mgm_absorb(e, ks);
        aad += MAGMA_BLOCK_SIZE;
        len -= MAGMA_BLOCK_SIZE;
    }

    if (len)
        memcpy(e->ACi, aad, len);
    e->ares = (unsigned int)len;
    return OSSL_OK;
}

/* Length checks, lazy Z_1/Y_1 setup, and flushing a trailing partial
 * AAD block -- identical for encrypt and decrypt, so factored out
 * rather than duplicated into both. */
static int magma_mgm_cipher_prep(GOST_MGM_CTX *e, gost_ctx *ks, size_t len)
{
    if (e->mlen == 0) {
        if (e->alen == 0) {
            /* No AAD was ever fed -- Z_1 still needs setting up. */
            unsigned char n1[MAGMA_BLOCK_SIZE];
            memcpy(n1, e->nonce, MAGMA_BLOCK_SIZE);
            n1[0] |= 0x80;
            magmacrypt(ks, n1, e->Zi); /* Z_1 = E_K(1 || ICN) */
        }
        magmacrypt(ks, e->nonce, e->Yi); /* Y_1 = E_K(0 || ICN) */
    }

    if (magma_mgm_check_len(e->mlen + len) != OSSL_OK
        || magma_mgm_check_len(e->alen + e->mlen + len) != OSSL_OK)
        return OSSL_ERR;
    e->mlen += len;

    if (e->ares) {
        /* First call after AAD: finalize its trailing partial block. */
        memset(e->ACi + e->ares, 0, MAGMA_BLOCK_SIZE - e->ares);
        magma_mgm_absorb(e, ks);
        e->ares = 0;
    }
    return OSSL_OK;
}

static int magma_mgm_encrypt(GOST_MGM_CTX *e, gost_ctx *ks,
                             const unsigned char *in, unsigned char *out,
                             size_t len)
{
    if (magma_mgm_cipher_prep(e, ks, len) != OSSL_OK)
        return OSSL_ERR;

    /* Finish the pending EKi/ACi block left over from the previous
     * call -- its keystream (e->EKi) was already generated then, so
     * just keep consuming it byte-at-a-time and accumulating ACi. */
    if (e->mres) {
        unsigned int i;

        for (i = e->mres; i < MAGMA_BLOCK_SIZE && len > 0; i++, in++, out++, len--) {
            unsigned char c = (unsigned char)(*in ^ e->EKi[i]);

            *out = c;
            e->ACi[i] = c; /* the MAC always covers ciphertext */
        }
        if (i == MAGMA_BLOCK_SIZE) {
            magma_mgm_absorb(e, ks);
            e->mres = 0;
        } else {
            e->mres = i;
            return OSSL_OK;
        }
    }

    /* Bulk-process complete, block-aligned blocks: generate a fresh
     * keystream block and XOR the whole block at once via gf_add64()
     * instead of a byte-at-a-time loop, then absorb the resulting
     * ciphertext block into the MAC. */
    while (len >= MAGMA_BLOCK_SIZE) {
        magmacrypt(ks, e->Yi, e->EKi);
        ctr_inc(e->Yi + MAGMA_BLOCK_SIZE / 2, MAGMA_BLOCK_SIZE / 2); /* right half */

        memcpy(out, in, MAGMA_BLOCK_SIZE);
        gf_add64(out, e->EKi);   /* -> ciphertext */
        memcpy(e->ACi, out, MAGMA_BLOCK_SIZE);
        magma_mgm_absorb(e, ks);

        in  += MAGMA_BLOCK_SIZE;
        out += MAGMA_BLOCK_SIZE;
        len -= MAGMA_BLOCK_SIZE;
    }

    /* Trailing partial block: generate its keystream, consume what we
     * have of it, and remember how far for the next call. */
    if (len > 0) {
        unsigned int i;

        magmacrypt(ks, e->Yi, e->EKi);
        ctr_inc(e->Yi + MAGMA_BLOCK_SIZE / 2, MAGMA_BLOCK_SIZE / 2); /* right half */

        for (i = 0; i < len; i++) {
            unsigned char c = (unsigned char)(in[i] ^ e->EKi[i]);

            out[i] = c;
            e->ACi[i] = c;
        }
        e->mres = (unsigned int)len;
    }
    return OSSL_OK;
}

static int magma_mgm_decrypt(GOST_MGM_CTX *e, gost_ctx *ks,
                             const unsigned char *in, unsigned char *out,
                             size_t len)
{
    if (magma_mgm_cipher_prep(e, ks, len) != OSSL_OK)
        return OSSL_ERR;

    if (e->mres) {
        unsigned int i;

        for (i = e->mres; i < MAGMA_BLOCK_SIZE && len > 0; i++, in++, out++, len--) {
            unsigned char c = *in;

            *out = (unsigned char)(c ^ e->EKi[i]);
            e->ACi[i] = c; /* the MAC always covers ciphertext */
        }
        if (i == MAGMA_BLOCK_SIZE) {
            magma_mgm_absorb(e, ks);
            e->mres = 0;
        } else {
            e->mres = i;
            return OSSL_OK;
        }
    }

    while (len >= MAGMA_BLOCK_SIZE) {
        magmacrypt(ks, e->Yi, e->EKi);
        ctr_inc(e->Yi + MAGMA_BLOCK_SIZE / 2, MAGMA_BLOCK_SIZE / 2); /* right half */

        memcpy(e->ACi, in, MAGMA_BLOCK_SIZE);   /* ciphertext, before XOR */
        memcpy(out, in, MAGMA_BLOCK_SIZE);
        gf_add64(out, e->EKi);   /* -> plaintext */
        magma_mgm_absorb(e, ks);

        in  += MAGMA_BLOCK_SIZE;
        out += MAGMA_BLOCK_SIZE;
        len -= MAGMA_BLOCK_SIZE;
    }

    if (len > 0) {
        unsigned int i;

        magmacrypt(ks, e->Yi, e->EKi);
        ctr_inc(e->Yi + MAGMA_BLOCK_SIZE / 2, MAGMA_BLOCK_SIZE / 2); /* right half */

        for (i = 0; i < len; i++) {
            unsigned char c = in[i];

            out[i] = (unsigned char)(c ^ e->EKi[i]);
            e->ACi[i] = c;
        }
        e->mres = (unsigned int)len;
    }
    return OSSL_OK;
}

/* Fold in any trailing partial block, then the length block
 * (bit-lengths of AAD and of ciphertext), and derive the tag. */
static void magma_mgm_finish(GOST_MGM_CTX *e, gost_ctx *ks)
{
    unsigned char lenblock[MAGMA_BLOCK_SIZE];
    unsigned char Hi[MAGMA_BLOCK_SIZE], mul[MAGMA_BLOCK_SIZE];
    uint64_t albits = e->alen << 3, mlbits = e->mlen << 3;
    size_t i;

    if (e->mres || e->ares) {
        memset(e->ACi + e->ares + e->mres, 0, MAGMA_BLOCK_SIZE - (e->ares + e->mres));
        magma_mgm_absorb(e, ks);
    }

    for (i = 0; i < MAGMA_BLOCK_SIZE / 2; i++) {
        lenblock[MAGMA_BLOCK_SIZE / 2 - 1 - i] = (unsigned char)(albits >> (8 * i));
        lenblock[MAGMA_BLOCK_SIZE - 1 - i]     = (unsigned char)(mlbits >> (8 * i));
    }

    magmacrypt(ks, e->Zi, Hi);
    gf_mul64(Hi, lenblock, mul);
    gf_add64(e->sum, mul);

    magmacrypt(ks, e->sum, e->tag); /* tag = E_K(sum) */
}

static int magma_mgm_start(GOST_CIPHER_CTX *ctx)
{
    const struct gost_cipher_info *param;

    if (ctx->started)
        return OSSL_OK;

    if (!ctx->key_set) {
        GOST_error(GOST_R_KEY_IS_NOT_INITIALIZED);
        return OSSL_ERR;
    }
    if (!ctx->iv_set) {
        GOST_error(GOST_R_INVALID_IV_LENGTH);
        return OSSL_ERR;
    }

    param = get_encryption_params(ctx->provctx, NID_id_tc26_gost_28147_param_Z);
    if (param == NULL) {
        GOST_error(GOST_R_INVALID_CIPHER_PARAMS);
        return OSSL_ERR;
    }
    /* Populates the S-box-derived round tables (gost_ctx.k87/k65/
     * k43/k21); magma_key() alone only sets the masked key words
     * and leaves those tables untouched. */
    gost_init(&ctx->ks.magma, param->sblock);
    if (!magma_key(&ctx->ks.magma, gost_mgm_active_key(ctx))) {
        GOST_error(GOST_R_RNG_ERROR);
        return OSSL_ERR;
    }

    if (magma_mgm_setiv(&ctx->mgm, ctx->nonce, MAGMA_BLOCK_SIZE) != OSSL_OK) {
        GOST_error(GOST_R_INVALID_IV_LENGTH);
        return OSSL_ERR;
    }

    ctx->started = 1;
    return OSSL_OK;
}

/* AEAD update convention (matching the default provider's GCM/CCM):
 * out == NULL, in != NULL -- feed associated data;
 * out != NULL             -- encrypt/decrypt `in` in place into `out`. */
static OSSL_FUNC_cipher_update_fn magma_mgm_update;
static int magma_mgm_update(void *vctx,
                            unsigned char *out, size_t *outl, size_t outsize,
                            const unsigned char *in, size_t inl)
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)vctx;

    if (ctx == NULL || outl == NULL)
        return OSSL_ERR;

    if (in == NULL || inl == 0) {
        *outl = 0;
        return OSSL_OK;
    }

    if (!ctx->started && magma_mgm_start(ctx) != OSSL_OK)
        return OSSL_ERR;

    if (out == NULL) {
        if (magma_mgm_aad(&ctx->mgm, &ctx->ks.magma, in, inl) != OSSL_OK) {
            GOST_error(GOST_R_BAD_ORDER);
            return OSSL_ERR;
        }
        *outl = 0;
        return OSSL_OK;
    }

    if (outsize < inl) {
        GOST_error(GOST_R_OUTPUT_BUFFER_TOO_SMALL);
        return OSSL_ERR;
    }

    if ((ctx->encrypt
         ? magma_mgm_encrypt(&ctx->mgm, &ctx->ks.magma, in, out, inl)
         : magma_mgm_decrypt(&ctx->mgm, &ctx->ks.magma, in, out, inl))
        != OSSL_OK) {
        GOST_error(GOST_R_OUTPUT_BUFFER_TOO_SMALL); /* data-length limit */
        return OSSL_ERR;
    }

    *outl = inl;
    return OSSL_OK;
}

static OSSL_FUNC_cipher_final_fn magma_mgm_final;
static int magma_mgm_final(void *vctx,
                           unsigned char *out, size_t *outl, size_t outsize)
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)vctx;

    (void)out;     /* MGM is stream-style: final() emits no data bytes */
    (void)outsize;

    if (ctx == NULL || outl == NULL)
        return OSSL_ERR;

    if (!ctx->started && magma_mgm_start(ctx) != OSSL_OK)
        return OSSL_ERR;

    magma_mgm_finish(&ctx->mgm, &ctx->ks.magma);

    if (ctx->encrypt) {
        memcpy(ctx->tag, ctx->mgm.tag, MAGMA_BLOCK_SIZE);
        ctx->tag_ready = 1;
    } else {
        if (!ctx->tag_set) {
            GOST_error(GOST_R_BAD_MAC);
            return OSSL_ERR;
        }
        if (CRYPTO_memcmp(ctx->tag, ctx->mgm.tag, MAGMA_BLOCK_SIZE) != 0) {
            GOST_error(GOST_R_BAD_MAC);
            return OSSL_ERR;
        }
    }

    *outl = 0;
    return OSSL_OK;
}

/* ====================================================================
 * Grasshopper (Kuznyechik) engine (block size fixed at 16 bytes).
 * ==================================================================== */

/* Plain direct call (never stored as a function pointer), wrapping
 * grasshopper_encrypt_block()'s round-keys/buffer-splitting signature
 * behind the same (ks, in, out) shape magmacrypt() already has. */
static void grasshopper_mgm_block(gost_grasshopper_cipher_ctx *ks,
                                  const unsigned char *in, unsigned char *out)
{
    grasshopper_encrypt_block(&ks->encrypt_round_keys,
                              (grasshopper_w128_t *)in,
                              (grasshopper_w128_t *)out,
                              &ks->buffer);
}

static int grasshopper_mgm_setiv(GOST_MGM_CTX *e, const unsigned char *iv, size_t ivlen)
{
    if (ivlen != GRASSHOPPER_BLOCK_SIZE)
        return OSSL_ERR;

    e->alen = e->mlen = 0;
    e->ares = e->mres = 0;
    memset(e->sum, 0, GRASSHOPPER_BLOCK_SIZE);
    memset(e->ACi, 0, GRASSHOPPER_BLOCK_SIZE);
    memcpy(e->nonce, iv, GRASSHOPPER_BLOCK_SIZE);
    e->nonce[0] &= 0x7f; /* ICN: top bit reserved, must be 0 */
    return OSSL_OK;
}

/* Per the standard, each direction's byte/length counter is limited so
 * its bit-length still fits the length block built in
 * grasshopper_mgm_finish() (a 64-bit half). */
static int grasshopper_mgm_check_len(uint64_t total)
{
    return total <= ((uint64_t)1 << (GRASSHOPPER_BLOCK_SIZE * 4 - 3)) ? OSSL_OK : OSSL_ERR;
}

static void grasshopper_mgm_absorb(GOST_MGM_CTX *e, gost_grasshopper_cipher_ctx *ks)
{
    unsigned char Hi[GRASSHOPPER_BLOCK_SIZE], mul[GRASSHOPPER_BLOCK_SIZE];

    grasshopper_mgm_block(ks, e->Zi, Hi);
    gf_mul128(Hi, e->ACi, mul);
    gf_add128(e->sum, mul);
    ctr_inc(e->Zi, GRASSHOPPER_BLOCK_SIZE / 2); /* left half advances the MAC chain */
}

static int grasshopper_mgm_aad(GOST_MGM_CTX *e, gost_grasshopper_cipher_ctx *ks,
                               const unsigned char *aad, size_t len)
{
    unsigned int n;

    if (e->mlen != 0)
        return OSSL_ERR; /* AAD must precede ciphertext */

    if (e->alen == 0) {
        unsigned char n1[GRASSHOPPER_BLOCK_SIZE];
        memcpy(n1, e->nonce, GRASSHOPPER_BLOCK_SIZE);
        n1[0] |= 0x80;
        grasshopper_mgm_block(ks, n1, e->Zi); /* Z_1 = E_K(1 || ICN) */
    }

    if (grasshopper_mgm_check_len(e->alen + len) != OSSL_OK)
        return OSSL_ERR;
    e->alen += len;

    n = e->ares;
    if (n) {
        unsigned int i;

        for (i = n; i < GRASSHOPPER_BLOCK_SIZE && len > 0; i++, aad++, len--)
            e->ACi[i] = *aad;
        if (i == GRASSHOPPER_BLOCK_SIZE) {
            grasshopper_mgm_absorb(e, ks);
        } else {
            e->ares = i;
            return OSSL_OK;
        }
    }

    while (len >= GRASSHOPPER_BLOCK_SIZE) {
        memcpy(e->ACi, aad, GRASSHOPPER_BLOCK_SIZE);
        grasshopper_mgm_absorb(e, ks);
        aad += GRASSHOPPER_BLOCK_SIZE;
        len -= GRASSHOPPER_BLOCK_SIZE;
    }

    if (len)
        memcpy(e->ACi, aad, len);
    e->ares = (unsigned int)len;
    return OSSL_OK;
}

static int grasshopper_mgm_cipher_prep(GOST_MGM_CTX *e, gost_grasshopper_cipher_ctx *ks, size_t len)
{
    if (e->mlen == 0) {
        if (e->alen == 0) {
            unsigned char n1[GRASSHOPPER_BLOCK_SIZE];
            memcpy(n1, e->nonce, GRASSHOPPER_BLOCK_SIZE);
            n1[0] |= 0x80;
            grasshopper_mgm_block(ks, n1, e->Zi); /* Z_1 = E_K(1 || ICN) */
        }
        grasshopper_mgm_block(ks, e->nonce, e->Yi); /* Y_1 = E_K(0 || ICN) */
    }

    if (grasshopper_mgm_check_len(e->mlen + len) != OSSL_OK
        || grasshopper_mgm_check_len(e->alen + e->mlen + len) != OSSL_OK)
        return OSSL_ERR;
    e->mlen += len;

    if (e->ares) {
        memset(e->ACi + e->ares, 0, GRASSHOPPER_BLOCK_SIZE - e->ares);
        grasshopper_mgm_absorb(e, ks);
        e->ares = 0;
    }
    return OSSL_OK;
}

static int grasshopper_mgm_encrypt(GOST_MGM_CTX *e, gost_grasshopper_cipher_ctx *ks,
                                   const unsigned char *in, unsigned char *out,
                                   size_t len)
{
    if (grasshopper_mgm_cipher_prep(e, ks, len) != OSSL_OK)
        return OSSL_ERR;

    if (e->mres) {
        unsigned int i;

        for (i = e->mres; i < GRASSHOPPER_BLOCK_SIZE && len > 0; i++, in++, out++, len--) {
            unsigned char c = (unsigned char)(*in ^ e->EKi[i]);

            *out = c;
            e->ACi[i] = c;
        }
        if (i == GRASSHOPPER_BLOCK_SIZE) {
            grasshopper_mgm_absorb(e, ks);
            e->mres = 0;
        } else {
            e->mres = i;
            return OSSL_OK;
        }
    }

    while (len >= GRASSHOPPER_BLOCK_SIZE) {
        grasshopper_mgm_block(ks, e->Yi, e->EKi);
        ctr_inc(e->Yi + GRASSHOPPER_BLOCK_SIZE / 2, GRASSHOPPER_BLOCK_SIZE / 2); /* right half */

        memcpy(out, in, GRASSHOPPER_BLOCK_SIZE);
        gf_add128(out, e->EKi);   /* -> ciphertext */
        memcpy(e->ACi, out, GRASSHOPPER_BLOCK_SIZE);
        grasshopper_mgm_absorb(e, ks);

        in  += GRASSHOPPER_BLOCK_SIZE;
        out += GRASSHOPPER_BLOCK_SIZE;
        len -= GRASSHOPPER_BLOCK_SIZE;
    }

    if (len > 0) {
        unsigned int i;

        grasshopper_mgm_block(ks, e->Yi, e->EKi);
        ctr_inc(e->Yi + GRASSHOPPER_BLOCK_SIZE / 2, GRASSHOPPER_BLOCK_SIZE / 2); /* right half */

        for (i = 0; i < len; i++) {
            unsigned char c = (unsigned char)(in[i] ^ e->EKi[i]);

            out[i] = c;
            e->ACi[i] = c;
        }
        e->mres = (unsigned int)len;
    }
    return OSSL_OK;
}

static int grasshopper_mgm_decrypt(GOST_MGM_CTX *e, gost_grasshopper_cipher_ctx *ks,
                                   const unsigned char *in, unsigned char *out,
                                   size_t len)
{
    if (grasshopper_mgm_cipher_prep(e, ks, len) != OSSL_OK)
        return OSSL_ERR;

    if (e->mres) {
        unsigned int i;

        for (i = e->mres; i < GRASSHOPPER_BLOCK_SIZE && len > 0; i++, in++, out++, len--) {
            unsigned char c = *in;

            *out = (unsigned char)(c ^ e->EKi[i]);
            e->ACi[i] = c;
        }
        if (i == GRASSHOPPER_BLOCK_SIZE) {
            grasshopper_mgm_absorb(e, ks);
            e->mres = 0;
        } else {
            e->mres = i;
            return OSSL_OK;
        }
    }

    while (len >= GRASSHOPPER_BLOCK_SIZE) {
        grasshopper_mgm_block(ks, e->Yi, e->EKi);
        ctr_inc(e->Yi + GRASSHOPPER_BLOCK_SIZE / 2, GRASSHOPPER_BLOCK_SIZE / 2); /* right half */

        memcpy(e->ACi, in, GRASSHOPPER_BLOCK_SIZE);   /* ciphertext, before XOR */
        memcpy(out, in, GRASSHOPPER_BLOCK_SIZE);
        gf_add128(out, e->EKi);   /* -> plaintext */
        grasshopper_mgm_absorb(e, ks);

        in  += GRASSHOPPER_BLOCK_SIZE;
        out += GRASSHOPPER_BLOCK_SIZE;
        len -= GRASSHOPPER_BLOCK_SIZE;
    }

    if (len > 0) {
        unsigned int i;

        grasshopper_mgm_block(ks, e->Yi, e->EKi);
        ctr_inc(e->Yi + GRASSHOPPER_BLOCK_SIZE / 2, GRASSHOPPER_BLOCK_SIZE / 2); /* right half */

        for (i = 0; i < len; i++) {
            unsigned char c = in[i];

            out[i] = (unsigned char)(c ^ e->EKi[i]);
            e->ACi[i] = c;
        }
        e->mres = (unsigned int)len;
    }
    return OSSL_OK;
}

static void grasshopper_mgm_finish(GOST_MGM_CTX *e, gost_grasshopper_cipher_ctx *ks)
{
    unsigned char lenblock[GRASSHOPPER_BLOCK_SIZE];
    unsigned char Hi[GRASSHOPPER_BLOCK_SIZE], mul[GRASSHOPPER_BLOCK_SIZE];
    uint64_t albits = e->alen << 3, mlbits = e->mlen << 3;
    size_t i;

    if (e->mres || e->ares) {
        memset(e->ACi + e->ares + e->mres, 0, GRASSHOPPER_BLOCK_SIZE - (e->ares + e->mres));
        grasshopper_mgm_absorb(e, ks);
    }

    for (i = 0; i < GRASSHOPPER_BLOCK_SIZE / 2; i++) {
        lenblock[GRASSHOPPER_BLOCK_SIZE / 2 - 1 - i] = (unsigned char)(albits >> (8 * i));
        lenblock[GRASSHOPPER_BLOCK_SIZE - 1 - i]     = (unsigned char)(mlbits >> (8 * i));
    }

    grasshopper_mgm_block(ks, e->Zi, Hi);
    gf_mul128(Hi, lenblock, mul);
    gf_add128(e->sum, mul);

    grasshopper_mgm_block(ks, e->sum, e->tag); /* tag = E_K(sum) */
}

static int grasshopper_mgm_start(GOST_CIPHER_CTX *ctx)
{
    const unsigned char *active_key = NULL;

    if (ctx->started)
        return OSSL_OK;

    if (!ctx->key_set) {
        GOST_error(GOST_R_KEY_IS_NOT_INITIALIZED);
        return OSSL_ERR;
    }
    if (!ctx->iv_set) {
        GOST_error(GOST_R_INVALID_IV_LENGTH);
        return OSSL_ERR;
    }

    active_key = gost_mgm_active_key(ctx);
    grasshopper_copy128(&ctx->ks.grasshopper.key.k.k[0],
                        (const grasshopper_w128_t *)active_key);
    grasshopper_copy128(&ctx->ks.grasshopper.key.k.k[1],
                        (const grasshopper_w128_t *)(active_key + GRASSHOPPER_BLOCK_SIZE));
    grasshopper_set_encrypt_key(&ctx->ks.grasshopper.encrypt_round_keys,
                                &ctx->ks.grasshopper.key);

    if (grasshopper_mgm_setiv(&ctx->mgm, ctx->nonce, GRASSHOPPER_BLOCK_SIZE) != OSSL_OK) {
        GOST_error(GOST_R_INVALID_IV_LENGTH);
        return OSSL_ERR;
    }

    ctx->started = 1;
    return OSSL_OK;
}

static OSSL_FUNC_cipher_update_fn grasshopper_mgm_update;
static int grasshopper_mgm_update(void *vctx,
                                  unsigned char *out, size_t *outl, size_t outsize,
                                  const unsigned char *in, size_t inl)
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)vctx;

    if (ctx == NULL || outl == NULL)
        return OSSL_ERR;

    if (in == NULL || inl == 0) {
        *outl = 0;
        return OSSL_OK;
    }

    if (!ctx->started && grasshopper_mgm_start(ctx) != OSSL_OK)
        return OSSL_ERR;

    if (out == NULL) {
        if (grasshopper_mgm_aad(&ctx->mgm, &ctx->ks.grasshopper, in, inl) != OSSL_OK) {
            GOST_error(GOST_R_BAD_ORDER);
            return OSSL_ERR;
        }
        *outl = 0;
        return OSSL_OK;
    }

    if (outsize < inl) {
        GOST_error(GOST_R_OUTPUT_BUFFER_TOO_SMALL);
        return OSSL_ERR;
    }

    if ((ctx->encrypt
         ? grasshopper_mgm_encrypt(&ctx->mgm, &ctx->ks.grasshopper, in, out, inl)
         : grasshopper_mgm_decrypt(&ctx->mgm, &ctx->ks.grasshopper, in, out, inl))
        != OSSL_OK) {
        GOST_error(GOST_R_OUTPUT_BUFFER_TOO_SMALL); /* data-length limit */
        return OSSL_ERR;
    }

    *outl = inl;
    return OSSL_OK;
}

static OSSL_FUNC_cipher_final_fn grasshopper_mgm_final;
static int grasshopper_mgm_final(void *vctx,
                                 unsigned char *out, size_t *outl, size_t outsize)
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)vctx;

    (void)out;
    (void)outsize;

    if (ctx == NULL || outl == NULL)
        return OSSL_ERR;

    if (!ctx->started && grasshopper_mgm_start(ctx) != OSSL_OK)
        return OSSL_ERR;

    grasshopper_mgm_finish(&ctx->mgm, &ctx->ks.grasshopper);

    if (ctx->encrypt) {
        memcpy(ctx->tag, ctx->mgm.tag, GRASSHOPPER_BLOCK_SIZE);
        ctx->tag_ready = 1;
    } else {
        if (!ctx->tag_set) {
            GOST_error(GOST_R_BAD_MAC);
            return OSSL_ERR;
        }
        if (CRYPTO_memcmp(ctx->tag, ctx->mgm.tag, GRASSHOPPER_BLOCK_SIZE) != 0) {
            GOST_error(GOST_R_BAD_MAC);
            return OSSL_ERR;
        }
    }

    *outl = 0;
    return OSSL_OK;
}

/* ====================================================================
 * OSSL_DISPATCH tables.
 * ==================================================================== */
typedef void (*fptr_t)(void);

#define IMPLEMENT_CIPHER_MGM_DISPATCH(name, blocklen)                     \
IMPLEMENT_CIPHER_MGM_NEWCTX(name, blocklen)                                \
IMPLEMENT_CIPHER_MGM_GET_PARAMS(name, blocklen)                            \
const OSSL_DISPATCH name##_mgm_functions[] = {                             \
    { OSSL_FUNC_CIPHER_NEWCTX, (fptr_t)name##_mgm_newctx },                \
    { OSSL_FUNC_CIPHER_FREECTX, (fptr_t)gost_mgm_freectx },                \
    { OSSL_FUNC_CIPHER_DUPCTX, (fptr_t)gost_mgm_dupctx },                  \
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT, (fptr_t)gost_mgm_encrypt_init },      \
    { OSSL_FUNC_CIPHER_DECRYPT_INIT, (fptr_t)gost_mgm_decrypt_init },      \
    { OSSL_FUNC_CIPHER_UPDATE, (fptr_t)name##_mgm_update },                \
    { OSSL_FUNC_CIPHER_FINAL, (fptr_t)name##_mgm_final },                  \
    { OSSL_FUNC_CIPHER_GET_PARAMS, (fptr_t)name##_mgm_get_params },        \
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS, (fptr_t)gost_mgm_get_ctx_params },  \
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS, (fptr_t)gost_mgm_set_ctx_params },  \
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS, (fptr_t)gost_mgm_gettable_params },\
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, (fptr_t)gost_mgm_gettable_ctx_params },\
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, (fptr_t)gost_mgm_settable_ctx_params },\
    OSSL_DISPATCH_END                                                      \
}

IMPLEMENT_CIPHER_MGM_DISPATCH(magma, MAGMA_BLOCK_SIZE);
IMPLEMENT_CIPHER_MGM_DISPATCH(grasshopper, GRASSHOPPER_BLOCK_SIZE);
