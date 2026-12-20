/*
 * Maxim Tishkov 2016
 * Copyright (c) 2020 Vitaly Chikunov <vt@altlinux.org>
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on gost_grasshopper_cipher.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * Grasshopper (Kuznyechik, GOST R 34.12-2015) cipher for provider
 */

#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <gost/errors.h>
#include <gost/crypto.h>
#include <gost/kdf.h>
#include <gost/math.h>
#include <gost/provider.h>
#include "grasshopper_cipher.h"
#include "grasshopper_math.h"
#include "grasshopper_core.h"

#define grasshopper_encrypt(ctx, in, out) \
    grasshopper_encrypt_block(&ctx->cctx.encrypt_round_keys, \
                              (grasshopper_w128_t *)(in), \
                              (grasshopper_w128_t *)(out), \
                              &ctx->cctx.buffer)

#define grasshopper_decrypt(ctx, in, out) \
    grasshopper_decrypt_block(&ctx->cctx.decrypt_round_keys, \
                              (grasshopper_w128_t *)(in), \
                              (grasshopper_w128_t *)(out), \
                              &ctx->cctx.buffer)


static const GOST_cipher grasshopper_cfb = {
    NID_grasshopper_cfb,
    NID_undef,
    EVP_CIPH_CFB_MODE,
    GRASSHOPPER_KEY_SIZE,
    16,                     /* iv length */
    1,                      /* block size */
    EVP_NO_PADDING
};

static const GOST_cipher grasshopper_ofb = {
    NID_grasshopper_ofb,
    NID_undef,
    EVP_CIPH_OFB_MODE,
    GRASSHOPPER_KEY_SIZE,   /* key length */
    16,                     /* iv length */
    1,                      /* block size */
    EVP_NO_PADDING
};

static const GOST_cipher grasshopper_cbc = {
    NID_grasshopper_cbc,
    NID_undef,
    EVP_CIPH_CBC_MODE,
    GRASSHOPPER_KEY_SIZE,   /* key length */
    16,                     /* iv length */
    GRASSHOPPER_BLOCK_SIZE, /* block size */
    EVP_PADDING_PKCS7
};

static const GOST_cipher grasshopper_ecb = {
    NID_grasshopper_ecb,
    NID_undef,
    EVP_CIPH_ECB_MODE,
    GRASSHOPPER_KEY_SIZE,
    0,
    GRASSHOPPER_BLOCK_SIZE,
    EVP_PADDING_PKCS7
};

static const GOST_cipher grasshopper_ctr = {
    NID_grasshopper_ctr,
    NID_undef,
    EVP_CIPH_CTR_MODE,
    GRASSHOPPER_KEY_SIZE,   /* key length */
    8,                      /* iv length */
    1,                      /* block size */
    EVP_NO_PADDING
};

static const GOST_cipher grasshopper_ctr_acpkm = {
    NID_kuznyechik_ctr_acpkm,
    NID_undef,
    EVP_CIPH_CTR_MODE,
    GRASSHOPPER_KEY_SIZE,   /* key length */
    8,                      /* iv length */
    1,                      /* block size */
    EVP_NO_PADDING
};

/* first 256 bit of D from draft-irtf-cfrg-re-keying-12 */
static const unsigned char ACPKM_D_2018[] = {
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, /*  64 bit */
    0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f, /* 128 bit */
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
    0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, /* 256 bit */
};

/*
 * Forward declarations of all generic OSSL_DISPATCH functions, to make sure
 * they are correctly defined further down.  For the algorithm specific ones
 * MAKE_FUNCTIONS() does it for us.
 */
static OSSL_FUNC_cipher_freectx_fn grasshopper_cipher_freectx;
static OSSL_FUNC_cipher_dupctx_fn grasshopper_cipher_dupctx;
static OSSL_FUNC_cipher_gettable_params_fn grasshopper_cipher_gettable_params;
static OSSL_FUNC_cipher_gettable_ctx_params_fn grasshopper_cipher_gettable_ctx_params;
static OSSL_FUNC_cipher_settable_ctx_params_fn grasshopper_cipher_settable_ctx_params;
static OSSL_FUNC_cipher_get_ctx_params_fn grasshopper_cipher_get_ctx_params;
static OSSL_FUNC_cipher_set_ctx_params_fn grasshopper_cipher_set_ctx_params;
static OSSL_FUNC_cipher_encrypt_init_fn grasshopper_cipher_ctx_einit;
static OSSL_FUNC_cipher_decrypt_init_fn grasshopper_cipher_ctx_dinit;

/* cipher ctx functions */
static void grasshopper_cipher_freectx(void *vctx)
{
    GRASSHOPPER_CIPHER_CTX *ctx = (GRASSHOPPER_CIPHER_CTX *)vctx;
    if (ctx != NULL) {
        OPENSSL_clear_free(ctx, sizeof(*ctx));
    }
}

static void *grasshopper_cipher_dupctx(void *vctx)
{
    GRASSHOPPER_CIPHER_CTX *ctx = (GRASSHOPPER_CIPHER_CTX *)vctx;
    GRASSHOPPER_CIPHER_CTX *dup;

    if (ctx == NULL)
        return NULL;

    dup = OPENSSL_malloc(sizeof(*dup));
    if (dup == NULL)
        return NULL;

    *dup = *ctx;
    return dup;
}

static void *grasshopper_cipher_newctx(void *provctx, const GOST_cipher *alg)
{
    GRASSHOPPER_CIPHER_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx == NULL)
        return NULL;

    ctx->provctx = (PROVIDER_CTX *)provctx;
    ctx->alg = alg;
    ctx->padding = alg->padding;
    switch (alg->nid) {
    case NID_kuznyechik_ctr_acpkm:
    case NID_kuznyechik_ctr_acpkm_omac:
        ctx->key_meshing = 4096;
    }

    return ctx;
}

#define IMPLEMENT_GRASSHOPPER_CIPHER_NEWCTX(name) \
static OSSL_FUNC_cipher_newctx_fn name##_newctx; \
static void *name##_newctx(void *provctx) \
{ \
    return grasshopper_cipher_newctx(provctx, &name); \
}

static const OSSL_PARAM *grasshopper_cipher_gettable_params(void *provctx)
{
    static const OSSL_PARAM known_gettable_params[] = {
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_HAS_RAND_KEY, NULL),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_END
    };

    (void)provctx; /* mark as unused */
    return known_gettable_params;
}

static int grasshopper_get_params(const GOST_cipher *alg, OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    /*
     * 0: no special key generation, so EVP_CIPHER_CTX_rand_key() falls
     * back to RAND_priv_bytes_ex() of the key length. With 1 it would go
     * through EVP_CTRL_RAND_KEY, which (for DES's sake) passes the
     * RANDOM_KEY param with a zero-sized buffer -- CMS encryption then
     * failed with "set_string_internal: too small buffer".
     */
    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_HAS_RAND_KEY);
    if (p != NULL && !OSSL_PARAM_set_int(p, 0))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_MODE);
    if (p != NULL && !OSSL_PARAM_set_uint(p, alg->mode))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, alg->keylen))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, alg->ivlen))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_BLOCK_SIZE);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, alg->blocksize))
        return OSSL_ERR;

    return OSSL_OK;
}

#define IMPLEMENT_GRASSHOPPER_CIPHER_GET_PARAMS(name) \
static OSSL_FUNC_cipher_get_params_fn name##_get_params; \
static int name##_get_params(OSSL_PARAM *params) \
{ \
    return grasshopper_get_params(&name, params); \
}

static const OSSL_PARAM *grasshopper_cipher_gettable_ctx_params(void *cctx,
                                                                void *provctx)
{
    static const OSSL_PARAM known_gettable_ctx_params[] = {
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_HAS_RAND_KEY, NULL),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_PBE_PRF, NULL),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_NUM, NULL),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, NULL),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_IV, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_UPDATED_IV, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_RANDOM_KEY, NULL, 0),
        OSSL_PARAM_END
    };

    (void)cctx;     /* mark as unused */
    (void)provctx;  /* mark as unused */
    return known_gettable_ctx_params;
}

static int grasshopper_cipher_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    GRASSHOPPER_CIPHER_CTX *ctx = (GRASSHOPPER_CIPHER_CTX *)vctx;
    OSSL_PARAM *p;

    if (ctx == NULL || ctx->alg == NULL)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

    if (CIPHER_CTX_WITH_IV(ctx)) {
        p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IV);
        if (p != NULL
                && !OSSL_PARAM_set_octet_string_or_ptr(p, ctx->oiv, ctx->alg->ivlen))
            return OSSL_ERR;

        p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_UPDATED_IV);
        if (p != NULL
                && !OSSL_PARAM_set_octet_string_or_ptr(p, ctx->iv, ctx->alg->ivlen))
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_NUM);
    if (p != NULL && !OSSL_PARAM_set_uint(p, ctx->count))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_PADDING);
    if (p != NULL && !OSSL_PARAM_set_uint(p, (unsigned int)ctx->padding))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_PBE_PRF);
    if (p != NULL && !OSSL_PARAM_set_int(p, ctx->prf))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_RANDOM_KEY);
    if (p != NULL) {
        unsigned char key[GRASSHOPPER_KEY_SIZE];

        if (RAND_priv_bytes(key, sizeof(key)) <= 0)
            return OSSL_ERR;

        if (!OSSL_PARAM_set_octet_string(p, key, sizeof(key))) {
            OPENSSL_cleanse(key, sizeof(key));
            return OSSL_ERR;
        }
        OPENSSL_cleanse(key, sizeof(key));
    }

    return grasshopper_get_params(ctx->alg, params);
}

static const OSSL_PARAM *grasshopper_cipher_settable_ctx_params(void *cctx,
                                                                void *provctx)
{
    static const OSSL_PARAM known_settable_ctx_params[] = {
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, NULL),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_KEY_MESH, NULL),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_IV, NULL, 0),
        OSSL_PARAM_END
    };

    (void)cctx;     /* mark as unused */
    (void)provctx;  /* mark as unused */
    return known_settable_ctx_params;
}

static int gh_ctx_set_iv(GRASSHOPPER_CIPHER_CTX *ctx,
                         const unsigned char *iv, size_t ivlen)
{
    if (ctx == NULL || ctx->alg == NULL)
        return OSSL_ERR;

    if (iv == NULL || ivlen != ctx->alg->ivlen)
        return OSSL_ERR;

    /* CTR: the first counter block is IV || 0^(n/2) (GOST R 34.13-2015
     * 5.2.1), so the rest of the block is cleared, not left over from
     * the previous message */
    memcpy(ctx->oiv, iv, ivlen);
    memset(ctx->iv, 0, sizeof(ctx->iv));
    memcpy(ctx->iv, iv, ivlen);
    ctx->oiv_set = 1;
    ctx->count = 0;
    ctx->num = 0;

    return OSSL_OK;
}

static int grasshopper_cipher_set_ctx_params(void *vctx,
                                             const OSSL_PARAM params[])
{
    GRASSHOPPER_CIPHER_CTX *ctx = (GRASSHOPPER_CIPHER_CTX *)vctx;
    const OSSL_PARAM *p;

    if (ctx == NULL || ctx->alg == NULL)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_PADDING);
    if (p != NULL) {
        unsigned int padding = 0;
        if (!OSSL_PARAM_get_uint(p, &padding))
            return OSSL_ERR;

        if (ctx->alg->padding == EVP_NO_PADDING && padding != EVP_NO_PADDING)
            return OSSL_ERR;
        ctx->padding = (int)padding;
    }

    if (ctx->key_meshing) {
        p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_KEY_MESH);
        if (p != NULL) {
            unsigned int mesh = 0;
            if (!OSSL_PARAM_get_uint(p, &mesh))
                return OSSL_ERR;
            if (mesh == 0 || (mesh & GH_BLOCK_MASK) != 0)
                return OSSL_ERR;
            ctx->key_meshing = mesh;
        }
    }

    if (CIPHER_CTX_WITH_IV(ctx)) {
        p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_IV);
        if (p != NULL) {
            const void *tmp = NULL;
            size_t tmplen = 0;

            if (!OSSL_PARAM_get_octet_string_ptr(p, &tmp, &tmplen))
                return OSSL_ERR;
            if (gh_ctx_set_iv(ctx, tmp, tmplen) != OSSL_OK)
                return OSSL_ERR;
        }
    }

    return OSSL_OK;
}

/* ------------------------------------------------------------------
 *  kuznyechik-ctr-acpkm PKCS#12/PBES2 AlgorithmIdentifier support --
 *  see magma_cipher.c's equivalent section (magma-ctr-acpkm) for
 *  the full explanation; identical mechanism and reasoning, just
 *  GRASSHOPPER_CIPHER_CTX/gh_ctx_set_iv() instead of
 *  GOST_CIPHER_CTX/gost_ctx_set_iv(), and ivlen=8 (n=16) instead of
 *  ivlen=4 (n=12).
 * ------------------------------------------------------------------ */
#define GOST_GRASSHOPPER_ACPKM_UKM_FILLER_LEN 8
/*
 * ACPKM section size N when the cipher is described by an
 * AlgorithmIdentifier, i.e. CMS content encryption (EnvelopedData and
 * EncryptedData) and PBES2: Р 1323565.1.025-2019 8.3.1 gives "размер
 * секции (см. Р 1323565.1.017) — 256 Кбайт" for
 * id-gostr3412-2015-kuznyechik-ctracpkm[-omac], and 10.2 applies it to
 * EncryptedData. gost-engine uses the same value for CMS and PKCS#12. The
 * default of newctx() (4 KB, Р 1323565.1.017-2018, also the TLS 1.2 value
 * of Р 1323565.1.020-2018 / RFC 9189) stays for every other use.
 */
#define GOST_GRASSHOPPER_ACPKM_CMS_SECTION (256 * 1024)
#define GOST_GRASSHOPPER_ACPKM_UKM_MAX_LEN (GRASSHOPPER_BLOCK_SIZE + GOST_GRASSHOPPER_ACPKM_UKM_FILLER_LEN)
#define GOST_GRASSHOPPER_ACPKM_UKM_MAX_DER_LEN (4 + GOST_GRASSHOPPER_ACPKM_UKM_MAX_LEN)

static const OSSL_PARAM *grasshopper_ctr_acpkm_gettable_ctx_params(void *cctx, void *provctx)
{
    /* Same list as grasshopper_cipher_gettable_ctx_params() (this file's
     * shared handler for the other modes), plus ALGORITHM_ID_PARAMS. */
    static const OSSL_PARAM known_gettable_ctx_params[] = {
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_HAS_RAND_KEY, NULL),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_PBE_PRF, NULL),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_NUM, NULL),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, NULL),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_IV, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_UPDATED_IV, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_RANDOM_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS, NULL, 0),
        OSSL_PARAM_octet_ptr(OSSL_CIPHER_PARAM_TLS_MAC, NULL, 0),
        OSSL_PARAM_END
    };

    (void)cctx;
    (void)provctx;
    return known_gettable_ctx_params;
}

static const OSSL_PARAM *grasshopper_ctr_acpkm_settable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM known_settable_ctx_params[] = {
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, NULL),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_KEY_MESH, NULL),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_IV, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_TLSTREE, NULL, 0),
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_TLS_VERSION, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_TLS_MAC_SIZE, NULL),
        OSSL_PARAM_END
    };

    (void)cctx;
    (void)provctx;
    return known_settable_ctx_params;
}

static int grasshopper_ctr_acpkm_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    GRASSHOPPER_CIPHER_CTX *ctx = (GRASSHOPPER_CIPHER_CTX *)vctx;
    OSSL_PARAM *p;

    if (grasshopper_cipher_get_ctx_params(vctx, params) != OSSL_OK)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS);
    if (p != NULL) {
        unsigned char der[GOST_GRASSHOPPER_ACPKM_UKM_MAX_DER_LEN];
        size_t ukmlen = ctx->alg->ivlen + GOST_GRASSHOPPER_ACPKM_UKM_FILLER_LEN;

        if (!ctx->oiv_set)
            return OSSL_ERR;

        der[0] = 0x30;
        der[1] = (unsigned char)(2 + ukmlen);
        der[2] = 0x04;
        der[3] = (unsigned char)ukmlen;
        memcpy(der + 4, ctx->oiv, ctx->alg->ivlen);
        if (RAND_bytes(der + 4 + ctx->alg->ivlen, GOST_GRASSHOPPER_ACPKM_UKM_FILLER_LEN) <= 0)
            return OSSL_ERR;

        if (!OSSL_PARAM_set_octet_string(p, der, 4 + ukmlen))
            return OSSL_ERR;
        /* The message is described by an AlgorithmIdentifier (CMS, PBES2):
         * its section size, see GOST_GRASSHOPPER_ACPKM_CMS_SECTION */
        if (ctx->key_meshing)
            ctx->key_meshing = GOST_GRASSHOPPER_ACPKM_CMS_SECTION;
    }

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_TLS_MAC);
    if (p != NULL
        && !OSSL_PARAM_set_octet_ptr(p, ctx->tls_mac, ctx->tls_mac_size))
        return OSSL_ERR;

    return OSSL_OK;
}

static int gost_grasshopper_set_key(GRASSHOPPER_CIPHER_CTX *ctx,
                                    const unsigned char *key, size_t keylen);

/*
 * TLS 1.2 CTR_OMAC (RFC 9189, R 1323565.1.020-2018): libssl hands over the
 * sequence number of each record (EVP_CTRL_TLSTREE). The record is
 * encrypted under TLSTREE(K, seqnum), derived from the key set at init,
 * with IV + seqnum as IV and the ACPKM sections counted from its start.
 */
static int grasshopper_ctr_acpkm_tlstree(GRASSHOPPER_CIPHER_CTX *ctx,
                                         const OSSL_PARAM *p)
{
    unsigned char key[GRASSHOPPER_KEY_SIZE];
    const void *seq = NULL;
    size_t seqlen = 0;
    int ret;

    if (!OSSL_PARAM_get_octet_string_ptr(p, &seq, &seqlen) || seqlen != 8) {
        GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
        return OSSL_ERR;
    }
    if (!ctx->key_set) {
        GOST_error(GOST_R_KEY_IS_NOT_INITIALIZED);
        return OSSL_ERR;
    }
    if (!ctx->oiv_set) {
        GOST_error(GOST_R_INVALID_IV_LENGTH);
        return OSSL_ERR;
    }

    ret = gost_tlstree_grasshopper_cbc(ctx->master.k.b, sizeof(ctx->master.k.b),
                                       seq, seqlen, key, sizeof(key)) > 0
        && gost_grasshopper_set_key(ctx, key, sizeof(key)) == OSSL_OK;
    OPENSSL_cleanse(key, sizeof(key));
    if (!ret)
        return OSSL_ERR;

    memset(ctx->iv, 0, sizeof(ctx->iv));
    gost_tlstree_record_iv(ctx->oiv, ctx->alg->ivlen, seq, ctx->iv);
    ctx->count = 0;
    ctx->num = 0;
    return OSSL_OK;
}

static int grasshopper_ctr_acpkm_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    GRASSHOPPER_CIPHER_CTX *ctx = (GRASSHOPPER_CIPHER_CTX *)vctx;
    const OSSL_PARAM *p;

    if (grasshopper_cipher_set_ctx_params(vctx, params) != OSSL_OK)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS);
    if (p != NULL) {
        const void *tmp = NULL;
        size_t tmplen = 0;
        size_t ukmlen = ctx->alg->ivlen + GOST_GRASSHOPPER_ACPKM_UKM_FILLER_LEN;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &tmp, &tmplen))
            return OSSL_ERR;
        if (tmplen != 4 + ukmlen
            || ((const unsigned char *)tmp)[0] != 0x30
            || ((const unsigned char *)tmp)[1] != (unsigned char)(2 + ukmlen)
            || ((const unsigned char *)tmp)[2] != 0x04
            || ((const unsigned char *)tmp)[3] != (unsigned char)ukmlen) {
            GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
            return OSSL_ERR;
        }
        if (gh_ctx_set_iv(ctx, (const unsigned char *)tmp + 4, ctx->alg->ivlen) != OSSL_OK)
            return OSSL_ERR;
        /* see GOST_GRASSHOPPER_ACPKM_CMS_SECTION */
        if (ctx->key_meshing)
            ctx->key_meshing = GOST_GRASSHOPPER_ACPKM_CMS_SECTION;
    }

    /* Set by libssl for the TLS 1.2 record layer (tls1_set_crypto_state()) */
    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLS_MAC_SIZE);
    if (p != NULL && !OSSL_PARAM_get_size_t(p, &ctx->tls_mac_size))
        return OSSL_ERR;

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLSTREE);
    if (p != NULL && grasshopper_ctr_acpkm_tlstree(ctx, p) != OSSL_OK)
        return OSSL_ERR;

    return OSSL_OK;
}

/* Set 256 bit  key into context */
static int gost_grasshopper_set_key(GRASSHOPPER_CIPHER_CTX *ctx,
                                    const unsigned char *key, size_t keylen)
{
    if (ctx == NULL || ctx->alg == NULL)
        return OSSL_ERR;

    if (key == NULL || keylen != ctx->alg->keylen)
        return OSSL_ERR;

    /* schedule key */
    grasshopper_copy128(&ctx->cctx.key.k.k[0],
                        (const grasshopper_w128_t *)(key));
    grasshopper_copy128(&ctx->cctx.key.k.k[1],
                        (const grasshopper_w128_t *)(key + 16));

    grasshopper_set_encrypt_key(&ctx->cctx.encrypt_round_keys, &ctx->cctx.key);
    /* Only ECB and CBC ever run the block cipher backwards; CTR(-ACPKM),
     * OFB and CFB decrypt with the encryption schedule too */
    if (ctx->alg->mode == EVP_CIPH_ECB_MODE || ctx->alg->mode == EVP_CIPH_CBC_MODE)
        grasshopper_set_decrypt_key(&ctx->cctx.decrypt_round_keys, &ctx->cctx.key);

    ctx->key_set = 1;

    return OSSL_OK;
}

static int gh_ctx_init_prf(GRASSHOPPER_CIPHER_CTX *ctx)
{
    const char *params = provider_get_param(ctx->provctx, GOST_PARAM_PBE_PARAMS);
    int nid = NID_id_tc26_hmac_gost_3411_2012_512;

    if (params != NULL) {
        switch (OBJ_txt2nid(params)) {
        case NID_id_GostR3411_94:
            nid = NID_id_HMACGostR3411_94;
            break;
        case NID_id_GostR3411_2012_256:
            nid = NID_id_tc26_hmac_gost_3411_2012_256;
            break;
        case NID_id_GostR3411_2012_512:
            nid = NID_id_tc26_hmac_gost_3411_2012_512;
            break;
        }
    }
    ctx->prf = nid;
    return nid;
}

static int grasshopper_cipher_ctx_init(void *vctx, int enc,
                                       const unsigned char *key, size_t keylen,
                                       const unsigned char *iv, size_t ivlen,
                                       const OSSL_PARAM params[])
{
    GRASSHOPPER_CIPHER_CTX *ctx = (GRASSHOPPER_CIPHER_CTX *)vctx;

    if (ctx == NULL || ctx->alg == NULL)
        return OSSL_ERR;

    ctx->encrypt = enc;
    gh_ctx_init_prf(ctx);

    if (CIPHER_CTX_WITH_IV(ctx)) {
        if (iv != NULL && gh_ctx_set_iv(ctx, iv, ivlen) != OSSL_OK)
            return OSSL_ERR;
    }

    if (key != NULL) {
        if (gost_grasshopper_set_key(ctx, key, keylen) != OSSL_OK)
            return OSSL_ERR;
        /* save master key */
        memcpy(&ctx->master, &ctx->cctx.key, sizeof(ctx->master));
    } else if (iv != NULL && ctx->key_set
               && memcmp(&ctx->cctx.key, &ctx->master, sizeof(ctx->master)) != 0) {
        /* A new message under the same key: start again from the key set
         * at init, not from the one ACPKM (RFC 8645) or TLSTREE moved to */
        if (gost_grasshopper_set_key(ctx, ctx->master.k.b,
                                     sizeof(ctx->master.k.b)) != OSSL_OK)
            return OSSL_ERR;
    }

    if (grasshopper_cipher_set_ctx_params(vctx, params) != OSSL_OK)
        return OSSL_ERR;

    return OSSL_OK;
}

static int grasshopper_cipher_ctx_einit(void *vctx,
                                        const unsigned char *key, size_t keylen,
                                        const unsigned char *iv, size_t ivlen,
                                        const OSSL_PARAM params[])
{
    return grasshopper_cipher_ctx_init(vctx, 1, key, keylen, iv, ivlen, params);
}

static int grasshopper_cipher_ctx_dinit(void *vctx,
                                        const unsigned char *key, size_t keylen,
                                        const unsigned char *iv, size_t ivlen,
                                        const OSSL_PARAM params[])
{
    return grasshopper_cipher_ctx_init(vctx, 0, key, keylen, iv, ivlen, params);
}

static OSSL_FUNC_cipher_final_fn grasshopper_stream_final;
static int grasshopper_stream_final(void *cctx,
                                    unsigned char *out, size_t *outl,
                                    size_t outsize)
{
    (void)cctx;     /* mark as unused */
    (void)out;      /* mark as unused */
    (void)outsize;  /* mark as unused */
    if (outl == NULL)
        return OSSL_ERR;

    /* nothing to do on stream ciphers */
    *outl = 0;
    return OSSL_OK;
}

/* CFB */
static OSSL_FUNC_cipher_update_fn grasshopper_cfb_update;
static int grasshopper_cfb_update(void *cctx,
                                  unsigned char *out, size_t *outl,
                                  size_t outsize,
                                  const unsigned char *in, size_t inl)
{
    GRASSHOPPER_CIPHER_CTX *ctx = (GRASSHOPPER_CIPHER_CTX *)cctx;
    unsigned char *buf, *iv, val;
    unsigned int i;

    if (ctx == NULL || outl == NULL)
        return OSSL_ERR;

    if (!ctx->key_set) {
        GOST_error(GOST_R_KEY_IS_NOT_INITIALIZED);
        return OSSL_ERR;
    }
    if (!ctx->oiv_set) {
        GOST_error(GOST_R_INVALID_IV_LENGTH);
        return OSSL_ERR;
    }

    if (in == NULL || inl == 0) {
        *outl = 0;
        return OSSL_OK;
    }

    *outl = inl;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < inl)
        return OSSL_ERR;

    buf = ctx->buf;
    iv = ctx->iv;
        
   /* process partial block if any */
    if (ctx->count > 0) {
        for (i = ctx->count; i < GRASSHOPPER_BLOCK_SIZE && inl > 0;
             i++, in++, out++, inl--) {
            val = *in;
            *out = buf[i] ^ val;
            iv[i] = ctx->encrypt ? *out : val;
        }
        if (i == GRASSHOPPER_BLOCK_SIZE) {
            ctx->count = 0;
        } else {
            ctx->count = i;
            return OSSL_OK;
        }        
    }

    while (inl >= GRASSHOPPER_BLOCK_SIZE) {

        grasshopper_encrypt(ctx, iv, buf);
        
        if (!ctx->encrypt)
            memcpy(iv, in, GRASSHOPPER_BLOCK_SIZE);

        xor_block128(out, buf, in);
        if (ctx->encrypt)
            memcpy(iv, out, GRASSHOPPER_BLOCK_SIZE);

        in += GRASSHOPPER_BLOCK_SIZE;
        out += GRASSHOPPER_BLOCK_SIZE;
        inl -= GRASSHOPPER_BLOCK_SIZE;
    }

    /* Process rest of buffer */
    if (inl > 0) {
        grasshopper_encrypt(ctx, iv, buf);
        for (i = 0; i < inl; i++) {
            val = in[i];
            out[i] = buf[i] ^ val;
            iv[i] = ctx->encrypt ? out[i] : val;
        }
        ctx->count = i;
    } else {
        ctx->count = 0;
    }

    return OSSL_OK;
}

/*
 * Fixed 128-bit IV implementation makes shift register redundant.
 */
static inline void gost_grasshopper_cnt_next(GRASSHOPPER_CIPHER_CTX *ctx)
{
    grasshopper_encrypt(ctx, ctx->iv, ctx->buf);
    memcpy(ctx->iv, ctx->buf, GRASSHOPPER_BLOCK_SIZE); /* ctx->alg->ivlen */
}

/* OFB */
static OSSL_FUNC_cipher_update_fn grasshopper_ofb_update;
static int grasshopper_ofb_update(void *cctx,
                                  unsigned char *out, size_t *outl,
                                  size_t outsize,
                                  const unsigned char *in, size_t inl)
{
    GRASSHOPPER_CIPHER_CTX *ctx = (GRASSHOPPER_CIPHER_CTX *)cctx;
    unsigned char *buf;
    unsigned int i;

    if (ctx == NULL || outl == NULL)
        return OSSL_ERR;

    if (!ctx->key_set) {
        GOST_error(GOST_R_KEY_IS_NOT_INITIALIZED);
        return OSSL_ERR;
    }
    if (!ctx->oiv_set) {
        GOST_error(GOST_R_INVALID_IV_LENGTH);
        return OSSL_ERR;
    }

    if (in == NULL || inl == 0) {
        *outl = 0;
        return OSSL_OK;
    }

    *outl = inl;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < inl)
        return OSSL_ERR;

    buf = ctx->buf;
        
    /* process partial block if any */
    if (ctx->count > 0) {
        for (i = ctx->count; i < GRASSHOPPER_BLOCK_SIZE && inl > 0;
             i++, in++, out++, inl--) {
            *out = buf[i] ^ *in;
        }
        if (i == GRASSHOPPER_BLOCK_SIZE) {
            ctx->count = 0;
        } else {
            ctx->count = i;
            return OSSL_OK;
        }        
    }

    while (inl >= GRASSHOPPER_BLOCK_SIZE) {
        /* Encrypt: block cipher current iv */
        gost_grasshopper_cnt_next(ctx);

        /*
         * xor next block of input text with it and output it
         */
        xor_block128(out, buf, in);

        in += GRASSHOPPER_BLOCK_SIZE;
        out += GRASSHOPPER_BLOCK_SIZE;
        inl -= GRASSHOPPER_BLOCK_SIZE;
    }

    /* Process rest of buffer */
    if (inl > 0) {
        gost_grasshopper_cnt_next(ctx);
        for (i = 0; i < inl; i++) {
            out[i] = buf[i] ^ in[i];
        }
        ctx->count = i;
    } else {
        ctx->count = 0;
    }

    return OSSL_OK;
}

static void acpkm_next(GRASSHOPPER_CIPHER_CTX *ctx)
{
    unsigned char newkey[GRASSHOPPER_KEY_SIZE];

    grasshopper_encrypt(ctx, ACPKM_D_2018, newkey);
    grasshopper_encrypt(ctx, ACPKM_D_2018 + GRASSHOPPER_BLOCK_SIZE, newkey + GRASSHOPPER_BLOCK_SIZE);

    /* set new key */
    gost_grasshopper_set_key(ctx, newkey, sizeof(newkey));
    OPENSSL_cleanse(newkey, sizeof(newkey));
}

#define GRASSHOPPER_BLOCK_MASK (GRASSHOPPER_BLOCK_SIZE - 1)
static inline void grasshopper_acpkm_mesh(GRASSHOPPER_CIPHER_CTX *ctx)
{
    if (ctx->key_meshing && ctx->num >= ctx->key_meshing) {
        acpkm_next(ctx);
        ctx->num &= GRASSHOPPER_BLOCK_MASK;
    }
}

/* Grasshopper CTR mode */
static OSSL_FUNC_cipher_update_fn grasshopper_ctr_update;
static int grasshopper_ctr_update(void *cctx,
                                  unsigned char *out, size_t *outl,
                                  size_t outsize,
                                  const unsigned char *in, size_t inl)
{
    GRASSHOPPER_CIPHER_CTX *ctx = (GRASSHOPPER_CIPHER_CTX *)cctx;
    unsigned char *buf, *iv;
    unsigned int i;

    if (ctx == NULL || outl == NULL)
        return OSSL_ERR;

    if (!ctx->key_set) {
        GOST_error(GOST_R_KEY_IS_NOT_INITIALIZED);
        return OSSL_ERR;
    }
    if (!ctx->oiv_set) {
        GOST_error(GOST_R_INVALID_IV_LENGTH);
        return OSSL_ERR;
    }

    if (in == NULL || inl == 0) {
        *outl = 0;
        return OSSL_OK;
    }

    *outl = inl;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < inl)
        return OSSL_ERR;

    buf = ctx->buf;
    iv = ctx->iv;
        
   /* process partial block if any */
    if (ctx->count > 0) {
        for (i = ctx->count; i < GRASSHOPPER_BLOCK_SIZE && inl > 0;
             i++, in++, out++, inl--) {
            *out = buf[i] ^ *in;
            ctx->num++;
        }
        if (i == GRASSHOPPER_BLOCK_SIZE) {
            ctx->count = 0;
        } else {
            ctx->count = i;
            return OSSL_OK;
        }        
    }

    while (inl >= GRASSHOPPER_BLOCK_SIZE) {
        grasshopper_acpkm_mesh(ctx);
        grasshopper_encrypt(ctx, iv, buf);
        ctr_inc(iv, GRASSHOPPER_BLOCK_SIZE);

        grasshopper_copy128((grasshopper_w128_t *)out,
                            (grasshopper_w128_t *)in);
        grasshopper_append128((grasshopper_w128_t *)out,
                              (grasshopper_w128_t *)buf);
        
        in += GRASSHOPPER_BLOCK_SIZE;
        out += GRASSHOPPER_BLOCK_SIZE;
        ctx->num += GRASSHOPPER_BLOCK_SIZE;
        inl -= GRASSHOPPER_BLOCK_SIZE;
    }

    /* Process rest of buffer */
    if (inl > 0) {
        grasshopper_acpkm_mesh(ctx);
        grasshopper_encrypt(ctx, iv, buf);
        ctr_inc(iv, GRASSHOPPER_BLOCK_SIZE);
        for (i = 0; i < inl; i++) {
            out[i] = buf[i] ^ in[i];
        }
        ctx->num += i;
        ctx->count = i;
    }

    return OSSL_OK;
}

/*
 * CTR-ACPKM. In the TLS 1.2 record layer, a provided cipher strips the MAC
 * off the decrypted record itself and hands it back as
 * OSSL_CIPHER_PARAM_TLS_MAC, libssl then verifies it (tls_common.c).
 */
static OSSL_FUNC_cipher_update_fn grasshopper_ctr_acpkm_update;
static int grasshopper_ctr_acpkm_update(void *cctx,
                                        unsigned char *out, size_t *outl,
                                        size_t outsize,
                                        const unsigned char *in, size_t inl)
{
    GRASSHOPPER_CIPHER_CTX *ctx = (GRASSHOPPER_CIPHER_CTX *)cctx;

    if (grasshopper_ctr_update(cctx, out, outl, outsize, in, inl) != OSSL_OK)
        return OSSL_ERR;

    if (ctx->tls_mac_size > 0 && !ctx->encrypt && out != NULL) {
        if (*outl < ctx->tls_mac_size)
            return OSSL_ERR;
        *outl -= ctx->tls_mac_size;
        ctx->tls_mac = out + *outl;
    }

    return OSSL_OK;
}

/* CBC */
static int grasshopper_cbc_encrypt(GRASSHOPPER_CIPHER_CTX *ctx,
                                   unsigned char *out, size_t *outl,
                                   size_t outsize,
                                   const unsigned char *in, size_t inl)
{
    size_t length = (ctx->count + inl) & ~(GRASSHOPPER_BLOCK_SIZE - 1);
    unsigned char *buf, *iv;
    unsigned int i;

    *outl = length;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < length)
        return OSSL_ERR;

    buf = ctx->buf;
    iv = ctx->iv;
        
    if (ctx->count) {
        for (i = ctx->count; i < GRASSHOPPER_BLOCK_SIZE && inl > 0;
             i++, in++, inl--) {
            buf[i] = *in;
        }
        if (i == GRASSHOPPER_BLOCK_SIZE) {
            grasshopper_append128((grasshopper_w128_t *)iv,
                                (const grasshopper_w128_t *)buf);
            grasshopper_encrypt(ctx, iv, out);
            memcpy(iv, out, GRASSHOPPER_BLOCK_SIZE);
            out += GRASSHOPPER_BLOCK_SIZE;
            ctx->count = 0;
        } else {
            ctx->count = i;
            return OSSL_OK;
        }
    }

    while (inl >= GRASSHOPPER_BLOCK_SIZE) {

        grasshopper_append128((grasshopper_w128_t *)iv,
                              (const grasshopper_w128_t *)in);
        grasshopper_encrypt(ctx, iv, out);
        memcpy(iv, out, GRASSHOPPER_BLOCK_SIZE);

        in += GRASSHOPPER_BLOCK_SIZE;
        out += GRASSHOPPER_BLOCK_SIZE;
        inl -= GRASSHOPPER_BLOCK_SIZE;
    }

    if (inl > 0) {
        memcpy(ctx->buf, in, inl);
        ctx->count = (unsigned int)inl;
    }

    return OSSL_OK;
}

static int grasshopper_cbc_decrypt(GRASSHOPPER_CIPHER_CTX *ctx,
                                   unsigned char *out, size_t *outl,
                                   size_t outsize,
                                   const unsigned char *in, size_t inl)
{
    const int padding = (ctx->padding != EVP_NO_PADDING);
    const size_t REST_SIZE = padding ? GRASSHOPPER_BLOCK_SIZE + 1 : GRASSHOPPER_BLOCK_SIZE;
    unsigned char tmp[GRASSHOPPER_BLOCK_SIZE];
    unsigned char *buf, *iv;
    size_t length;
    unsigned int i;

    length = ctx->count + inl;
    if (length > 0) {
        if (padding)
            length = (length - 1) & ~(GRASSHOPPER_BLOCK_SIZE - 1);
        else
            length = length & ~(GRASSHOPPER_BLOCK_SIZE - 1);
    }

    *outl = length;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < length)
        return OSSL_ERR;

    buf = ctx->buf;
    iv = ctx->iv;

    /* Flush the buffered partial/full block from the previous call */        
    if (ctx->count) {
        for (i = ctx->count; i < GRASSHOPPER_BLOCK_SIZE && inl > 0;
             i++, in++, inl--) {
            ctx->buf[i] = *in;
        }
        if (i == GRASSHOPPER_BLOCK_SIZE && inl > 0) {
            grasshopper_decrypt(ctx, ctx->buf, out);
            grasshopper_append128((grasshopper_w128_t *)out,
                                  (grasshopper_w128_t *)iv);
            memcpy(iv, buf, GRASSHOPPER_BLOCK_SIZE);
            out += GRASSHOPPER_BLOCK_SIZE;
            ctx->count = 0;
        } else {
            ctx->count = i;
            return OSSL_OK;
        }
    }

    /*
     * Decrypt all blocks except the last one.
     * Copy ciphertext to tmp before writing plaintext to guard against
     * in-place aliasing (in == out).
     */
    while (inl >= REST_SIZE) {
        memcpy(tmp, in, GRASSHOPPER_BLOCK_SIZE);
        grasshopper_decrypt(ctx, in, out);
        grasshopper_append128((grasshopper_w128_t *)out,
                              (grasshopper_w128_t *)iv);
        memcpy(iv, tmp, GRASSHOPPER_BLOCK_SIZE);

        in += GRASSHOPPER_BLOCK_SIZE;
        out += GRASSHOPPER_BLOCK_SIZE;
        inl -= GRASSHOPPER_BLOCK_SIZE;
    }

    if (inl > 0) {
        memcpy(ctx->buf, in, inl);
        ctx->count = (unsigned int)inl;
    }

    return OSSL_OK;
}

static OSSL_FUNC_cipher_update_fn grasshopper_cbc_update;
static int grasshopper_cbc_update(void *cctx,
                                  unsigned char *out, size_t *outl,
                                  size_t outsize,
                                  const unsigned char *in, size_t inl)
{
    GRASSHOPPER_CIPHER_CTX *ctx = (GRASSHOPPER_CIPHER_CTX *)cctx;

    if (ctx == NULL || outl == NULL)
        return OSSL_ERR;

    if (!ctx->key_set) {
        GOST_error(GOST_R_KEY_IS_NOT_INITIALIZED);
        return OSSL_ERR;
    }
    if (!ctx->oiv_set) {
        GOST_error(GOST_R_INVALID_IV_LENGTH);
        return OSSL_ERR;
    }

    *outl = 0;
    if (in == NULL || inl == 0)
        return OSSL_OK;

    if (ctx->encrypt)
        return grasshopper_cbc_encrypt(ctx, out, outl, outsize, in, inl);

    return grasshopper_cbc_decrypt(ctx, out, outl, outsize, in, inl);
}

static int grasshopper_cbc_final_encrypt(GRASSHOPPER_CIPHER_CTX *ctx,
                                         unsigned char *out, size_t *outl,
                                         size_t outsize)
{
    if (ctx->padding == EVP_NO_PADDING) {
        if (ctx->count)
            return OSSL_ERR;
        *outl = 0;
        return OSSL_OK;
    }

    *outl = GRASSHOPPER_BLOCK_SIZE;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < GRASSHOPPER_BLOCK_SIZE)
        return OSSL_ERR;

    /* add padding */
    if (!gost_pad_block(ctx->buf, GRASSHOPPER_BLOCK_SIZE,
                        ctx->padding, ctx->count))
        return OSSL_ERR;

    /* encrypt padded block */
    grasshopper_append128((grasshopper_w128_t *)ctx->iv,
                          (const grasshopper_w128_t *)ctx->buf);
    grasshopper_encrypt(ctx, ctx->iv, out);
    memcpy(ctx->iv, out, GRASSHOPPER_BLOCK_SIZE);
    ctx->count = 0;

    return OSSL_OK;
}

static int grasshopper_cbc_final_decrypt(GRASSHOPPER_CIPHER_CTX *ctx,
                                         unsigned char *out, size_t *outl,
                                         size_t outsize)
{
    if (ctx->padding == EVP_NO_PADDING && ctx->count == 0) {
        *outl = 0;
        return OSSL_OK;
    }

    if (ctx->count != GRASSHOPPER_BLOCK_SIZE)
        return OSSL_ERR;

    *outl = GRASSHOPPER_BLOCK_SIZE;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < GRASSHOPPER_BLOCK_SIZE)
        return OSSL_ERR;

    /* decrypt buffer block */
    grasshopper_decrypt(ctx, ctx->buf, out);
    grasshopper_append128((grasshopper_w128_t *)out,
                          (grasshopper_w128_t *)ctx->iv);
    memcpy(ctx->iv, ctx->buf, GRASSHOPPER_BLOCK_SIZE);

    /* remove padding */
    if (!gost_unpad_block(out, GRASSHOPPER_BLOCK_SIZE,
                          ctx->padding, outl))
        return OSSL_ERR;

    ctx->count = 0;
    return OSSL_OK;
}

static OSSL_FUNC_cipher_final_fn grasshopper_cbc_final;
static int grasshopper_cbc_final(void *cctx,
                                 unsigned char *out, size_t *outl,
                                 size_t outsize)
{
    GRASSHOPPER_CIPHER_CTX *ctx = (GRASSHOPPER_CIPHER_CTX *)cctx;

    if (ctx == NULL || outl == NULL)
        return OSSL_ERR;

    if (!ctx->key_set) {
        GOST_error(GOST_R_KEY_IS_NOT_INITIALIZED);
        return OSSL_ERR;
    }
    if (!ctx->oiv_set) {
        GOST_error(GOST_R_INVALID_IV_LENGTH);
        return OSSL_ERR;
    }

    if (ctx->encrypt)
        return grasshopper_cbc_final_encrypt(ctx, out, outl, outsize);

    return grasshopper_cbc_final_decrypt(ctx, out, outl, outsize);
}

/* ECB */
static int grasshopper_ecb_encrypt(GRASSHOPPER_CIPHER_CTX *ctx,
                                   unsigned char *out, size_t *outl,
                                   size_t outsize,
                                   const unsigned char *in, size_t inl)
{
    size_t length = (ctx->count + inl) & ~(GRASSHOPPER_BLOCK_SIZE - 1);

    *outl = length;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < length)
        return OSSL_ERR;

    if (ctx->count) {
        unsigned int i;
        for (i = ctx->count; i < GRASSHOPPER_BLOCK_SIZE && inl > 0;
             i++, in++, inl--) {
            ctx->buf[i] = *in;
        }
        if (i == GRASSHOPPER_BLOCK_SIZE) {
            grasshopper_encrypt(ctx, ctx->buf, out);
            out += GRASSHOPPER_BLOCK_SIZE;
            ctx->count = 0;
        } else {
            ctx->count = i;
            return OSSL_OK;
        }
    }

    while (inl >= GRASSHOPPER_BLOCK_SIZE) {
        grasshopper_encrypt(ctx, in, out);
        in += GRASSHOPPER_BLOCK_SIZE;
        out += GRASSHOPPER_BLOCK_SIZE;
        inl -= GRASSHOPPER_BLOCK_SIZE;
    }

    if (inl > 0) {
        memcpy(ctx->buf, in, inl);
        ctx->count = (unsigned int)inl;
    }

    return OSSL_OK;
}

static int grasshopper_ecb_decrypt(GRASSHOPPER_CIPHER_CTX *ctx,
                                   unsigned char *out, size_t *outl,
                                   size_t outsize,
                                   const unsigned char *in, size_t inl)
{
    const int padding = (ctx->padding != EVP_NO_PADDING);
    const size_t REST_SIZE = padding ? GRASSHOPPER_BLOCK_SIZE + 1 : GRASSHOPPER_BLOCK_SIZE;
    size_t length = ctx->count + inl;
    if (length > 0) {
        if (padding)
            length = (length - 1) & ~(GRASSHOPPER_BLOCK_SIZE - 1);
        else
            length = length & ~(GRASSHOPPER_BLOCK_SIZE - 1);
    }

    *outl = length;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < length)
        return OSSL_ERR;

    if (ctx->count) {
        unsigned int i;
        for (i = ctx->count; i < GRASSHOPPER_BLOCK_SIZE && inl > 0;
             i++, in++, inl--) {
            ctx->buf[i] = *in;
        }
        if (i == GRASSHOPPER_BLOCK_SIZE && inl > 0) {
            grasshopper_decrypt(ctx, ctx->buf, out);
            out += GRASSHOPPER_BLOCK_SIZE;
            ctx->count = 0;
        } else {
            ctx->count = i;
            return OSSL_OK;
        }
    }

    /*
     * Decrypt all blocks except the last one.
     * Copy ciphertext to tmp before writing plaintext to guard against
     * in-place aliasing (in == out).
     */
    while (inl >= REST_SIZE) {
        grasshopper_decrypt(ctx, in, out);
        in += GRASSHOPPER_BLOCK_SIZE;
        out += GRASSHOPPER_BLOCK_SIZE;
        inl -= GRASSHOPPER_BLOCK_SIZE;
    }

    if (inl > 0) {
        memcpy(ctx->buf, in, inl);
        ctx->count = (unsigned int)inl;
    }

    return OSSL_OK;
}

static OSSL_FUNC_cipher_update_fn grasshopper_ecb_update;
static int grasshopper_ecb_update(void *cctx,
                                  unsigned char *out, size_t *outl,
                                  size_t outsize,
                                  const unsigned char *in, size_t inl)
{
    GRASSHOPPER_CIPHER_CTX *ctx = (GRASSHOPPER_CIPHER_CTX *)cctx;

    if (ctx == NULL || outl == NULL)
        return OSSL_ERR;

    if (!ctx->key_set) {
        GOST_error(GOST_R_KEY_IS_NOT_INITIALIZED);
        return OSSL_ERR;
    }

    *outl = 0;
    if (in == NULL || inl == 0)
        return OSSL_OK;

    if (ctx->encrypt)
        return grasshopper_ecb_encrypt(ctx, out, outl, outsize, in, inl);

    return grasshopper_ecb_decrypt(ctx, out, outl, outsize, in, inl);
}

static int grasshopper_ecb_final_encrypt(GRASSHOPPER_CIPHER_CTX *ctx,
                                         unsigned char *out, size_t *outl,
                                         size_t outsize)
{
    if (ctx->padding == EVP_NO_PADDING) {
        if (ctx->count)
            return OSSL_ERR;
        *outl = 0;
        return OSSL_OK;
    }

    *outl = GRASSHOPPER_BLOCK_SIZE;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < GRASSHOPPER_BLOCK_SIZE)
        return OSSL_ERR;

    /* add padding */
    if (!gost_pad_block(ctx->buf, GRASSHOPPER_BLOCK_SIZE,
                        ctx->padding, ctx->count))
        return OSSL_ERR;

    /* encrypt padded block */
    grasshopper_encrypt(ctx, ctx->buf, out);
    ctx->count = 0;

    return OSSL_OK;
}

static int grasshopper_ecb_final_decrypt(GRASSHOPPER_CIPHER_CTX *ctx,
                                         unsigned char *out, size_t *outl,
                                         size_t outsize)
{
    if (ctx->padding == EVP_NO_PADDING && ctx->count == 0) {
        *outl = 0;
        return OSSL_OK;
    }

    if (ctx->count != GRASSHOPPER_BLOCK_SIZE)
        return OSSL_ERR;

    *outl = GRASSHOPPER_BLOCK_SIZE;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < GRASSHOPPER_BLOCK_SIZE)
        return OSSL_ERR;

    /* decrypt buffer block */
    grasshopper_decrypt(ctx, ctx->buf, out);

    /* remove padding */
    if (!gost_unpad_block(out, GRASSHOPPER_BLOCK_SIZE,
                          ctx->padding, outl))
        return OSSL_ERR;

    ctx->count = 0;
    return OSSL_OK;
}

static OSSL_FUNC_cipher_final_fn grasshopper_ecb_final;
static int grasshopper_ecb_final(void *cctx,
                                 unsigned char *out, size_t *outl,
                                 size_t outsize)
{
    GRASSHOPPER_CIPHER_CTX *ctx = (GRASSHOPPER_CIPHER_CTX *)cctx;

    if (ctx == NULL || outl == NULL)
        return OSSL_ERR;

    if (!ctx->key_set) {
        GOST_error(GOST_R_KEY_IS_NOT_INITIALIZED);
        return OSSL_ERR;
    }

    if (ctx->encrypt)
        return grasshopper_ecb_final_encrypt(ctx, out, outl, outsize);

    return grasshopper_ecb_final_decrypt(ctx, out, outl, outsize);
}

typedef void (*fptr_t)(void);

#define IMPLEMENT_GRASSHOPPER_STREAM_DISPATCH(name) \
IMPLEMENT_GRASSHOPPER_CIPHER_NEWCTX(name) \
IMPLEMENT_GRASSHOPPER_CIPHER_GET_PARAMS(name) \
const OSSL_DISPATCH name##_functions[] = { \
    { OSSL_FUNC_CIPHER_NEWCTX,              (fptr_t)name##_newctx }, \
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT,        (fptr_t)grasshopper_cipher_ctx_einit }, \
    { OSSL_FUNC_CIPHER_DECRYPT_INIT,        (fptr_t)grasshopper_cipher_ctx_dinit }, \
    { OSSL_FUNC_CIPHER_UPDATE,              (fptr_t)name##_update }, \
    { OSSL_FUNC_CIPHER_FINAL,               (fptr_t)grasshopper_stream_final }, \
    { OSSL_FUNC_CIPHER_CIPHER,              (fptr_t)name##_update }, \
    { OSSL_FUNC_CIPHER_FREECTX,             (fptr_t)grasshopper_cipher_freectx }, \
    { OSSL_FUNC_CIPHER_DUPCTX,              (fptr_t)grasshopper_cipher_dupctx }, \
    { OSSL_FUNC_CIPHER_GET_PARAMS,          (fptr_t)name##_get_params }, \
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS,      (fptr_t)grasshopper_cipher_get_ctx_params }, \
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS,      (fptr_t)grasshopper_cipher_set_ctx_params }, \
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS,     (fptr_t)grasshopper_cipher_gettable_params }, \
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, (fptr_t)grasshopper_cipher_gettable_ctx_params }, \
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, (fptr_t)grasshopper_cipher_settable_ctx_params }, \
    OSSL_DISPATCH_END \
}

#define IMPLEMENT_GRASSHOPPER_BLOCK_DISPATCH(name) \
IMPLEMENT_GRASSHOPPER_CIPHER_NEWCTX(name) \
IMPLEMENT_GRASSHOPPER_CIPHER_GET_PARAMS(name) \
const OSSL_DISPATCH name##_functions[] = { \
    { OSSL_FUNC_CIPHER_NEWCTX,              (fptr_t)name##_newctx }, \
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT,        (fptr_t)grasshopper_cipher_ctx_einit }, \
    { OSSL_FUNC_CIPHER_DECRYPT_INIT,        (fptr_t)grasshopper_cipher_ctx_dinit }, \
    { OSSL_FUNC_CIPHER_UPDATE,              (fptr_t)name##_update }, \
    { OSSL_FUNC_CIPHER_FINAL,               (fptr_t)name##_final }, \
    { OSSL_FUNC_CIPHER_FREECTX,             (fptr_t)grasshopper_cipher_freectx }, \
    { OSSL_FUNC_CIPHER_DUPCTX,              (fptr_t)grasshopper_cipher_dupctx }, \
    { OSSL_FUNC_CIPHER_GET_PARAMS,          (fptr_t)name##_get_params }, \
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS,      (fptr_t)grasshopper_cipher_get_ctx_params }, \
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS,      (fptr_t)grasshopper_cipher_set_ctx_params }, \
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS,     (fptr_t)grasshopper_cipher_gettable_params }, \
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, (fptr_t)grasshopper_cipher_gettable_ctx_params }, \
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, (fptr_t)grasshopper_cipher_settable_ctx_params }, \
    OSSL_DISPATCH_END \
}

IMPLEMENT_GRASSHOPPER_STREAM_DISPATCH(grasshopper_cfb);
IMPLEMENT_GRASSHOPPER_STREAM_DISPATCH(grasshopper_ofb);
IMPLEMENT_GRASSHOPPER_STREAM_DISPATCH(grasshopper_ctr);
IMPLEMENT_GRASSHOPPER_BLOCK_DISPATCH(grasshopper_cbc);
IMPLEMENT_GRASSHOPPER_BLOCK_DISPATCH(grasshopper_ecb);

IMPLEMENT_GRASSHOPPER_CIPHER_NEWCTX(grasshopper_ctr_acpkm)
IMPLEMENT_GRASSHOPPER_CIPHER_GET_PARAMS(grasshopper_ctr_acpkm)
const OSSL_DISPATCH grasshopper_ctr_acpkm_functions[] = {
    { OSSL_FUNC_CIPHER_NEWCTX,              (fptr_t)grasshopper_ctr_acpkm_newctx },
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT,        (fptr_t)grasshopper_cipher_ctx_einit },
    { OSSL_FUNC_CIPHER_DECRYPT_INIT,        (fptr_t)grasshopper_cipher_ctx_dinit },
    { OSSL_FUNC_CIPHER_UPDATE,              (fptr_t)grasshopper_ctr_acpkm_update },
    { OSSL_FUNC_CIPHER_FINAL,               (fptr_t)grasshopper_stream_final },
    { OSSL_FUNC_CIPHER_CIPHER,              (fptr_t)grasshopper_ctr_acpkm_update },
    { OSSL_FUNC_CIPHER_FREECTX,             (fptr_t)grasshopper_cipher_freectx },
    { OSSL_FUNC_CIPHER_DUPCTX,              (fptr_t)grasshopper_cipher_dupctx },
    { OSSL_FUNC_CIPHER_GET_PARAMS,          (fptr_t)grasshopper_ctr_acpkm_get_params },
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS,      (fptr_t)grasshopper_ctr_acpkm_get_ctx_params },
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS,      (fptr_t)grasshopper_ctr_acpkm_set_ctx_params },
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS,     (fptr_t)grasshopper_cipher_gettable_params },
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, (fptr_t)grasshopper_ctr_acpkm_gettable_ctx_params },
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, (fptr_t)grasshopper_ctr_acpkm_settable_ctx_params },
    OSSL_DISPATCH_END
};
