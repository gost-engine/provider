/*
 * Copyright (c) 2005-2006 Cryptocom LTD
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Partly based on gost_crypt.c of gost-engine
 * (https://github.com/gost-engine/engine): the S-box parameter set
 * table and its selection, CNT mode counter and CryptoPro key meshing.
 */

#include <assert.h>
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <gost/asn1.h>
#include <gost/errors.h>
#include <gost/crypto.h>
#include <gost/math.h>
#include <gost/provider.h>
/* CryptoPro proprietary keybag CEK-unwrap cipher (defined in
 * cryptopro/keybag.c), referenced by the EVP_PBE entry for OID
 * 1.2.840.113549.1.12.1.80 registered from provider.c. */
#include <gost/cryptopro.h>
#include <gost/compat.h>

/* Algorithm name constants for initializing OSSL_ALGORITHM */
#define ALG_NAME_GOST89      \
    SN_id_Gost28147_89 ":"   \
    LN_id_Gost28147_89 ":"   \
    "gost89-cfb" ":"         \
    "id-Gost28147-89" ":"    \
    "1.2.643.2.2.21"

#define ALG_NAME_GOST89_CNT    \
    SN_gost89_cnt ":"          \
    "gost89-cpacnt" ":"        \
    "gost89-ofb"

#define ALG_NAME_GOST89_CNT_12  \
    SN_gost89_cnt_12 ":" \
    "gost89-cpcnt-12"

#define ALG_NAME_GOST89_CBC SN_gost89_cbc
#define ALG_NAME_MAGMA_CTR  SN_magma_ctr
#define ALG_NAME_MAGMA_CBC  SN_magma_cbc
#define ALG_NAME_MAGMA_ECB  SN_magma_ecb

#define ALG_NAME_MAGMA_CTR_ACPKM \
    SN_magma_ctr_acpkm ":" \
    "1.2.643.7.1.1.5.1.1"

#define ALG_NAME_GRASSHOPPER_ECB \
    SN_grasshopper_ecb ":"       \
    "grasshopper-ecb"

#define ALG_NAME_GRASSHOPPER_CBC \
    SN_grasshopper_cbc ":"       \
    "grasshopper-cbc"

#define ALG_NAME_GRASSHOPPER_OFB \
    SN_grasshopper_ofb ":"       \
    "grasshopper-ofb"

#define ALG_NAME_GRASSHOPPER_CFB \
    SN_grasshopper_cfb ":"       \
    "grasshopper-cfb"

#define ALG_NAME_GRASSHOPPER_CTR \
    SN_grasshopper_ctr ":"       \
    "grasshopper-ctr"

#define ALG_NAME_GRASSHOPPER_CTR_ACPKM \
    SN_kuznyechik_ctr_acpkm ":" \
    "grasshopper-ctr-acpkm" ":" \
    "1.2.643.7.1.1.5.2.1"

#define ALG_NAME_MAGMA_CTR_ACPKM_OMAC \
    SN_magma_ctr_acpkm_omac ":" \
    "id-tc26-cipher-gostr3412-2015-magma-ctracpkm-omac" ":" \
    "1.2.643.7.1.1.5.1.2"

#define ALG_NAME_GRASSHOPPER_CTR_ACPKM_OMAC \
    SN_kuznyechik_ctr_acpkm_omac ":" \
    "id-tc26-cipher-gostr3412-2015-kuznyechik-ctracpkm-omac" ":" \
    "1.2.643.7.1.1.5.2.2"

/* MGM has no OID registered by TC 26 (tc26.ru OID list) */
#define ALG_NAME_MAGMA_MGM SN_magma_mgm

#define ALG_NAME_GRASSHOPPER_MGM SN_kuznyechik_mgm

#define ALG_NAME_CRYPTOPRO_KEYBAG_UNWRAP \
    SN_CRYPTOPRO_KEYBAG_UNWRAP ":" \
    OID_CRYPTOPRO_KEYBAG_UNWRAP

#define ALG_NAME_GOST89_CRYPTOPRO_KEYWRAP SN_id_Gost28147_89_CryptoPro_KeyWrap

#define ALG_NAME_MAGMA_KEXP15 \
    SN_magma_kexp15 ":" \
    "1.2.643.7.1.1.7.1.1"

#define ALG_NAME_GRASSHOPPER_KEXP15 \
    SN_kuznyechik_kexp15 ":" \
    "1.2.643.7.1.1.7.2.1"

typedef struct gost_cipher_ctx_st {
    unsigned char oiv[GOST89_BLOCK_SIZE];
    unsigned char iv[GOST89_BLOCK_SIZE];
    unsigned char buf[GOST89_BLOCK_SIZE];
    gost_ctx cctx;          /* gost_ctx includes key and preprocessed s-boxes */
    PROVIDER_CTX *provctx;  /* provider context */
    const GOST_cipher *alg; /* cipher information */
    int key_set;            /* 1 if key is set, 0 otherwise */
    int oiv_set;            /* 1 if IV is set, 0 otherwise */
    int encrypt;            /* 1 for encryption, 0 for decryption */
    int param;              /* sbox param nid */
    int prf;                /* pseudo-random function nid */
    int padding;            /* padding flag */
    int key_meshing;        /* key meshing enabled */
    unsigned int count;     /* number of bytes in buffer */
    unsigned int gamma;     /* own position within the running gamma (keystream) */
    /* TLS record MAC removal on decryption, see gost_stream_tls_update() */
    int tlsversion;         /* OSSL_CIPHER_PARAM_TLS_VERSION, 0 if not TLS */
    size_t tlsmacsize;      /* OSSL_CIPHER_PARAM_TLS_MAC_SIZE */
    unsigned char *tlsmac;  /* OSSL_CIPHER_PARAM_TLS_MAC: points into the output */
} GOST_CIPHER_CTX;

static const GOST_cipher gost89_cfb = {
    NID_id_Gost28147_89,
    NID_undef,          /* provider paramset */
    EVP_CIPH_CFB_MODE,
    GOST89_KEY_SIZE,    /* key size */
    GOST89_BLOCK_SIZE,  /* IV length */
    1,                  /* block size */
    EVP_NO_PADDING      /* padding */
};

static const GOST_cipher gost89_cnt = {
    NID_gost89_cnt,
    NID_id_Gost28147_89_CryptoPro_A_ParamSet,
    EVP_CIPH_OFB_MODE,
    GOST89_KEY_SIZE,    /* key size */
    GOST89_BLOCK_SIZE,  /* IV length */
    1,                  /* block size */
    EVP_NO_PADDING      /* padding */
};

static const GOST_cipher gost89_cnt_12 = {
    NID_gost89_cnt_12,
    NID_id_tc26_gost_28147_param_Z,
    EVP_CIPH_OFB_MODE,
    GOST89_KEY_SIZE,    /* key size */
    GOST89_BLOCK_SIZE,  /* IV length */
    1,                  /* block size */
    EVP_NO_PADDING      /* padding */
};

static const GOST_cipher gost89_cbc = {
    NID_gost89_cbc,
    NID_undef,          /* provider paramset */
    EVP_CIPH_CBC_MODE,
    GOST89_KEY_SIZE,    /* key size */
    GOST89_BLOCK_SIZE,  /* IV length */
    GOST89_BLOCK_SIZE,  /* block size */
    EVP_PADDING_PKCS7   /* padding */
};

static const struct gost_cipher_info gost_cipher_list[] = {
    { NID_id_Gost28147_89_CryptoPro_A_ParamSet, &Gost28147_CryptoProParamSetA, 1 },
    { NID_id_Gost28147_89_CryptoPro_B_ParamSet, &Gost28147_CryptoProParamSetB, 1 },
    { NID_id_Gost28147_89_CryptoPro_C_ParamSet, &Gost28147_CryptoProParamSetC, 1 },
    { NID_id_Gost28147_89_CryptoPro_D_ParamSet, &Gost28147_CryptoProParamSetD, 1 },
    { NID_id_tc26_gost_28147_param_Z, &Gost28147_TC26ParamSetZ, 1 },
    { NID_id_Gost28147_89_TestParamSet, &Gost28147_TestParamSet, 1 },
    { NID_undef, NULL, 0 }
};

const struct gost_cipher_info *get_encryption_params_by_nid(int nid)
{
    switch (nid) {
    case NID_id_Gost28147_89_CryptoPro_A_ParamSet:
        return &gost_cipher_list[0];
    case NID_id_Gost28147_89_CryptoPro_B_ParamSet:
        return &gost_cipher_list[1];
    case NID_id_Gost28147_89_CryptoPro_C_ParamSet:
        return &gost_cipher_list[2];
    case NID_id_Gost28147_89_CryptoPro_D_ParamSet:
        return &gost_cipher_list[3];
    case NID_id_tc26_gost_28147_param_Z:
        return &gost_cipher_list[4];
    case NID_id_Gost28147_89_TestParamSet:
        return &gost_cipher_list[5];
    default:
        return NULL;
    }
}

const struct gost_cipher_info *get_encryption_params(PROVIDER_CTX *provctx, int nid)
{
    if (nid == NID_undef) {
        const char *params = provider_get_param(provctx, GOST_PARAM_CRYPT_PARAMS);
        if (params != NULL && params[0] != '\0') {
            nid = OBJ_txt2nid(params);
            if (nid == NID_undef)
                return NULL;
        } else {
            nid = NID_id_tc26_gost_28147_param_Z;
        }
    }
    return get_encryption_params_by_nid(nid);
}

/*
 * Forward declarations of all generic OSSL_DISPATCH functions, to make sure
 * they are correctly defined further down.  For the algorithm specific ones
 * MAKE_FUNCTIONS() does it for us.
 */
static OSSL_FUNC_cipher_freectx_fn gost_cipher_freectx;
static OSSL_FUNC_cipher_dupctx_fn gost_cipher_dupctx;
static OSSL_FUNC_cipher_gettable_params_fn gost_cipher_gettable_params;
static OSSL_FUNC_cipher_gettable_ctx_params_fn gost_cipher_gettable_ctx_params;
static OSSL_FUNC_cipher_settable_ctx_params_fn gost_cipher_settable_ctx_params;
static OSSL_FUNC_cipher_get_ctx_params_fn gost_cipher_get_ctx_params;
static OSSL_FUNC_cipher_set_ctx_params_fn gost_cipher_set_ctx_params;
static OSSL_FUNC_cipher_encrypt_init_fn gost_cipher_ctx_einit;
static OSSL_FUNC_cipher_decrypt_init_fn gost_cipher_ctx_dinit;

/* cipher ctx functions */
static void gost_cipher_freectx(void *vctx)
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)vctx;
    if (ctx != NULL) {
        OPENSSL_clear_free(ctx, sizeof(*ctx));
    }
}

static void *gost_cipher_dupctx(void *vctx)
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)vctx;
    GOST_CIPHER_CTX *dup;

    if (ctx == NULL)
        return NULL;

    dup = OPENSSL_malloc(sizeof(*dup));
    if (dup == NULL)
        return NULL;

    *dup = *ctx;
    gost_ctx_forget_masks(&dup->cctx);
    return dup;
}

static void *gost_cipher_newctx(void *provctx, const GOST_cipher *alg)
{
    GOST_CIPHER_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx == NULL)
        return NULL;

    ctx->provctx = (PROVIDER_CTX *)provctx;
    ctx->alg = alg;
    ctx->param = alg->param;
    ctx->padding = alg->padding;
    ctx->key_meshing = 1;

    return ctx;
}

#define IMPLEMENT_GOST_CIPHER_NEWCTX(name)       \
static OSSL_FUNC_cipher_newctx_fn name##_newctx; \
static void *name##_newctx(void *provctx)        \
{                                                \
    return gost_cipher_newctx(provctx, &name);   \
}

/* cipher param functions */
static const OSSL_PARAM *gost_cipher_gettable_params(void *provctx)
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

static int gost_get_params(const GOST_cipher *alg, OSSL_PARAM params[])
{
    OSSL_PARAM *p;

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

#define IMPLEMENT_GOST_CIPHER_GET_PARAMS(name)           \
static OSSL_FUNC_cipher_get_params_fn name##_get_params; \
static int name##_get_params(OSSL_PARAM *params)         \
{                                                        \
    return gost_get_params(&name, params);               \
}

static const OSSL_PARAM *gost_cipher_gettable_ctx_params(void *cctx, void *provctx)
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
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS, NULL, 0),
        OSSL_PARAM_octet_ptr(OSSL_CIPHER_PARAM_TLS_MAC, NULL, 0),
        OSSL_PARAM_END
    };

    (void)cctx;     /* mark as unused */
    (void)provctx;  /* mark as unused */
    return known_gettable_ctx_params;
}

static int gost_ctx_set_key(GOST_CIPHER_CTX *ctx,
                            const unsigned char *key, size_t keylen)
{
    if (ctx == NULL || ctx->alg == NULL)
        return OSSL_ERR;

    if (key == NULL || keylen != ctx->alg->keylen)
        return OSSL_ERR;

    if (!gost_key(&ctx->cctx, key)) {
        GOST_error(GOST_R_RNG_ERROR);
        return OSSL_ERR;
    }
    ctx->key_set = 1;
    return OSSL_OK;
}

static int gost_ctx_set_iv(GOST_CIPHER_CTX *ctx,
                           const unsigned char *iv, size_t ivlen)
{
    if (ctx == NULL || ctx->alg == NULL)
        return OSSL_ERR;

    if (iv == NULL || ivlen != ctx->alg->ivlen)
        return OSSL_ERR;

    memcpy(ctx->oiv, iv, ivlen);
    memcpy(ctx->iv, iv, ivlen);
    ctx->oiv_set = 1;
    ctx->count = 0;
    ctx->gamma = 0;

    return OSSL_OK;
}

/*
 * AlgorithmIdentifier parameters of GOST 28147-89 (RFC 4357 section 10.1,
 * TK26CMS section 7.1):
 *   Gost28147-89-Parameters ::= SEQUENCE {
 *       iv                   OCTET STRING (SIZE (8)),
 *       encryptionParamSet   OBJECT IDENTIFIER }
 * Declaring OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS gettable makes libcrypto
 * set EVP_CIPH_FLAG_CUSTOM_ASN1 (evp_cipher_cache_constants()), so CMS and
 * PBES2 use these instead of the default bare-IV OCTET STRING.
 */
static int gost89_get_algid_params(GOST_CIPHER_CTX *ctx, OSSL_PARAM *p)
{
    const struct gost_cipher_info *param;
    GOST_CIPHER_PARAMS *gcp;
    unsigned char *der = NULL;
    int derlen;
    int ret = OSSL_ERR;

    if (!ctx->oiv_set) {
        GOST_error(GOST_R_INVALID_IV_LENGTH);
        return OSSL_ERR;
    }

    /* ctx->param may be NID_undef (provider default), resolve it */
    param = get_encryption_params(ctx->provctx, ctx->param);
    if (param == NULL) {
        GOST_error(GOST_R_INVALID_CIPHER_PARAM_OID);
        return OSSL_ERR;
    }

    gcp = GOST_CIPHER_PARAMS_new();
    if (gcp == NULL)
        return OSSL_ERR;

    if (!ASN1_OCTET_STRING_set(gcp->iv, ctx->oiv, (int)ctx->alg->ivlen))
        goto end;
    ASN1_OBJECT_free(gcp->enc_param_set);
    gcp->enc_param_set = OBJ_nid2obj(param->nid);

    derlen = i2d_GOST_CIPHER_PARAMS(gcp, &der);
    if (derlen <= 0)
        goto end;

    if (OSSL_PARAM_set_octet_string(p, der, (size_t)derlen))
        ret = OSSL_OK;

end:
    OPENSSL_free(der);
    GOST_CIPHER_PARAMS_free(gcp);
    return ret;
}

static int gost89_set_algid_params(GOST_CIPHER_CTX *ctx, const OSSL_PARAM *p)
{
    const struct gost_cipher_info *param;
    GOST_CIPHER_PARAMS *gcp;
    const unsigned char *der = NULL;
    const unsigned char *end;
    size_t derlen = 0;
    int ret = OSSL_ERR;

    if (!OSSL_PARAM_get_octet_string_ptr(p, (const void **)&der, &derlen))
        return OSSL_ERR;

    end = der + derlen;
    gcp = d2i_GOST_CIPHER_PARAMS(NULL, &der, (long)derlen);
    if (gcp == NULL || der != end) {
        GOST_error(GOST_R_INVALID_CIPHER_PARAMS);
        goto end;
    }

    param = get_encryption_params_by_nid(OBJ_obj2nid(gcp->enc_param_set));
    if (param == NULL) {
        GOST_error(GOST_R_INVALID_CIPHER_PARAM_OID);
        goto end;
    }

    if (ASN1_STRING_get_length(gcp->iv) != ctx->alg->ivlen) {
        GOST_error(GOST_R_INVALID_IV_LENGTH);
        goto end;
    }
    if (gost_ctx_set_iv(ctx, ASN1_STRING_get0_data(gcp->iv),
                        ctx->alg->ivlen) != OSSL_OK)
        goto end;

    ctx->param = param->nid;
    ctx->key_meshing = param->key_meshing;
    /* S-boxes only; a key already set in ctx->cctx is kept */
    gost_init(&ctx->cctx, param->sblock);
    ret = OSSL_OK;

end:
    GOST_CIPHER_PARAMS_free(gcp);
    return ret;
}

static int gost_cipher_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)vctx;
    OSSL_PARAM *p;

    if (ctx == NULL || ctx->alg == NULL)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IV);
    if (p != NULL && !OSSL_PARAM_set_octet_string_or_ptr(p, ctx->oiv, ctx->alg->ivlen))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_UPDATED_IV);
    if (p != NULL && !OSSL_PARAM_set_octet_string_or_ptr(p, ctx->iv, ctx->alg->ivlen))
        return OSSL_ERR;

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
        unsigned char key[GOST89_KEY_SIZE];
        if (RAND_priv_bytes(key, sizeof(key)) <= 0)
            return OSSL_ERR;

        if (!OSSL_PARAM_set_octet_string(p, key, sizeof(key))) {
            /* clean up */
            OPENSSL_cleanse(key, sizeof(key));
            return OSSL_ERR;
        }
        OPENSSL_cleanse(key, sizeof(key));
    }

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS);
    if (p != NULL && gost89_get_algid_params(ctx, p) != OSSL_OK)
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_TLS_MAC);
    if (p != NULL
        && !OSSL_PARAM_set_octet_ptr(p, ctx->tlsmac, ctx->tlsmacsize))
        return OSSL_ERR;

    return gost_get_params(ctx->alg, params);
}

static const OSSL_PARAM *gost_cipher_settable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM known_settable_ctx_params[] = {
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, NULL),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_KEY_MESH, NULL),
        OSSL_PARAM_utf8_string(OSSL_CIPHER_PARAM_SBOX, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_IV, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS, NULL, 0),
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_TLS_VERSION, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_TLS_MAC_SIZE, NULL),
        OSSL_PARAM_END
    };

    (void)cctx;     /* mark as unused */
    (void)provctx;  /* mark as unused */
    return known_settable_ctx_params;
}

static int gost_cipher_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)vctx;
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
        if (ctx->alg->padding == EVP_NO_PADDING && padding != EVP_NO_PADDING) {
            /* padding not supported in stream ciphers */
            return OSSL_ERR;
        }
        ctx->padding = (int)padding;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_SBOX);
    if (p != NULL) {
        const struct gost_cipher_info *param;
        const char *txt = NULL;
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &txt))
            return OSSL_ERR;
        param = get_encryption_params_by_nid(OBJ_txt2nid(txt));
        if (param == NULL)
            return OSSL_ERR;
        ctx->param = param->nid;
        ctx->key_meshing = param->key_meshing;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_KEY_MESH);
    if (p != NULL) {
        unsigned int mesh = 0;
        if (!OSSL_PARAM_get_uint(p, &mesh))
            return OSSL_ERR;
        ctx->key_meshing = (int)mesh;
    }
    
    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_IV);
    if (p != NULL) {
        const void *tmp = NULL;
        size_t tmplen = 0;
        if (!OSSL_PARAM_get_octet_string_ptr(p, &tmp, &tmplen))
            return OSSL_ERR;
        if (gost_ctx_set_iv(ctx, tmp, tmplen) != OSSL_OK) {
            return OSSL_ERR;
        }
    }

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS);
    if (p != NULL && gost89_set_algid_params(ctx, p) != OSSL_OK)
        return OSSL_ERR;

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLS_VERSION);
    if (p != NULL && !OSSL_PARAM_get_int(p, &ctx->tlsversion))
        return OSSL_ERR;

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLS_MAC_SIZE);
    if (p != NULL && !OSSL_PARAM_get_size_t(p, &ctx->tlsmacsize))
        return OSSL_ERR;

    return OSSL_OK;
}

/* cipher init functions */
static int gost_ctx_init_prf(GOST_CIPHER_CTX *ctx)
{
    const char *params = provider_get_param(ctx->provctx, GOST_PARAM_PBE_PARAMS);
    int nid = NID_id_tc26_hmac_gost_3411_2012_512;
    if (params != NULL) {
        switch(OBJ_txt2nid(params)) {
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

static int gost_cipher_ctx_init(void *vctx, int enc,
                                const unsigned char *key, size_t keylen,
                                const unsigned char *iv, size_t ivlen,
                                const OSSL_PARAM params[])
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)vctx;
    const struct gost_cipher_info *param;

    if (ctx == NULL || ctx->alg == NULL)
        return OSSL_ERR;

    ctx->encrypt = enc;
    gost_ctx_init_prf(ctx);

    if (iv != NULL && gost_ctx_set_iv(ctx, iv, ivlen) != OSSL_OK)
        return OSSL_ERR;
 
    if (key != NULL && gost_ctx_set_key(ctx, key, keylen) != OSSL_OK)
        return OSSL_ERR;
    
    if (gost_cipher_set_ctx_params(vctx, params) != OSSL_OK)
        return OSSL_ERR;

    param = get_encryption_params(ctx->provctx, ctx->param);
    if (param == NULL)
        return OSSL_ERR;

    gost_init(&ctx->cctx, param->sblock);
    return OSSL_OK;
}

static int gost_cipher_ctx_einit(void *vctx,
                                 const unsigned char *key, size_t keylen,
                                 const unsigned char *iv, size_t ivlen,
                                 const OSSL_PARAM params[])
{
    return gost_cipher_ctx_init(vctx, 1, key, keylen, iv, ivlen, params);
}

static int gost_cipher_ctx_dinit(void *vctx,
                                 const unsigned char *key, size_t keylen,
                                 const unsigned char *iv, size_t ivlen,
                                 const OSSL_PARAM params[])
{
    return gost_cipher_ctx_init(vctx, 0, key, keylen, iv, ivlen, params);
}

/* cipher functions */
static OSSL_FUNC_cipher_final_fn gost_stream_final;
static int gost_stream_final(void *cctx, 
                             unsigned char *out, size_t *outl, size_t outsize)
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

/*
 * CFB keystream block with CryptoPro key meshing (RFC 4357 2.3.2) every
 * 1024 bytes. The position since the last meshing is kept in gamma, as in
 * gost_cnt_next(): count is the offset within a partial block and is reset
 * by every update, so it cannot carry the meshing position across calls.
 */
static void gost_crypt_mesh(GOST_CIPHER_CTX *ctx)
{
    assert(ctx->gamma % GOST89_BLOCK_SIZE == 0 && ctx->gamma <= 1024);
    if (ctx->key_meshing && ctx->gamma == 1024)
        cryptopro_key_meshing(&ctx->cctx, ctx->iv);

    gostcrypt(&ctx->cctx, ctx->iv, ctx->buf);
    ctx->gamma += GOST89_BLOCK_SIZE;
    if (ctx->gamma > 1024)
        ctx->gamma = GOST89_BLOCK_SIZE;
}

/* GOST encryption in CFB mode */
static OSSL_FUNC_cipher_update_fn gost89_cfb_update;
static int gost89_cfb_update(void *cctx, 
                             unsigned char *out, size_t *outl, size_t outsize,
                             const unsigned char *in, size_t inl)
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)cctx;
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
    if (ctx->count) {
        for (i = ctx->count; i < GOST89_BLOCK_SIZE && inl > 0;
             i++, in++, out++, inl--) {
            val = *in;
            *out = buf[i] ^ val;
            iv[i] = ctx->encrypt ? *out : val;
        }
        if (i == GOST89_BLOCK_SIZE) {
            ctx->count = 0;
        } else {
            ctx->count = i;
            return OSSL_OK;
        }
    }

    while (inl >= GOST89_BLOCK_SIZE) {
        /*
         * block cipher current iv
         */
        gost_crypt_mesh(ctx);
        /*
         * xor next block of input text with it and output it
         */
        /*
         * output this block
         */
        if (!ctx->encrypt)
            memcpy(iv, in, GOST89_BLOCK_SIZE);

        xor_block64(out, buf, in);
        /* Encrypt */
        /* Next iv is next block of cipher text */
        if (ctx->encrypt)
            memcpy(iv, out, GOST89_BLOCK_SIZE);

        in += GOST89_BLOCK_SIZE;
        out += GOST89_BLOCK_SIZE;
        inl -= GOST89_BLOCK_SIZE;
    }

    /* Process rest of buffer */
    if (inl > 0) {
        gost_crypt_mesh(ctx);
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

/* GOST encryption in CNT mode (same operation for enc/dec) */
static void gost_cnt_next(GOST_CIPHER_CTX *ctx)
{
    word32 g, go;
    unsigned char tmp[GOST89_BLOCK_SIZE];
    
    assert(ctx->gamma % GOST89_BLOCK_SIZE == 0 && ctx->gamma <= 1024);
    if (ctx->key_meshing && ctx->gamma == 1024) {
        cryptopro_key_meshing(&(ctx->cctx), ctx->iv);
    }
    if (ctx->gamma == 0) {
        gostcrypt(&(ctx->cctx), ctx->iv, tmp);
    } else {
        memcpy(tmp, ctx->iv, sizeof(tmp));
    }

    g = tmp[0] | (tmp[1] << 8) | (tmp[2] << 16) | ((word32) tmp[3] << 24);
    g += 0x01010101;
    tmp[0] = (unsigned char)(g & 0xff);
    tmp[1] = (unsigned char)((g >> 8) & 0xff);
    tmp[2] = (unsigned char)((g >> 16) & 0xff);
    tmp[3] = (unsigned char)((g >> 24) & 0xff);
    
    g = tmp[4] | (tmp[5] << 8) | (tmp[6] << 16) | ((word32) tmp[7] << 24);
    go = g;
    g += 0x01010104;
    if (go > g)                 /* overflow */
        g++;

    tmp[4] = (unsigned char)(g & 0xff);
    tmp[5] = (unsigned char)((g >> 8) & 0xff);
    tmp[6] = (unsigned char)((g >> 16) & 0xff);
    tmp[7] = (unsigned char)((g >> 24) & 0xff);

    memcpy(ctx->iv, tmp, GOST89_BLOCK_SIZE);
    gostcrypt(&(ctx->cctx), tmp, ctx->buf);
    ctx->gamma += GOST89_BLOCK_SIZE;
    if (ctx->gamma > 1024)
        ctx->gamma = GOST89_BLOCK_SIZE;
}

static OSSL_FUNC_cipher_update_fn gost89_cnt_update;
static int gost89_cnt_update(void *cctx,
                             unsigned char *out, size_t *outl, size_t outsize,
                             const unsigned char *in, size_t inl)
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)cctx;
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
    if (ctx->count) {
        for (i = ctx->count; i < GOST89_BLOCK_SIZE && inl > 0;
             i++, in++, out++, inl--) {
            *out = buf[i] ^ *in;
        }
        if (i == GOST89_BLOCK_SIZE) {
            ctx->count = 0;
        } else {
            ctx->count = i;
            return OSSL_OK;
        }
    }

    while (inl >= GOST89_BLOCK_SIZE) {
        /*
         * block cipher current iv
         */
        /* Encrypt */
        gost_cnt_next(ctx);
        /*
         * xor next block of input text with it and output it
         */
        /*
         * output this block
         */
        xor_block64(out, buf, in);
        in += GOST89_BLOCK_SIZE;
        out += GOST89_BLOCK_SIZE;
        inl -= GOST89_BLOCK_SIZE;
    }

    /* Process rest of buffer */
    if (inl > 0) {
        gost_cnt_next(ctx);
        for (i = 0; i < inl; i++)
            out[i] = buf[i] ^ in[i];
        ctx->count = i;
    } else {
        ctx->count = 0;
    }

    return OSSL_OK;
}

/* same as gost89_cnt_update */
#define gost89_cnt_12_update gost89_cnt_update

/*
 * libssl's record layer for a provided non-AEAD cipher (TLS 1.2 CNT_IMIT,
 * RFC 9189) leaves MAC removal to the cipher: it sets TLS_VERSION and
 * TLS_MAC_SIZE, and after decrypting a record takes the MAC from
 * OSSL_CIPHER_PARAM_TLS_MAC, as with the default provider's stream
 * ciphers. Outside TLS (tlsversion == 0) nothing changes.
 */
static int gost_stream_tls_update(GOST_CIPHER_CTX *ctx,
                                  OSSL_FUNC_cipher_update_fn *update,
                                  unsigned char *out, size_t *outl,
                                  size_t outsize,
                                  const unsigned char *in, size_t inl)
{
    if (!update(ctx, out, outl, outsize, in, inl))
        return OSSL_ERR;
    if (ctx->encrypt || ctx->tlsversion <= 0 || ctx->tlsmacsize == 0
        || out == NULL)
        return OSSL_OK;
    if (*outl < ctx->tlsmacsize) {
        GOST_error(GOST_R_BAD_MAC);
        return OSSL_ERR;
    }
    *outl -= ctx->tlsmacsize;
    ctx->tlsmac = out + *outl;
    return OSSL_OK;
}

#define IMPLEMENT_GOST_STREAM_TLS_UPDATE(name)                           \
static OSSL_FUNC_cipher_update_fn name##_tls_update;                     \
static int name##_tls_update(void *cctx,                                 \
                             unsigned char *out, size_t *outl,           \
                             size_t outsize,                             \
                             const unsigned char *in, size_t inl)        \
{                                                                        \
    return gost_stream_tls_update((GOST_CIPHER_CTX *)cctx, name##_update, \
                                  out, outl, outsize, in, inl);          \
}

/* GOST encryption in CBC mode */
static inline int gost89_cbc_encrypt(GOST_CIPHER_CTX *ctx,
                                     unsigned char *out, size_t *outl,
                                     size_t outsize,
                                     const unsigned char *in, size_t inl)
{
    size_t length = (ctx->count + inl) & ~(GOST89_BLOCK_SIZE - 1);
    unsigned char *buf, *iv;
    unsigned int i;

    *outl = length;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < length)
        return OSSL_ERR;

    buf = ctx->buf;
    iv = ctx->iv;

    /* process partial block if any */
    if (ctx->count) {
        for (i = ctx->count; i < GOST89_BLOCK_SIZE && inl > 0;
             i++, in++, inl--) {
            buf[i] = *in;
        }
        if (i == GOST89_BLOCK_SIZE) {
            /* encrypt buffer block */
            gf_add64(buf, iv);
            gostcrypt(&ctx->cctx, buf, out);
            memcpy(iv, out, GOST89_BLOCK_SIZE);
            out += GOST89_BLOCK_SIZE;
            ctx->count = 0;
        } else {
            ctx->count = i;
            return OSSL_OK;
        }
    }    

    while (inl >= GOST89_BLOCK_SIZE) {
        memcpy(buf, in, GOST89_BLOCK_SIZE);
        gf_add64(buf, iv);
        gostcrypt(&ctx->cctx, buf, out);
        memcpy(iv, out, GOST89_BLOCK_SIZE);
        in += GOST89_BLOCK_SIZE;
        out += GOST89_BLOCK_SIZE;
        inl -= GOST89_BLOCK_SIZE;
    }

    /* Process rest of buffer */
    if (inl > 0) {
        memcpy(buf, in, inl);
        ctx->count = (unsigned int)inl;
    }
    return OSSL_OK;
}

/* GOST decryption in CBC mode */
static inline int gost89_cbc_decrypt(GOST_CIPHER_CTX *ctx,
                                     unsigned char *out, size_t *outl,
                                     size_t outsize,
                                     const unsigned char *in, size_t inl)
{
    const int padding = (ctx->padding != EVP_NO_PADDING);
    const size_t REST_SIZE = padding ? GOST89_BLOCK_SIZE + 1 : GOST89_BLOCK_SIZE;
    unsigned char tmp[GOST89_BLOCK_SIZE];
    unsigned char *buf, *iv;
    unsigned int i;
    size_t length;

    length = ctx->count + inl;
    if (length > 0) {
        if (padding)
            length = (length - 1) & ~(GOST89_BLOCK_SIZE - 1);
        else
            length = length & ~(GOST89_BLOCK_SIZE - 1);
    }

    *outl = length;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < length)
        return OSSL_ERR;

    buf = ctx->buf;
    iv = ctx->iv;

    /* process partial block if any */
    if (ctx->count) {
        for (i = ctx->count; i < GOST89_BLOCK_SIZE && inl > 0;
             i++, in++, inl--) {
            buf[i] = *in;
        }
        if (i == GOST89_BLOCK_SIZE && inl > 0) {
            /* decrypt buffer block */
            gostdecrypt(&(ctx->cctx), buf, out);
            gf_add64(out, iv);
            memcpy(iv, buf, GOST89_BLOCK_SIZE);
            out += GOST89_BLOCK_SIZE;
            ctx->count = 0;
        } else {
            ctx->count = i;
            return OSSL_OK;
        }
    }    

    /* Preserve the ciphertext block before writing plaintext to out. */
    while (inl >= REST_SIZE) {
        memcpy(tmp, in, GOST89_BLOCK_SIZE);
        gostdecrypt(&(ctx->cctx), in, buf);
        memcpy(out, buf, GOST89_BLOCK_SIZE);
        gf_add64(out, iv);
        memcpy(iv, tmp, GOST89_BLOCK_SIZE);
        in += GOST89_BLOCK_SIZE;
        out += GOST89_BLOCK_SIZE;
        inl -= GOST89_BLOCK_SIZE;
    }

    /* Process rest of buffer */
    if (inl > 0) {
        memcpy(buf, in, inl);
        ctx->count = (unsigned int)inl;
    }
    return OSSL_OK;
}

static OSSL_FUNC_cipher_update_fn gost89_cbc_update;
static int gost89_cbc_update(void *cctx,
                             unsigned char *out, size_t *outl, size_t outsize,
                             const unsigned char *in, size_t inl)
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)cctx;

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
        return gost89_cbc_encrypt(ctx, out, outl, outsize, in, inl);

    return gost89_cbc_decrypt(ctx, out, outl, outsize, in, inl);
}

static inline int gost89_cbc_final_encrypt(GOST_CIPHER_CTX *ctx,
                                           unsigned char *out,
                                           size_t *outl,
                                           size_t outsize)
{
    unsigned char *buf, *iv;

    if (ctx->padding == EVP_NO_PADDING) {
        if (ctx->count)
            return OSSL_ERR;
        *outl = 0;
        return OSSL_OK;
    }
        
    *outl = GOST89_BLOCK_SIZE;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < GOST89_BLOCK_SIZE)
        return OSSL_ERR;
        
    /* add padding */
    buf = ctx->buf;
    if (!gost_pad_block(ctx->buf, GOST89_BLOCK_SIZE, ctx->padding, ctx->count))
        return OSSL_ERR;
        
    /* encrypt padded block */
    iv = ctx->iv;
    gf_add64(buf, iv);
    gostcrypt(&(ctx->cctx), buf, out);
    memcpy(iv, out, GOST89_BLOCK_SIZE);

    ctx->count = 0;
    return OSSL_OK;    
}

static inline int gost89_cbc_final_decrypt(GOST_CIPHER_CTX *ctx,
                                           unsigned char *out,
                                           size_t *outl,
                                           size_t outsize)
{
    unsigned char *buf, *iv;

    if (ctx->padding == EVP_NO_PADDING && ctx->count == 0) {
        *outl = 0;
        return OSSL_OK;
    }
     
    if (ctx->count != GOST89_BLOCK_SIZE)
        return OSSL_ERR;
        
    *outl = GOST89_BLOCK_SIZE;
    if (out == NULL)
        return OSSL_OK;

    if (outsize < GOST89_BLOCK_SIZE)
        return OSSL_ERR;
    
    buf = ctx->buf;
    iv = ctx->iv;
        
    /* decrypt buffer block */
    gostdecrypt(&(ctx->cctx), buf, out);
    gf_add64(out, iv);
    memcpy(iv, buf, GOST89_BLOCK_SIZE);

    /* remove padding */
    if (!gost_unpad_block(out, GOST89_BLOCK_SIZE, ctx->padding, outl))
        return OSSL_ERR;

    ctx->count = 0;
    return OSSL_OK;    
}

static OSSL_FUNC_cipher_final_fn gost89_cbc_final;
static int gost89_cbc_final(void *cctx,
                            unsigned char *out, size_t *outl, size_t outsize)
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)cctx;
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

    if (ctx->encrypt) {
        return gost89_cbc_final_encrypt(ctx, out, outl, outsize);
    }

    return gost89_cbc_final_decrypt(ctx, out, outl, outsize);
}

typedef void (*fptr_t)(void);
#define IMPLEMENT_GOST_CIPHER_DISPATCH(name) \
IMPLEMENT_GOST_CIPHER_NEWCTX(name) \
IMPLEMENT_GOST_CIPHER_GET_PARAMS(name) \
IMPLEMENT_GOST_STREAM_TLS_UPDATE(name) \
static const OSSL_DISPATCH name##_functions[] = { \
    { OSSL_FUNC_CIPHER_NEWCTX, (fptr_t)name##_newctx }, \
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT, (fptr_t)gost_cipher_ctx_einit }, \
    { OSSL_FUNC_CIPHER_DECRYPT_INIT, (fptr_t)gost_cipher_ctx_dinit }, \
    { OSSL_FUNC_CIPHER_UPDATE, (fptr_t)name##_tls_update }, \
    { OSSL_FUNC_CIPHER_FINAL, (fptr_t)gost_stream_final }, \
    { OSSL_FUNC_CIPHER_CIPHER, (fptr_t)name##_update }, \
    { OSSL_FUNC_CIPHER_FREECTX, (fptr_t)gost_cipher_freectx }, \
    { OSSL_FUNC_CIPHER_DUPCTX, (fptr_t)gost_cipher_dupctx }, \
    { OSSL_FUNC_CIPHER_GET_PARAMS, (fptr_t)name##_get_params }, \
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS, (fptr_t)gost_cipher_get_ctx_params }, \
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS, (fptr_t)gost_cipher_set_ctx_params }, \
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS, (fptr_t)gost_cipher_gettable_params }, \
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, (fptr_t)gost_cipher_gettable_ctx_params }, \
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, (fptr_t)gost_cipher_settable_ctx_params }, \
    OSSL_DISPATCH_END \
}

IMPLEMENT_GOST_CIPHER_DISPATCH(gost89_cfb);
IMPLEMENT_GOST_CIPHER_DISPATCH(gost89_cnt);
IMPLEMENT_GOST_CIPHER_DISPATCH(gost89_cnt_12);

IMPLEMENT_GOST_CIPHER_NEWCTX(gost89_cbc) \
IMPLEMENT_GOST_CIPHER_GET_PARAMS(gost89_cbc) \
static const OSSL_DISPATCH gost89_cbc_functions[] = { \
    { OSSL_FUNC_CIPHER_NEWCTX, (fptr_t)gost89_cbc_newctx }, \
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT, (fptr_t)gost_cipher_ctx_einit }, \
    { OSSL_FUNC_CIPHER_DECRYPT_INIT, (fptr_t)gost_cipher_ctx_dinit }, \
    { OSSL_FUNC_CIPHER_UPDATE, (fptr_t)gost89_cbc_update }, \
    { OSSL_FUNC_CIPHER_FINAL, (fptr_t)gost89_cbc_final }, \
    { OSSL_FUNC_CIPHER_FREECTX, (fptr_t)gost_cipher_freectx }, \
    { OSSL_FUNC_CIPHER_DUPCTX, (fptr_t)gost_cipher_dupctx }, \
    { OSSL_FUNC_CIPHER_GET_PARAMS, (fptr_t)gost89_cbc_get_params }, \
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS, (fptr_t)gost_cipher_get_ctx_params }, \
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS, (fptr_t)gost_cipher_set_ctx_params }, \
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS, (fptr_t)gost_cipher_gettable_params }, \
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, (fptr_t)gost_cipher_gettable_ctx_params }, \
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, (fptr_t)gost_cipher_settable_ctx_params }, \
    OSSL_DISPATCH_END \
};


/* Magma cipher dispatch tables (defined in magma_cipher.c) */
extern const OSSL_DISPATCH magma_ctr_functions[];
extern const OSSL_DISPATCH magma_cbc_functions[];
extern const OSSL_DISPATCH magma_ecb_functions[];
extern const OSSL_DISPATCH magma_ctr_acpkm_functions[];
extern const OSSL_DISPATCH magma_ctr_acpkm_omac_functions[];
extern const OSSL_DISPATCH magma_mgm_functions[];

/* Grasshopper cipher dispatch tables (defined in grasshopper_cipher.c) */
extern const OSSL_DISPATCH grasshopper_cfb_functions[];
extern const OSSL_DISPATCH grasshopper_ofb_functions[];
extern const OSSL_DISPATCH grasshopper_ctr_functions[];
extern const OSSL_DISPATCH grasshopper_cbc_functions[];
extern const OSSL_DISPATCH grasshopper_ecb_functions[];
extern const OSSL_DISPATCH grasshopper_ctr_acpkm_functions[];
extern const OSSL_DISPATCH grasshopper_ctr_acpkm_omac_functions[];
extern const OSSL_DISPATCH grasshopper_mgm_functions[];

/* CryptoPro Key Wrap, EVP_CIPH_WRAP_MODE (defined in
 * ciphers/keywrap.c), used by CMS KeyAgreeRecipientInfo. */
extern const OSSL_DISPATCH gost28147_cryptopro_keywrap_functions[];

/* KExp15/KImp15, EVP_CIPH_WRAP_MODE (defined in ciphers/kexp15.c), used by
 * CMS KeyAgreeRecipientInfo with Magma/Kuznyechik content
 * (Р 1323565.1.025-2019 8.4.1). */
extern const OSSL_DISPATCH gost_magma_kexp15_functions[];
extern const OSSL_DISPATCH gost_kuznyechik_kexp15_functions[];

const OSSL_ALGORITHM GOST_prov_cipher[] = {
    {
        ALG_NAME_GOST89, PROPERTY_DEFINITION,
        gost89_cfb_functions, "GOST 28147-89 CFB mode"
    },
    {
        ALG_NAME_GOST89_CNT, PROPERTY_DEFINITION,
        gost89_cnt_functions, "GOST 28147-89 CNT mode"
    },
    {
        ALG_NAME_GOST89_CNT_12, PROPERTY_DEFINITION,
        gost89_cnt_12_functions, "GOST 28147-89 (TC26 param Z) CNT mode"
    },
    {
        ALG_NAME_GOST89_CBC, PROPERTY_DEFINITION,
        gost89_cbc_functions, "GOST 28147-89 CBC mode"
    },
    {
        ALG_NAME_MAGMA_CTR, PROPERTY_DEFINITION,
        magma_ctr_functions, "Magma CTR mode"
    },
    {
        ALG_NAME_MAGMA_CBC, PROPERTY_DEFINITION,
        magma_cbc_functions, "Magma CBC mode"
    },
    {
        ALG_NAME_MAGMA_ECB, PROPERTY_DEFINITION,
        magma_ecb_functions, "Magma ECB mode"
    },
    {
        ALG_NAME_MAGMA_CTR_ACPKM, PROPERTY_DEFINITION,
        magma_ctr_acpkm_functions, "Magma CTR-ACPKM mode"
    },
    {
        ALG_NAME_MAGMA_CTR_ACPKM_OMAC, PROPERTY_DEFINITION,
        magma_ctr_acpkm_omac_functions, "Magma CTR-ACPKM-OMAC combined mode"
    },
    {
        ALG_NAME_GRASSHOPPER_CFB, PROPERTY_DEFINITION,
        grasshopper_cfb_functions, "Grasshopper CFB mode"
    },
    {
        ALG_NAME_GRASSHOPPER_OFB, PROPERTY_DEFINITION,
        grasshopper_ofb_functions, "Grasshopper OFB mode"
    },
    {
        ALG_NAME_GRASSHOPPER_CTR, PROPERTY_DEFINITION,
        grasshopper_ctr_functions, "Grasshopper CTR mode"
    },
    {
        ALG_NAME_GRASSHOPPER_CBC, PROPERTY_DEFINITION,
        grasshopper_cbc_functions, "Grasshopper CBC mode"
    },
    {
        ALG_NAME_GRASSHOPPER_ECB, PROPERTY_DEFINITION,
        grasshopper_ecb_functions, "Grasshopper ECB mode"
    },
    {
        ALG_NAME_GRASSHOPPER_CTR_ACPKM, PROPERTY_DEFINITION,
        grasshopper_ctr_acpkm_functions, "Grasshopper CTR-ACPKM mode"
    },
    {
        ALG_NAME_GRASSHOPPER_CTR_ACPKM_OMAC, PROPERTY_DEFINITION,
        grasshopper_ctr_acpkm_omac_functions, "Grasshopper CTR-ACPKM-OMAC combined mode"
    },
    {
        ALG_NAME_MAGMA_MGM, PROPERTY_DEFINITION,
        magma_mgm_functions, "Magma MGM mode"
    },
    {
        ALG_NAME_GRASSHOPPER_MGM, PROPERTY_DEFINITION,
        grasshopper_mgm_functions, "Grasshopper MGM mode"
    },
    {
        ALG_NAME_CRYPTOPRO_KEYBAG_UNWRAP, PROPERTY_DEFINITION,
        cryptopro_keybag_unwrap_cipher_functions,
        "CryptoPro proprietary keybag CEK unwrap (decode-only)"
    },
    {
        ALG_NAME_GOST89_CRYPTOPRO_KEYWRAP, PROPERTY_DEFINITION,
        gost28147_cryptopro_keywrap_functions,
        "GOST 28147-89 CryptoPro Key Wrap (RFC 4357 6.3-6.4), for CMS KeyAgreeRecipientInfo"
    },
    {
        ALG_NAME_MAGMA_KEXP15, PROPERTY_DEFINITION,
        gost_magma_kexp15_functions,
        "Magma KExp15/KImp15 key wrap (R 1323565.1.020-2018 6.4.5)"
    },
    {
        ALG_NAME_GRASSHOPPER_KEXP15, PROPERTY_DEFINITION,
        gost_kuznyechik_kexp15_functions,
        "Kuznyechik KExp15/KImp15 key wrap (R 1323565.1.020-2018 6.4.5)"
    },
    { NULL, NULL, NULL, NULL }
};
