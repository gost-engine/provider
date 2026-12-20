/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Magma (GOST R 34.12-2015) cipher implementation for the
 * OpenSSL 4.x provider API.
 *
 * Magma is GOST 28147-89 with a fixed TC26 Param Z substitution
 * table and reversed byte order for 8-byte data blocks.
 *
 * Modes implemented:
 *   - magma-ctr  (NID_magma_ctr,  1188)  CTR mode
 *   - magma-cbc  (NID_magma_cbc,  1190)  CBC mode, PKCS#7 padding
 *   - magma-ecb  (NID_magma_ecb,  1187)  ECB mode, PKCS#7 padding
 *
 * Modes with OpenSSL NID but NOT in gost-engine (stub comments):
 *   - magma-ofb  (NID_magma_ofb,  1189)  OFB mode
 *   - magma-cfb  (NID_magma_cfb,  1191)  CFB mode
 */

#include <assert.h>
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

/* Cipher context */
typedef struct gost_cipher_ctx_st {
    unsigned char key[sizeof(((gost_ctx *)0)->key)]; /* master key*/
    unsigned char oiv[MAGMA_BLOCK_SIZE]; /* original IV (saved on init) */
    unsigned char iv[MAGMA_BLOCK_SIZE];  /* current IV / running counter */
    unsigned char buf[MAGMA_BLOCK_SIZE]; /* current keystream / partial block */
    gost_ctx cctx;              /* GOST 28147-89 cipher state (key + k-box) */
    PROVIDER_CTX *provctx;      /* provider context */
    const GOST_cipher *alg;     /* cipher descriptor */
    int key_set;                /* 1 if key has been scheduled */
    int oiv_set;                /* 1 if IV has been set */
    int encrypt;                /* 1 = encrypt, 0 = decrypt */
    int param;                  /* sbox param nid (always TC26 Param Z for Magma) */
    int prf;                    /* PBE pseudo-random function nid */
    int padding;                /* padding scheme (EVP_PADDING_*) */
    unsigned int key_meshing;   /* key-meshing enable flag */
    unsigned int count;         /* buffered byte count / keystream offset */
    unsigned int num;           /* reserved for OpenSSL-style NUM semantics */
    unsigned char raw_key[GOST89_KEY_SIZE]; /* key as given at init: restored for
                                             * a new IV, TLSTREE root */
    size_t tls_mac_size;        /* TLS 1.2: MAC to strip after decryption */
    unsigned char *tls_mac;     /* TLS 1.2: the stripped MAC, in the output */
} GOST_CIPHER_CTX;

static const GOST_cipher magma_ctr = {
    NID_magma_ctr,
    NID_id_tc26_gost_28147_param_Z,   /* fixed S-box for Magma */
    EVP_CIPH_CTR_MODE,
    GOST89_KEY_SIZE,    /* key size */
    4,                  /* IV length */
    1,                  /* block size */
    EVP_NO_PADDING      /* padding */
};

static const GOST_cipher magma_ctr_acpkm = {
    NID_magma_ctr_acpkm,
    NID_id_tc26_gost_28147_param_Z,
    EVP_CIPH_CTR_MODE,
    GOST89_KEY_SIZE,    /* key size */
    4,                  /* IV length */
    1,                  /* block size */
    EVP_NO_PADDING      /* padding */
};

static const GOST_cipher magma_cbc = {
    NID_magma_cbc,
    NID_id_tc26_gost_28147_param_Z,
    EVP_CIPH_CBC_MODE,
    GOST89_KEY_SIZE,    /* key size */
    MAGMA_BLOCK_SIZE,  /* IV length */
    MAGMA_BLOCK_SIZE,  /* block size */
    EVP_PADDING_PKCS7   /* padding */
};

static const GOST_cipher magma_ecb = {
    NID_magma_ecb,
    NID_id_tc26_gost_28147_param_Z,
    EVP_CIPH_ECB_MODE,
    GOST89_KEY_SIZE,    /* key size */
    0,                  /* no IV for ECB */
    MAGMA_BLOCK_SIZE,  /* block size */
    EVP_PADDING_PKCS7   /* padding */
};

#if 0
/*
 * magma-ofb (NID_magma_ofb = 1189) - OFB mode.
 * NOT present in gost-engine. Defined in OpenSSL obj_mac.h.
 * Stub - not implemented.
 */
static const GOST_cipher magma_ofb = {
    NID_magma_ofb,
    NID_id_tc26_gost_28147_param_Z,
    EVP_CIPH_OFB_MODE,
    GOST89_KEY_SIZE,
    MAGMA_BLOCK_SIZE,
    1,
    EVP_NO_PADDING
}; 
/*
 * magma-cfb (NID_magma_cfb = 1191) - CFB mode.
 * NOT present in gost-engine. Defined in OpenSSL obj_mac.h.
 * Stub - not implemented.
 */
static const GOST_cipher magma_cfb = {
    NID_magma_cfb,
    NID_id_tc26_gost_28147_param_Z,
    EVP_CIPH_CFB_MODE,
    GOST89_KEY_SIZE,
    MAGMA_BLOCK_SIZE,
    1,
    EVP_NO_PADDING
};

static const GOST_cipher magma_mgm = {
    NID_magma_mgm,
    NID_id_tc26_gost_28147_param_Z,   /* fixed S-box for Magma */
    EVP_CIPH_CTR_MODE,
    GOST89_KEY_SIZE,    /* key size */
    MAGMA_BLOCK_SIZE,  /* IV length */
    1,                  /* block size */
    EVP_NO_PADDING      /* padding */
};
#endif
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
static OSSL_FUNC_cipher_encrypt_init_fn magma_cipher_ctx_einit;
static OSSL_FUNC_cipher_decrypt_init_fn magma_cipher_ctx_dinit;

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

    switch (alg->nid) {
    case NID_magma_ctr_acpkm:
    case NID_magma_ctr_acpkm_omac:
        ctx->key_meshing = 1024;
    }

    return ctx;
}

#define IMPLEMENT_MAGMA_CIPHER_NEWCTX(name)      \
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

#define IMPLEMENT_MAGMA_CIPHER_GET_PARAMS(name)          \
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
        OSSL_PARAM_END
    };

    (void)cctx;     /* mark as unused */
    (void)provctx;  /* mark as unused */
    return known_gettable_ctx_params;
}

static int gost_cipher_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)vctx;
    OSSL_PARAM *p;

    if (ctx == NULL || ctx->alg == NULL)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

    if (CIPHER_CTX_WITH_IV(ctx)) {
        p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IV);
        if (p != NULL && !OSSL_PARAM_set_octet_string_or_ptr(p, ctx->oiv, ctx->alg->ivlen))
            return OSSL_ERR;

        p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_UPDATED_IV);
        if (p != NULL && !OSSL_PARAM_set_octet_string_or_ptr(p, ctx->iv, ctx->alg->ivlen))
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_NUM);
    if (p != NULL && !OSSL_PARAM_set_uint(p, ctx->num))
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

    return gost_get_params(ctx->alg, params);
}

static const OSSL_PARAM *gost_cipher_settable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM known_settable_ctx_params[] = {
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, NULL),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_KEY_MESH, NULL),
        OSSL_PARAM_utf8_string(OSSL_CIPHER_PARAM_SBOX, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_IV, NULL, 0),
        OSSL_PARAM_END
    };

    (void)cctx;     /* mark as unused */
    (void)provctx;  /* mark as unused */
    return known_settable_ctx_params;
}

static int gost_ctx_set_key(GOST_CIPHER_CTX *ctx,
                            const unsigned char *key, size_t keylen)
{
    if (ctx == NULL || ctx->alg == NULL)
        return OSSL_ERR;

    if (key == NULL || keylen != ctx->alg->keylen)
        return OSSL_ERR;

    if (!magma_key(&ctx->cctx, key)) {
        GOST_error(GOST_R_RNG_ERROR);
        return OSSL_ERR;
    }
    memcpy(ctx->key, ctx->cctx.key, sizeof(ctx->cctx.key));
    memcpy(ctx->raw_key, key, sizeof(ctx->raw_key));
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
            /* padding not supported for stream ciphers */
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
    }

    if (ctx->key_meshing) {
        p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_KEY_MESH);
        if (p != NULL) {
            unsigned int mesh = 0;
            if (!OSSL_PARAM_get_uint(p, &mesh))
                return OSSL_ERR;
            if (mesh == 0 || mesh % MAGMA_BLOCK_SIZE) {
                return OSSL_ERR;
            }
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
            if (gost_ctx_set_iv(ctx, tmp, tmplen) != OSSL_OK) {
                return OSSL_ERR;
            }
        }
    }

    return OSSL_OK;
}

/* ------------------------------------------------------------------
 *  magma-ctr-acpkm PKCS#12/PBES2 AlgorithmIdentifier support
 *
 *  RFC 9337 section 7.3 mandates Gost3412-15-Encryption-Parameters ::=
 *  SEQUENCE { ukm OCTET STRING } for id-gostr3412-2015-magma-ctracpkm
 *  (this cipher) exactly as it does for the -omac variant -- see
 *  ciphers/cipher_omac.c's equivalent section for the OMAC case, whose
 *  ukm carries a KDF_TREE seed the cipher key derivation actually
 *  needs. Here it does not: RFC 9337 section 5.1.1 step 7 feeds the
 *  PBKDF2-derived key DK into the cipher directly with no KDF_TREE step
 *  at all (that only happens in step 8, for the OMAC variants). So the
 *  trailing 8 octets of this cipher's ukm are still mandated by the
 *  ASN.1 shape and by ukm's fixed total length n = ivlen + 8 = 12
 *  octets (section 5.1.1 step 5), but their VALUE plays no role in the
 *  encryption/decryption -- they are generated, serialized, and on
 *  decode simply discarded.
 *
 *  Mechanism: EVP_CIPH_FLAG_CUSTOM_ASN1 (stock, unpatched) gets set
 *  automatically by evp_cipher_cache_constants() (crypto/evp/evp_lib.c)
 *  purely because OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS is declared
 *  gettable below -- confirmed against this fork's source, no libcrypto
 *  patch needed, same mechanism already used for the OMAC ukm round-trip.
 * ------------------------------------------------------------------ */
#define GOST_MAGMA_ACPKM_UKM_FILLER_LEN 8
/*
 * ACPKM section size N when the cipher is described by an
 * AlgorithmIdentifier, i.e. CMS content encryption (EnvelopedData and
 * EncryptedData) and PBES2: Р 1323565.1.025-2019 8.3.1 gives "размер
 * секции (см. Р 1323565.1.017) — 8 Кбайт" for
 * id-gostr3412-2015-magma-ctracpkm[-omac], and 10.2 applies it to
 * EncryptedData. gost-engine uses the same value for CMS and PKCS#12. The
 * default of newctx() (1 KB, Р 1323565.1.017-2018, also the TLS 1.2 value
 * of Р 1323565.1.020-2018 / RFC 9189) stays for every other use.
 */
#define GOST_MAGMA_ACPKM_CMS_SECTION (8 * 1024)
#define GOST_MAGMA_ACPKM_UKM_MAX_LEN (MAGMA_BLOCK_SIZE + GOST_MAGMA_ACPKM_UKM_FILLER_LEN)
#define GOST_MAGMA_ACPKM_UKM_MAX_DER_LEN (4 + GOST_MAGMA_ACPKM_UKM_MAX_LEN)

static const OSSL_PARAM *magma_ctr_acpkm_gettable_ctx_params(void *cctx, void *provctx)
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

    (void)cctx;
    (void)provctx;
    return known_gettable_ctx_params;
}

static const OSSL_PARAM *magma_ctr_acpkm_settable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM known_settable_ctx_params[] = {
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, NULL),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_KEY_MESH, NULL),
        OSSL_PARAM_utf8_string(OSSL_CIPHER_PARAM_SBOX, NULL, 0),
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

static int magma_ctr_acpkm_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)vctx;
    OSSL_PARAM *p;

    if (gost_cipher_get_ctx_params(vctx, params) != OSSL_OK)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS);
    if (p != NULL) {
        unsigned char der[GOST_MAGMA_ACPKM_UKM_MAX_DER_LEN];
        size_t ukmlen = ctx->alg->ivlen + GOST_MAGMA_ACPKM_UKM_FILLER_LEN;

        /* PKCS5_pbe2_set_iv_ex() (crypto/asn1/p5_pbev2.c) already primed
         * ctx->oiv with a fresh random S' via its own "dummy cipherinit"
         * before querying this -- see ciphers/cipher_omac.c's equivalent
         * comment for the same mechanism and its may_generate/en_de=0
         * caveat, which does not apply here since we generate nothing
         * ourselves except the inert filler. */
        if (!ctx->oiv_set)
            return OSSL_ERR;

        der[0] = 0x30;
        der[1] = (unsigned char)(2 + ukmlen);
        der[2] = 0x04;
        der[3] = (unsigned char)ukmlen;
        memcpy(der + 4, ctx->oiv, ctx->alg->ivlen);
        if (RAND_bytes(der + 4 + ctx->alg->ivlen, GOST_MAGMA_ACPKM_UKM_FILLER_LEN) <= 0)
            return OSSL_ERR;

        if (!OSSL_PARAM_set_octet_string(p, der, 4 + ukmlen))
            return OSSL_ERR;
        /* The message is described by an AlgorithmIdentifier (CMS, PBES2):
         * its section size, see GOST_MAGMA_ACPKM_CMS_SECTION */
        if (ctx->key_meshing)
            ctx->key_meshing = GOST_MAGMA_ACPKM_CMS_SECTION;
    }

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_TLS_MAC);
    if (p != NULL
        && !OSSL_PARAM_set_octet_ptr(p, ctx->tls_mac, ctx->tls_mac_size))
        return OSSL_ERR;

    return OSSL_OK;
}

/*
 * TLS 1.2 CTR_OMAC (RFC 9189, R 1323565.1.020-2018): libssl hands over the
 * sequence number of each record (EVP_CTRL_TLSTREE). The record is
 * encrypted under TLSTREE(K, seqnum), derived from the key set at init,
 * with IV + seqnum as IV and the ACPKM sections counted from its start.
 */
static int magma_ctr_acpkm_tlstree(GOST_CIPHER_CTX *ctx, const OSSL_PARAM *p)
{
    unsigned char key[GOST89_KEY_SIZE];
    const void *seq = NULL;
    size_t seqlen = 0;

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

    if (gost_tlstree_magma_cbc(ctx->raw_key, sizeof(ctx->raw_key),
                               seq, seqlen, key, sizeof(key)) <= 0) {
        OPENSSL_cleanse(key, sizeof(key));
        return OSSL_ERR;
    }
    /* A change of the key inside of the connection: without a new mask it
     * goes on with the previous one, as key meshing does (see gost_key()) */
    magma_key(&ctx->cctx, key);
    OPENSSL_cleanse(key, sizeof(key));

    memset(ctx->iv, 0, sizeof(ctx->iv));
    gost_tlstree_record_iv(ctx->oiv, ctx->alg->ivlen, seq, ctx->iv);
    ctx->count = 0;
    ctx->num = 0;
    return OSSL_OK;
}

static int magma_ctr_acpkm_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)vctx;
    const OSSL_PARAM *p;

    if (gost_cipher_set_ctx_params(vctx, params) != OSSL_OK)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS);
    if (p != NULL) {
        const void *tmp = NULL;
        size_t tmplen = 0;
        size_t ukmlen = ctx->alg->ivlen + GOST_MAGMA_ACPKM_UKM_FILLER_LEN;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &tmp, &tmplen))
            return OSSL_ERR;
        /* Fixed short-form DER headers at these sizes (n = 12 for Magma,
         * 16 for Kuznyechik) -- see ciphers/cipher_omac.c's decode_ukm for
         * the same reasoning. */
        if (tmplen != 4 + ukmlen
            || ((const unsigned char *)tmp)[0] != 0x30
            || ((const unsigned char *)tmp)[1] != (unsigned char)(2 + ukmlen)
            || ((const unsigned char *)tmp)[2] != 0x04
            || ((const unsigned char *)tmp)[3] != (unsigned char)ukmlen) {
            GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
            return OSSL_ERR;
        }
        /* The trailing GOST_MAGMA_ACPKM_UKM_FILLER_LEN octets are ukm's
         * mandated-by-shape-and-length filler (see the file-level comment
         * above) -- not fed into any KDF for this (non-OMAC) cipher, so
         * simply discarded here. */
        if (gost_ctx_set_iv(ctx, (const unsigned char *)tmp + 4, ctx->alg->ivlen) != OSSL_OK)
            return OSSL_ERR;
        /* see GOST_MAGMA_ACPKM_CMS_SECTION */
        if (ctx->key_meshing)
            ctx->key_meshing = GOST_MAGMA_ACPKM_CMS_SECTION;
    }

    /* Set by libssl for the TLS 1.2 record layer (tls1_set_crypto_state()) */
    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLS_MAC_SIZE);
    if (p != NULL && !OSSL_PARAM_get_size_t(p, &ctx->tls_mac_size))
        return OSSL_ERR;

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLSTREE);
    if (p != NULL && magma_ctr_acpkm_tlstree(ctx, p) != OSSL_OK)
        return OSSL_ERR;

    return OSSL_OK;
}

/* cipher init functions */
static int gost_ctx_init_prf(GOST_CIPHER_CTX *ctx)
{
    const char *params = provider_get_param(ctx->provctx,
                                            GOST_PARAM_PBE_PARAMS);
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

    if (CIPHER_CTX_WITH_IV(ctx)) {
        if (iv != NULL && gost_ctx_set_iv(ctx, iv, ivlen) != OSSL_OK)
            return OSSL_ERR;
    }

    if (key != NULL) {
        if (gost_ctx_set_key(ctx, key, keylen) != OSSL_OK)
            return OSSL_ERR;
    } else if (iv != NULL && ctx->key_set) {
        /* A new message under the same key: start again from the key set
         * at init, not from the one ACPKM (RFC 8645) or TLSTREE moved to.
         * The scheduled words are masked with a fresh random mask on every
         * magma_key(), so they can't be compared: just set it again. */
        if (!magma_key(&ctx->cctx, ctx->raw_key)) {
            GOST_error(GOST_R_RNG_ERROR);
            return OSSL_ERR;
        }
    }

    if (gost_cipher_set_ctx_params(vctx, params) != OSSL_OK)
        return OSSL_ERR;

    param = get_encryption_params(ctx->provctx, ctx->param);
    if (param == NULL)
        return OSSL_ERR;

    gost_init(&ctx->cctx, param->sblock);
    return OSSL_OK;
}

static int magma_cipher_ctx_einit(void *vctx,
                                 const unsigned char *key, size_t keylen,
                                 const unsigned char *iv, size_t ivlen,
                                 const OSSL_PARAM params[])
{
    return gost_cipher_ctx_init(vctx, 1, key, keylen, iv, ivlen, params);
}

static int magma_cipher_ctx_dinit(void *vctx,
                                 const unsigned char *key, size_t keylen,
                                 const unsigned char *iv, size_t ivlen,
                                 const OSSL_PARAM params[])
{
    return gost_cipher_ctx_init(vctx, 0, key, keylen, iv, ivlen, params);
}

/* cipher functions */
static OSSL_FUNC_cipher_final_fn magma_stream_final;
static int magma_stream_final(void *cctx, 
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

#define MAGMA_BLOCK_MASK (MAGMA_BLOCK_SIZE - 1)
static inline void magma_acpkm_mesh(GOST_CIPHER_CTX *ctx)
{
    if (ctx->key_meshing && ctx->num >= ctx->key_meshing) {
        acpkm_magma_key_meshing(&ctx->cctx);
        ctx->num &= MAGMA_BLOCK_MASK;
    }
}

/* Magma CTR mode */
static OSSL_FUNC_cipher_update_fn magma_ctr_update;
static int magma_ctr_update(void *cctx,
                            unsigned char *out, size_t *outl, size_t outsize,
                            const unsigned char *in, size_t inl)
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)cctx;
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
    iv  = ctx->iv;

    /* Consume remaining bytes from the previous keystream block */
    if (ctx->count) {
        for (i = ctx->count; i < MAGMA_BLOCK_SIZE && inl > 0;
             i++, in++, out++, inl--) {
            *out = buf[i] ^ *in;
            ctx->num++;
        }
        if (i == MAGMA_BLOCK_SIZE)
            ctx->count = 0;
        else {
            ctx->count = i;
            return OSSL_OK;
        }
    }

    /* Process complete blocks */
    while (inl >= MAGMA_BLOCK_SIZE) {
        magma_acpkm_mesh(ctx);
        magmacrypt(&ctx->cctx, iv, buf);
        ctr_inc(iv, MAGMA_BLOCK_SIZE);
        xor_block64(out, buf, in);
        in  += MAGMA_BLOCK_SIZE;
        out += MAGMA_BLOCK_SIZE;
        ctx->num += MAGMA_BLOCK_SIZE;
        inl -= MAGMA_BLOCK_SIZE;
    }

    /* Process the final partial block (if any) */
    if (inl > 0) {
        magma_acpkm_mesh(ctx);
        magmacrypt(&ctx->cctx, iv, buf);
        ctr_inc(iv, MAGMA_BLOCK_SIZE);
        for (i = 0; i < inl; i++)
            out[i] = buf[i] ^ in[i];
        ctx->count = (unsigned int)inl;
        ctx->num += (unsigned int)inl;
    }

    return OSSL_OK;
}

/*
 * CTR-ACPKM. In the TLS 1.2 record layer, a provided cipher strips the MAC
 * off the decrypted record itself and hands it back as
 * OSSL_CIPHER_PARAM_TLS_MAC, libssl then verifies it (tls_common.c).
 */
static OSSL_FUNC_cipher_update_fn magma_ctr_acpkm_update;
static int magma_ctr_acpkm_update(void *cctx,
                                  unsigned char *out, size_t *outl, size_t outsize,
                                  const unsigned char *in, size_t inl)
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)cctx;

    if (magma_ctr_update(cctx, out, outl, outsize, in, inl) != OSSL_OK)
        return OSSL_ERR;

    if (ctx->tls_mac_size > 0 && !ctx->encrypt && out != NULL) {
        if (*outl < ctx->tls_mac_size)
            return OSSL_ERR;
        *outl -= ctx->tls_mac_size;
        ctx->tls_mac = out + *outl;
    }

    return OSSL_OK;
}

/* Magma CBC mode */
static inline int magma_cbc_encrypt(GOST_CIPHER_CTX *ctx,
                                     unsigned char *out, size_t *outl,
                                     size_t outsize,
                                     const unsigned char *in, size_t inl)
{
    size_t length = (ctx->count + inl) & ~(MAGMA_BLOCK_SIZE - 1);
    unsigned char *buf, *iv;
    unsigned int i;

    *outl = length;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < length)
        return OSSL_ERR;

    buf = ctx->buf;
    iv  = ctx->iv;

    /* process partial block if any */
    if (ctx->count) {
        for (i = ctx->count; i < MAGMA_BLOCK_SIZE && inl > 0;
             i++, in++, inl--)
            buf[i] = *in;
        if (i == MAGMA_BLOCK_SIZE) {
            gf_add64(buf, iv);
            magmacrypt(&ctx->cctx, buf, out);
            memcpy(iv, out, MAGMA_BLOCK_SIZE);
            out += MAGMA_BLOCK_SIZE;
            ctx->count = 0;
        } else {
            ctx->count = i;
            return OSSL_OK;
        }
    }

    /* Process complete plaintext blocks */
    while (inl >= MAGMA_BLOCK_SIZE) {
        gf_add64(iv, in);
        magmacrypt(&ctx->cctx, iv, out);
        memcpy(iv, out, MAGMA_BLOCK_SIZE);
        in  += MAGMA_BLOCK_SIZE;
        out += MAGMA_BLOCK_SIZE;
        inl -= MAGMA_BLOCK_SIZE;
    }

    /* Buffer remaining bytes; they will be flushed on the next call */
    if (inl > 0) {
        memcpy(buf, in, inl);
        ctx->count = (unsigned int)inl;
    }
    return OSSL_OK;
}

static inline int magma_cbc_decrypt(GOST_CIPHER_CTX *ctx,
                                     unsigned char *out, size_t *outl,
                                     size_t outsize,
                                     const unsigned char *in, size_t inl)
{
    const int padding = (ctx->padding != EVP_NO_PADDING);
    const size_t REST_SIZE = padding ? MAGMA_BLOCK_SIZE + 1 : MAGMA_BLOCK_SIZE;
    unsigned char tmp[MAGMA_BLOCK_SIZE];
    unsigned char *buf, *iv;
    unsigned int i;
    size_t length;

    length = ctx->count + inl;
    if (length > 0) {
        if (padding)
            length = (length - 1) & ~(MAGMA_BLOCK_SIZE - 1);
        else
            length = length & ~(MAGMA_BLOCK_SIZE - 1);
    }

    *outl = length;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < length)
        return OSSL_ERR;

    buf = ctx->buf;
    iv  = ctx->iv;

    /* Flush the buffered partial/full block from the previous call */
    if (ctx->count) {
        for (i = ctx->count; i < MAGMA_BLOCK_SIZE && inl > 0;
             i++, in++, inl--)
            buf[i] = *in;
        if (i == MAGMA_BLOCK_SIZE && inl > 0) {
            magmadecrypt(&ctx->cctx, buf, out);
            gf_add64(out, iv);
            memcpy(iv, buf, MAGMA_BLOCK_SIZE); /* buf held the ciphertext */
            out += MAGMA_BLOCK_SIZE;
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
        memcpy(tmp, in, MAGMA_BLOCK_SIZE);
        magmadecrypt(&ctx->cctx, in, out);
        gf_add64(out, iv);
        memcpy(iv, tmp, MAGMA_BLOCK_SIZE);
        in  += MAGMA_BLOCK_SIZE;
        out += MAGMA_BLOCK_SIZE;
        inl -= MAGMA_BLOCK_SIZE;
    }

    /* Buffer the last ciphertext block for final() */
    if (inl > 0) {
        memcpy(buf, in, inl);
        ctx->count = (unsigned int)inl;
    }
    return OSSL_OK;
}

static OSSL_FUNC_cipher_update_fn magma_cbc_update;
static int magma_cbc_update(void *cctx,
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
        return magma_cbc_encrypt(ctx, out, outl, outsize, in, inl);
    return magma_cbc_decrypt(ctx, out, outl, outsize, in, inl);
}

static inline int magma_cbc_final_encrypt(GOST_CIPHER_CTX *ctx,
                                           unsigned char *out,
                                           size_t *outl, size_t outsize)
{
    unsigned char *buf, *iv;

    if (ctx->padding == EVP_NO_PADDING) {
        if (ctx->count)
            return OSSL_ERR;
        *outl = 0;
        return OSSL_OK;
    }

    *outl = MAGMA_BLOCK_SIZE;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < MAGMA_BLOCK_SIZE)
        return OSSL_ERR;

    /* add padding */
    buf = ctx->buf;
    if (!gost_pad_block(ctx->buf, MAGMA_BLOCK_SIZE, ctx->padding, ctx->count))
        return OSSL_ERR;

    /* encrypt padded block */
    iv = ctx->iv;
    gf_add64(buf, iv);
    magmacrypt(&ctx->cctx, buf, out);
    memcpy(iv, out, MAGMA_BLOCK_SIZE);

    ctx->count = 0;
    return OSSL_OK;
}

static inline int magma_cbc_final_decrypt(GOST_CIPHER_CTX *ctx,
                                          unsigned char *out,
                                          size_t *outl, size_t outsize)
{
    unsigned char *buf, *iv;

    if (ctx->padding == EVP_NO_PADDING && ctx->count == 0) {
        *outl = 0;
        return OSSL_OK;
    }

    if (ctx->count != MAGMA_BLOCK_SIZE)
        return OSSL_ERR;

    *outl = MAGMA_BLOCK_SIZE;
    if (out == NULL)
        return OSSL_OK;

    if (outsize < MAGMA_BLOCK_SIZE)
        return OSSL_ERR;

    buf = ctx->buf;
    iv  = ctx->iv;

    /* decrypt buffer block */
    magmadecrypt(&ctx->cctx, buf, out);
    gf_add64(out, iv);
    memcpy(iv, buf, MAGMA_BLOCK_SIZE);

    /* remove padding */
    if (!gost_unpad_block(out, MAGMA_BLOCK_SIZE, ctx->padding, outl))
        return OSSL_ERR;
    
    ctx->count = 0;
    return OSSL_OK;
}

static OSSL_FUNC_cipher_final_fn magma_cbc_final;
static int magma_cbc_final(void *cctx,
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

    if (ctx->encrypt)
        return magma_cbc_final_encrypt(ctx, out, outl, outsize);

    return magma_cbc_final_decrypt(ctx, out, outl, outsize);
}

/* Magma ECB mode */
static inline int magma_ecb_encrypt(GOST_CIPHER_CTX *ctx,
                                    unsigned char *out, size_t *outl,
                                    size_t outsize,
                                    const unsigned char *in, size_t inl)
{
    size_t length = (ctx->count + inl) & ~(MAGMA_BLOCK_SIZE - 1);

    *outl = length;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < length)
        return OSSL_ERR;

    /* Flush partial block buffered from the previous call */
    if (ctx->count) {
        unsigned char *buf = ctx->buf;
        unsigned int i;
        for (i = ctx->count; i < MAGMA_BLOCK_SIZE && inl > 0;
             i++, in++, inl--)
            buf[i] = *in;
        if (i == MAGMA_BLOCK_SIZE) {
            magmacrypt(&ctx->cctx, buf, out);
            out += MAGMA_BLOCK_SIZE;
            ctx->count = 0;
        } else {
            ctx->count = i;
            return OSSL_OK;
        }
    }

    /* Process complete plaintext blocks */
    while (inl >= MAGMA_BLOCK_SIZE) {
        magmacrypt(&ctx->cctx, in, out);
        in  += MAGMA_BLOCK_SIZE;
        out += MAGMA_BLOCK_SIZE;
        inl -= MAGMA_BLOCK_SIZE;
    }

    /* Buffer any trailing bytes */
    if (inl > 0) {
        memcpy(ctx->buf, in, inl);
        ctx->count = (unsigned int)inl;
    }
    return OSSL_OK;
}

static inline int magma_ecb_decrypt(GOST_CIPHER_CTX *ctx,
                                    unsigned char *out, size_t *outl,
                                    size_t outsize,
                                    const unsigned char *in, size_t inl)
{
    const int padding = (ctx->padding != EVP_NO_PADDING);
    const size_t REST_SIZE = padding ? MAGMA_BLOCK_SIZE + 1 : MAGMA_BLOCK_SIZE;
    size_t length = (ctx->count + inl);
    if (length > 0) {
        if (padding)
            length = (length - 1) & ~(MAGMA_BLOCK_SIZE - 1);
        else
            length = length & ~(MAGMA_BLOCK_SIZE - 1);
    }

    *outl = length;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < length)
        return OSSL_ERR;

    /* Flush partial block buffered from the previous call */
    if (ctx->count) {
        unsigned char *buf = ctx->buf;
        unsigned int i;
        for (i = ctx->count; i < MAGMA_BLOCK_SIZE && inl > 0;
             i++, in++, inl--)
            buf[i] = *in;
        if (i == MAGMA_BLOCK_SIZE) {
            magmadecrypt(&ctx->cctx, buf, out);
            out += MAGMA_BLOCK_SIZE;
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
        magmadecrypt(&ctx->cctx, in, out);
        in  += MAGMA_BLOCK_SIZE;
        out += MAGMA_BLOCK_SIZE;
        inl -= MAGMA_BLOCK_SIZE;
    }

    /* Buffer any trailing bytes */
    if (inl > 0) {
        memcpy(ctx->buf, in, inl);
        ctx->count = (unsigned int)inl;
    }
    return OSSL_OK;
}

static OSSL_FUNC_cipher_update_fn magma_ecb_update;
static int magma_ecb_update(void *cctx,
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

    *outl = 0;
    if (in == NULL || inl == 0)
        return OSSL_OK;

    if (ctx->encrypt)
        return magma_ecb_encrypt(ctx, out, outl, outsize, in, inl);

    return magma_ecb_decrypt(ctx, out, outl, outsize, in, inl);
}

static inline int magma_ecb_final_encrypt(GOST_CIPHER_CTX *ctx,
                                          unsigned char *out,
                                          size_t *outl, size_t outsize)
{
    if (ctx->padding == EVP_NO_PADDING) {
        if (ctx->count)
            return OSSL_ERR;
        *outl = 0;
        return OSSL_OK;
    }

    *outl = MAGMA_BLOCK_SIZE;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < MAGMA_BLOCK_SIZE)
        return OSSL_ERR;

    /* add padding */
    if (!gost_pad_block(ctx->buf, MAGMA_BLOCK_SIZE, ctx->padding, ctx->count))
        return OSSL_ERR;

    /* encrypt padded block */
    magmacrypt(&ctx->cctx, ctx->buf, out);
    ctx->count = 0;
    return OSSL_OK;
}

static inline int magma_ecb_final_decrypt(GOST_CIPHER_CTX *ctx,
                                          unsigned char *out,
                                          size_t *outl, size_t outsize)
{
    if (ctx->padding == EVP_NO_PADDING && ctx->count == 0) {
        *outl = 0;
        return OSSL_OK;
    }

    if (ctx->count != MAGMA_BLOCK_SIZE)
        return OSSL_ERR;

    *outl = MAGMA_BLOCK_SIZE;
    if (out == NULL)
        return OSSL_OK;
    if (outsize < MAGMA_BLOCK_SIZE)
        return OSSL_ERR;

    /* decrypt buffer block */
    magmadecrypt(&ctx->cctx, ctx->buf, out);
    if (!gost_unpad_block(out, MAGMA_BLOCK_SIZE, ctx->padding, outl))
        return OSSL_ERR;

    ctx->count = 0;
    return OSSL_OK;
}

static OSSL_FUNC_cipher_final_fn magma_ecb_final;
static int magma_ecb_final(void *cctx,
                            unsigned char *out, size_t *outl, size_t outsize)
{
    GOST_CIPHER_CTX *ctx = (GOST_CIPHER_CTX *)cctx;

    if (ctx == NULL || outl == NULL)
        return OSSL_ERR;

    if (!ctx->key_set) {
        GOST_error(GOST_R_KEY_IS_NOT_INITIALIZED);
        return OSSL_ERR;
    }

    if (ctx->encrypt)
        return magma_ecb_final_encrypt(ctx, out, outl, outsize);

    return magma_ecb_final_decrypt(ctx, out, outl, outsize);
}

/* ------------------------------------------------------------------
 *  Dispatch tables
 *
 *  These are NON-static (external linkage) so that ciphers/cipher.c can
 *  reference them when building GOST_prov_cipher[].
 * ------------------------------------------------------------------ */

typedef void (*fptr_t)(void);

IMPLEMENT_MAGMA_CIPHER_NEWCTX(magma_ctr)
IMPLEMENT_MAGMA_CIPHER_GET_PARAMS(magma_ctr)
const OSSL_DISPATCH magma_ctr_functions[] = {
    { OSSL_FUNC_CIPHER_NEWCTX,              (fptr_t)magma_ctr_newctx            },
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT,        (fptr_t)magma_cipher_ctx_einit      },
    { OSSL_FUNC_CIPHER_DECRYPT_INIT,        (fptr_t)magma_cipher_ctx_dinit      },
    { OSSL_FUNC_CIPHER_UPDATE,              (fptr_t)magma_ctr_update            },
    { OSSL_FUNC_CIPHER_FINAL,               (fptr_t)magma_stream_final          },
    { OSSL_FUNC_CIPHER_CIPHER,              (fptr_t)magma_ctr_update            },
    { OSSL_FUNC_CIPHER_FREECTX,             (fptr_t)gost_cipher_freectx         },
    { OSSL_FUNC_CIPHER_DUPCTX,              (fptr_t)gost_cipher_dupctx          },
    { OSSL_FUNC_CIPHER_GET_PARAMS,          (fptr_t)magma_ctr_get_params        },
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS,      (fptr_t)gost_cipher_get_ctx_params  },
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS,      (fptr_t)gost_cipher_set_ctx_params  },
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS,     (fptr_t)gost_cipher_gettable_params },
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, (fptr_t)gost_cipher_gettable_ctx_params },
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, (fptr_t)gost_cipher_settable_ctx_params },
    OSSL_DISPATCH_END
};

IMPLEMENT_MAGMA_CIPHER_NEWCTX(magma_ctr_acpkm)
const OSSL_DISPATCH magma_ctr_acpkm_functions[] = {
    { OSSL_FUNC_CIPHER_NEWCTX,              (fptr_t)magma_ctr_acpkm_newctx },
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT,        (fptr_t)magma_cipher_ctx_einit },
    { OSSL_FUNC_CIPHER_DECRYPT_INIT,        (fptr_t)magma_cipher_ctx_dinit },
    { OSSL_FUNC_CIPHER_UPDATE,              (fptr_t)magma_ctr_acpkm_update },
    { OSSL_FUNC_CIPHER_FINAL,               (fptr_t)magma_stream_final     },
    { OSSL_FUNC_CIPHER_CIPHER,              (fptr_t)magma_ctr_acpkm_update },
    { OSSL_FUNC_CIPHER_FREECTX,             (fptr_t)gost_cipher_freectx    },
    { OSSL_FUNC_CIPHER_DUPCTX,              (fptr_t)gost_cipher_dupctx     },
    { OSSL_FUNC_CIPHER_GET_PARAMS,          (fptr_t)magma_ctr_get_params   },
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS,      (fptr_t)magma_ctr_acpkm_get_ctx_params  },
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS,      (fptr_t)magma_ctr_acpkm_set_ctx_params  },
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS,     (fptr_t)gost_cipher_gettable_params },
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, (fptr_t)magma_ctr_acpkm_gettable_ctx_params },
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, (fptr_t)magma_ctr_acpkm_settable_ctx_params },
    OSSL_DISPATCH_END
};

IMPLEMENT_MAGMA_CIPHER_NEWCTX(magma_cbc)
IMPLEMENT_MAGMA_CIPHER_GET_PARAMS(magma_cbc)
const OSSL_DISPATCH magma_cbc_functions[] = {
    { OSSL_FUNC_CIPHER_NEWCTX,              (fptr_t)magma_cbc_newctx            },
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT,        (fptr_t)magma_cipher_ctx_einit      },
    { OSSL_FUNC_CIPHER_DECRYPT_INIT,        (fptr_t)magma_cipher_ctx_dinit      },
    { OSSL_FUNC_CIPHER_UPDATE,              (fptr_t)magma_cbc_update            },
    { OSSL_FUNC_CIPHER_FINAL,               (fptr_t)magma_cbc_final             },
    { OSSL_FUNC_CIPHER_FREECTX,             (fptr_t)gost_cipher_freectx         },
    { OSSL_FUNC_CIPHER_DUPCTX,              (fptr_t)gost_cipher_dupctx          },
    { OSSL_FUNC_CIPHER_GET_PARAMS,          (fptr_t)magma_cbc_get_params        },
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS,      (fptr_t)gost_cipher_get_ctx_params  },
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS,      (fptr_t)gost_cipher_set_ctx_params  },
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS,     (fptr_t)gost_cipher_gettable_params },
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, (fptr_t)gost_cipher_gettable_ctx_params },
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, (fptr_t)gost_cipher_settable_ctx_params },
    OSSL_DISPATCH_END
};

IMPLEMENT_MAGMA_CIPHER_NEWCTX(magma_ecb)
IMPLEMENT_MAGMA_CIPHER_GET_PARAMS(magma_ecb)
const OSSL_DISPATCH magma_ecb_functions[] = {
    { OSSL_FUNC_CIPHER_NEWCTX,              (fptr_t)magma_ecb_newctx            },
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT,        (fptr_t)magma_cipher_ctx_einit      },
    { OSSL_FUNC_CIPHER_DECRYPT_INIT,        (fptr_t)magma_cipher_ctx_dinit      },
    { OSSL_FUNC_CIPHER_UPDATE,              (fptr_t)magma_ecb_update            },
    { OSSL_FUNC_CIPHER_FINAL,               (fptr_t)magma_ecb_final             },
    { OSSL_FUNC_CIPHER_FREECTX,             (fptr_t)gost_cipher_freectx         },
    { OSSL_FUNC_CIPHER_DUPCTX,              (fptr_t)gost_cipher_dupctx          },
    { OSSL_FUNC_CIPHER_GET_PARAMS,          (fptr_t)magma_ecb_get_params        },
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS,      (fptr_t)gost_cipher_get_ctx_params  },
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS,      (fptr_t)gost_cipher_set_ctx_params  },
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS,     (fptr_t)gost_cipher_gettable_params },
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, (fptr_t)gost_cipher_gettable_ctx_params },
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, (fptr_t)gost_cipher_settable_ctx_params },
    OSSL_DISPATCH_END
};
