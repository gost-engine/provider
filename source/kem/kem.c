/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * GOST 2018 key encapsulation (OSSL_OP_KEM), built on top of the
 * same KEG + KExp15/KImp15 primitives (R 1323565.1.020-2018 6.4.5)
 * used by the OSSL_OP_ASYM_CIPHER "magma-ctr"/"kuznyechik-ctr"
 * variants in asymciphers/a_cipher.c. Unlike ASYM_CIPHER, encapsulate()
 * generates its own random secret rather than wrapping a
 * caller-supplied one -- there is no KEM form of the legacy
 * CryptoPro key transport (RFC 4357), so only GOST2012-256/512
 * keys are registered for this operation (gost_keg() has no
 * legacy-2001 branch).
 */

#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <gost/errors.h>
#include <gost/asn1.h>
#include <gost/keyexpimp.h>
#include <gost/provider.h>
#include <gost/codecs.h>
#include <gost/compat.h>

#define OSSL_KEM_PARAM_UKM OSSL_KDF_PARAM_UKM

#define ALG_NAME_GOST2012_256  \
    SN_id_GostR3410_2012_256 ":" \
    OID_id_GostR3410_2012_256

#define ALG_NAME_GOST2012_512  \
    SN_id_GostR3410_2012_512 ":" \
    OID_id_GostR3410_2012_512

typedef struct {
    const GOST_keyexp_scheme *alg; /* magma-ctr / kuznyechik-ctr only, never legacy */
    PROVIDER_CTX *provctx;       /* provider context */
    GOST_KEY *key;               /* own key: private (decapsulate) or peer's public (encapsulate) */
    GOST_KEY *authkey;           /* sender's static key for the "auth" variant; NULL otherwise */
    unsigned char ukm[GOST_ASYM_UKM_CAP]; /* UKM for the VKO/KEG derivation */
    size_t ukm_len;              /* 0 if not (yet) set */
    int operation;               /* 1 once OSSL_KEM_PARAM_OPERATION has been set */
} GOST_KEM_CTX;

static OSSL_FUNC_kem_newctx_fn gost_kem_newctx;
static OSSL_FUNC_kem_freectx_fn gost_kem_freectx;
static OSSL_FUNC_kem_encapsulate_init_fn gost_kem_encapsulate_init;
static OSSL_FUNC_kem_encapsulate_fn gost_kem_encapsulate;
static OSSL_FUNC_kem_decapsulate_init_fn gost_kem_decapsulate_init;
static OSSL_FUNC_kem_decapsulate_fn gost_kem_decapsulate;
static OSSL_FUNC_kem_auth_encapsulate_init_fn gost_kem_auth_encapsulate_init;
static OSSL_FUNC_kem_auth_decapsulate_init_fn gost_kem_auth_decapsulate_init;
static OSSL_FUNC_kem_set_ctx_params_fn gost_kem_set_ctx_params;
static OSSL_FUNC_kem_settable_ctx_params_fn gost_kem_settable_ctx_params;
static OSSL_FUNC_kem_get_ctx_params_fn gost_kem_get_ctx_params;
static OSSL_FUNC_kem_gettable_ctx_params_fn gost_kem_gettable_ctx_params;

static const OSSL_PARAM *gost_kem_gettable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM gettable[] = {
        OSSL_PARAM_octet_string(OSSL_KEM_PARAM_UKM, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_KEM_PARAM_OPERATION, NULL, 0),
        OSSL_PARAM_END
    };

    (void)cctx;     /* mark as unused */
    (void)provctx;  /* mark as unused */
    return gettable;
}

static int gost_kem_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    GOST_KEM_CTX *ctx = (GOST_KEM_CTX *)vctx;
    OSSL_PARAM *p;

    if (ctx == NULL)
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_KEM_PARAM_UKM);
    if (p != NULL) {
        if (ctx->ukm_len == 0)
            return OSSL_ERR;
        if (!OSSL_PARAM_set_octet_string(p, ctx->ukm, ctx->ukm_len))
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_KEM_PARAM_OPERATION);
    if (p != NULL) {
        const char *name = OBJ_nid2sn(ctx->alg->cipher_nid);
        if (name == NULL || !OSSL_PARAM_set_utf8_string(p, name))
            return OSSL_ERR;
    }

    return OSSL_OK;
}

static const OSSL_PARAM *gost_kem_settable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM settable[] = {
        OSSL_PARAM_octet_string(OSSL_KEM_PARAM_UKM, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_KEM_PARAM_OPERATION, NULL, 0),
        OSSL_PARAM_END
    };

    (void)cctx;     /* mark as unused */
    (void)provctx;  /* mark as unused */
    return settable;
}

static int gost_kem_set_cipher(GOST_KEM_CTX *ctx, const char *cipher_name)
{
    const GOST_keyexp_scheme *alg;
    int nid;

    if (cipher_name == NULL)
        return OSSL_ERR;

    nid = OBJ_sn2nid(cipher_name);
    if (nid == NID_undef)
        nid = OBJ_txt2nid(cipher_name);

    alg = gost_keyexp_scheme(nid);
    if (alg == NULL || alg->mac_nid == NID_undef) {
        /* the legacy CryptoPro transport has no KEM form */
        GOST_error(GOST_R_INVALID_CIPHER);
        return OSSL_ERR;
    }

    ctx->alg = alg;
    ctx->operation = 1;
    return OSSL_OK;
}

static const GOST_keyexp_scheme *resolve_kem_cipher(const char *cipher)
{
    int nid = OBJ_sn2nid(cipher);
    if (nid == NID_undef)
        nid = OBJ_txt2nid(cipher);
        
    switch (nid) {
    case NID_magma_ctr:
    case NID_magma_ctr_acpkm:
    case NID_magma_ctr_acpkm_omac:
        return gost_keyexp_scheme(NID_magma_ctr);
    case NID_grasshopper_ctr:
    case NID_kuznyechik_ctr_acpkm:
    case NID_kuznyechik_ctr_acpkm_omac:
        return gost_keyexp_scheme(NID_grasshopper_ctr);
    default:
        return NULL;
    }
}

static int gost_kem_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    GOST_KEM_CTX *ctx = (GOST_KEM_CTX *)vctx;
    const OSSL_PARAM *p;

    if (ctx == NULL)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate_const(params, OSSL_KEM_PARAM_UKM);
    if (p != NULL) {
        const void *tmp = NULL;
        size_t tmplen = 0;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &tmp, &tmplen))
            return OSSL_ERR;

        /* Only the 2018 scheme is ever registered for this operation, so
         * the required length is always ctx->alg->ukm_len (32). */
        if (tmplen != ctx->alg->ukm_len) {
            GOST_error(GOST_R_UKM_NOT_SET);
            return OSSL_ERR;
        }

        memcpy(ctx->ukm, tmp, tmplen);
        ctx->ukm_len = tmplen;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_KEM_PARAM_OPERATION);
    if (p != NULL) {
        const char *cipher_name = NULL;
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &cipher_name) || cipher_name == NULL)
            return OSSL_ERR;

        if (gost_kem_set_cipher(ctx, cipher_name) != OSSL_OK)
            return OSSL_ERR;
    }

    if (ctx->operation == 0) {
        /* If the operation is not set, try to infer it from the cipher name. */
        p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_CIPHER);
        if (p != NULL) {
            const char *cipher_name = NULL;
            const GOST_keyexp_scheme *alg;

            if (!OSSL_PARAM_get_utf8_string_ptr(p, &cipher_name) || cipher_name == NULL)
                return OSSL_ERR;

            if ((alg = resolve_kem_cipher(cipher_name)) != NULL) {
                 /* not marked operation: still overridable */
                ctx->alg = alg;
            }
        }
    }

    return OSSL_OK;
}

static void *gost_kem_newctx(void *provctx)
{
    GOST_KEM_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx != NULL) {
        ctx->provctx = (PROVIDER_CTX *)provctx;
        ctx->alg = gost_keyexp_scheme(NID_magma_ctr); /* default cipher */
    }
    return ctx;
}

static void gost_kem_freectx(void *vctx)
{
    GOST_KEM_CTX *ctx = (GOST_KEM_CTX *)vctx;
    if (ctx != NULL) {
        GOST_KEY_free(ctx->key);
        GOST_KEY_free(ctx->authkey);
        OPENSSL_clear_free(ctx, sizeof(*ctx));
    }
}

/* selection is OSSL_KEYMGMT_SELECT_KEYPAIR for the sender's own static
 * keypair (auth-encapsulate) or OSSL_KEYMGMT_SELECT_PUBLIC_KEY for the
 * sender's known static public key (auth-decapsulate); authsrc == NULL
 * clears any previously bound auth key, falling back to the regular
 * (ephemeral / capsule-embedded) mode. */
static int gost_kem_bind_auth(GOST_KEM_CTX *ctx, const GOST_KEY *authsrc,
                              int selection)
{
    GOST_KEY_free(ctx->authkey);
    ctx->authkey = NULL;

    if (authsrc == NULL)
        return OSSL_OK;

    ctx->authkey = GOST_KEY_dupex(authsrc,
                                  OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
                                  | selection);
    return ctx->authkey != NULL ? OSSL_OK : OSSL_ERR;
}

static int gost_kem_encapsulate_init(void *vctx, void *vkey,
                                     const OSSL_PARAM params[])
{
    GOST_KEM_CTX *ctx = (GOST_KEM_CTX *)vctx;
    const GOST_KEY *src = (const GOST_KEY *)vkey;

    if (ctx == NULL || src == NULL)
        return OSSL_ERR;

    GOST_KEY_free(ctx->key);
    ctx->key = GOST_KEY_dupex(src,
                              OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
                              | OSSL_KEYMGMT_SELECT_PUBLIC_KEY);
    if (ctx->key == NULL)
        return OSSL_ERR;

    gost_kem_bind_auth(ctx, NULL, 0);

    if (params != NULL && !gost_kem_set_ctx_params(vctx, params))
        return OSSL_ERR;

    return OSSL_OK;
}

static int gost_kem_decapsulate_init(void *vctx, void *vkey,
                                     const OSSL_PARAM params[])
{
    GOST_KEM_CTX *ctx = (GOST_KEM_CTX *)vctx;
    const GOST_KEY *src = (const GOST_KEY *)vkey;

    if (ctx == NULL || src == NULL)
        return OSSL_ERR;

    GOST_KEY_free(ctx->key);
    ctx->key = GOST_KEY_dupex(src,
                              OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
                              | OSSL_KEYMGMT_SELECT_PRIVATE_KEY);
    if (ctx->key == NULL)
        return OSSL_ERR;

    gost_kem_bind_auth(ctx, NULL, 0);

    if (params != NULL && !gost_kem_set_ctx_params(vctx, params))
        return OSSL_ERR;

    return OSSL_OK;
}

/*
 * "Auth" KEM (RFC 9180-style AuthEncap/AuthDecap terminology): the sender
 * authenticates itself by using its own long-term keypair for the VKO/KEG
 * derivation instead of a throwaway ephemeral one, mirroring gost-engine's
 * non-ephemeral branch in pkey_GOST_ECcp_encrypt()/pkey_gost2018_encrypt()
 * (used for CryptoPro CMS messages that are both signed and encrypted with
 * the same certificate).
 */
static int gost_kem_auth_encapsulate_init(void *vctx, void *vkey,
                                          void *vauthpriv,
                                          const OSSL_PARAM params[])
{
    GOST_KEM_CTX *ctx = (GOST_KEM_CTX *)vctx;
    const GOST_KEY *src = (const GOST_KEY *)vkey;
    const GOST_KEY *authsrc = (const GOST_KEY *)vauthpriv;

    if (ctx == NULL || src == NULL || authsrc == NULL)
        return OSSL_ERR;

    GOST_KEY_free(ctx->key);
    ctx->key = GOST_KEY_dupex(src,
                              OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
                              | OSSL_KEYMGMT_SELECT_PUBLIC_KEY);
    if (ctx->key == NULL)
        return OSSL_ERR;

    if (gost_kem_bind_auth(ctx, authsrc, OSSL_KEYMGMT_SELECT_KEYPAIR) != OSSL_OK)
        return OSSL_ERR;

    if (params != NULL && !gost_kem_set_ctx_params(vctx, params))
        return OSSL_ERR;

    return OSSL_OK;
}

/*
 * The recipient supplies the sender's known static public key here, and
 * gost_kem_decapsulate() trusts only that key for the VKO/KEG derivation --
 * not whatever public key the capsule itself claims to embed -- which is
 * exactly the authentication property this operation is for.
 */
static int gost_kem_auth_decapsulate_init(void *vctx, void *vkey,
                                          void *vauthpub,
                                          const OSSL_PARAM params[])
{
    GOST_KEM_CTX *ctx = (GOST_KEM_CTX *)vctx;
    const GOST_KEY *src = (const GOST_KEY *)vkey;
    const GOST_KEY *authsrc = (const GOST_KEY *)vauthpub;

    if (ctx == NULL || src == NULL || authsrc == NULL)
        return OSSL_ERR;

    GOST_KEY_free(ctx->key);
    ctx->key = GOST_KEY_dupex(src,
                              OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
                              | OSSL_KEYMGMT_SELECT_PRIVATE_KEY);
    if (ctx->key == NULL)
        return OSSL_ERR;

    if (gost_kem_bind_auth(ctx, authsrc, OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != OSSL_OK)
        return OSSL_ERR;

    if (params != NULL && !gost_kem_set_ctx_params(vctx, params))
        return OSSL_ERR;

    return OSSL_OK;
}

/*
 * DER length of the capsule depends only on ctx->alg->mac_len and the
 * encoded size of an EC point on ctx->key's curve (identical for the real
 * ephemeral key generated in gost_kem_encapsulate(), since it's created
 * with that same curve) -- so it's measured on a zero-filled stand-in
 * structure instead of running a real ephemeral keygen + KEG + KExp15.
 * Mirrors gost_asym_encrypt_2018_size() in asymciphers/a_cipher.c.
 */
static inline int gost_kem_encapsulate_size(GOST_KEM_CTX *ctx, size_t *outlen)
{
    PSKeyTransport_gost *pst = NULL;
    size_t exp_size = GOST_CEK_LEN + ctx->alg->mac_len;
    unsigned char zero_exp[GOST_CEK_LEN + GOST_KEXP15_MAX_MAC_LEN] = { 0 };
    unsigned char zero_ukm[GOST_ASYM_UKM_CAP] = { 0 };
    int derlen;

    pst = PSKeyTransport_gost_new();
    if (pst == NULL) {
        GOST_error(ERR_R_ASN1_LIB);
        return OSSL_ERR;
    }

    if (!ASN1_OCTET_STRING_set(pst->psexp, zero_exp, (int)exp_size)
        || (pst->ukm = ASN1_OCTET_STRING_new()) == NULL
        || !ASN1_OCTET_STRING_set(pst->ukm, zero_ukm, (int)ctx->alg->ukm_len)
        || !gost_pub_encode_x509(pst->ephem_key, ctx->key)) {
        GOST_error(ERR_R_ASN1_LIB);
        PSKeyTransport_gost_free(pst);
        return OSSL_ERR;
    }

    derlen = i2d_PSKeyTransport_gost(pst, NULL);
    PSKeyTransport_gost_free(pst);

    if (derlen <= 0) {
        GOST_error(ERR_R_ASN1_LIB);
        return OSSL_ERR;
    }
    *outlen = (size_t)derlen;
    return OSSL_OK;
}

/*
 * Encap(): generate a random 32-byte secret, wrap it for ctx->key (the
 * recipient's public key) via VKO/KEG + gost_kexp15(), and return both the
 * secret and the PSKeyTransport_gost DER capsule. Same construction as
 * gost_asym_encrypt_2018(), except the secret is generated here instead of
 * being supplied by the caller.
 *
 * In the regular case a fresh ephemeral key is generated and its public
 * part embedded in the capsule. In the "auth" case (ctx->authkey set by
 * gost_kem_auth_encapsulate_init()) the sender's own static keypair is
 * used instead -- same capsule format either way, since both are just
 * "the sender-side GOST_KEY used for this VKO/KEG derivation".
 */
static int gost_kem_encapsulate(void *vctx,
                                unsigned char *out, size_t *outlen,
                                unsigned char *secret, size_t *secretlen)
{
    GOST_KEM_CTX *ctx = (GOST_KEM_CTX *)vctx;
    PSKeyTransport_gost *pst = NULL;
    GOST_KEY *eph = NULL;
    GOST_KEY *sender_key;
    GOST_ECDHE_CTX kctx;
    unsigned char cek[GOST_CEK_LEN];
    unsigned char expkeys[GOST_KEG_EXPKEYS_LEN];
    unsigned char exp_buf[GOST_CEK_LEN + GOST_KEXP15_MAX_MAC_LEN]; /* CEK + max mac_len */
    size_t exp_len = sizeof(exp_buf);
    size_t shared_len = 0;
    int derlen;
    int ret = OSSL_ERR;

    if (ctx == NULL || ctx->key == NULL || outlen == NULL || secretlen == NULL)
        return OSSL_ERR;

    if (out == NULL) {
        *secretlen = GOST_CEK_LEN;
        return gost_kem_encapsulate_size(ctx, outlen);
    }

    if (*secretlen < GOST_CEK_LEN) {
        GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
        return OSSL_ERR;
    }

    if (ctx->ukm_len != ctx->alg->ukm_len) {
        if (RAND_bytes(ctx->ukm, ctx->alg->ukm_len) <= 0) {
            GOST_error(GOST_R_RNG_ERROR);
            return OSSL_ERR;
        }
        ctx->ukm_len = ctx->alg->ukm_len;
    }

    if (RAND_priv_bytes(cek, sizeof(cek)) <= 0) {
        GOST_error(GOST_R_RNG_ERROR);
        return OSSL_ERR;
    }

    if (ctx->authkey != NULL) {
        sender_key = ctx->authkey;
    } else {
        eph = GOST_KEY_new_ephemeral(ctx->provctx, ctx->key->type, ctx->key->group);
        if (eph == NULL) {
            GOST_error(GOST_R_ERROR_COMPUTING_EXPORT_KEYS);
            goto err;
        }
        sender_key = eph;
    }

    memset(&kctx, 0, sizeof(kctx));
    kctx.provctx = ctx->provctx;
    kctx.key = sender_key;
    kctx.peer = ctx->key;
    kctx.ukm = ctx->ukm;
    kctx.ukmlen = ctx->ukm_len;

    if (!pkey_gost_ec_derive(&kctx, expkeys, sizeof(expkeys), &shared_len)
        || shared_len != sizeof(expkeys)) {
        GOST_error(GOST_R_ERROR_COMPUTING_EXPORT_KEYS);
        goto err;
    }

    if (!gost_kexp15(cek, sizeof(cek), ctx->alg->cipher_nid,
                     expkeys + GOST_KEG_CIPHER_KEY_OFFSET,
                     ctx->alg->mac_nid, expkeys + GOST_KEG_MAC_KEY_OFFSET,
                     ctx->ukm + ctx->ukm_len - GOST_KEXP15_NONCE_TAIL_LEN,
                     ctx->alg->nonce_len, exp_buf, &exp_len)) {
        GOST_error(GOST_R_CANNOT_PACK_EPHEMERAL_KEY);
        goto err;
    }

    pst = PSKeyTransport_gost_new();
    if (pst == NULL
        || !ASN1_OCTET_STRING_set(pst->psexp, exp_buf, (int)exp_len)
        || (pst->ukm = ASN1_OCTET_STRING_new()) == NULL
        || !ASN1_OCTET_STRING_set(pst->ukm, ctx->ukm, (int)ctx->ukm_len)
        || !gost_pub_encode_x509(pst->ephem_key, sender_key)) {
        GOST_error(ERR_R_ASN1_LIB);
        goto err;
    }

    derlen = i2d_PSKeyTransport_gost(pst, NULL);
    if (derlen <= 0) {
        GOST_error(ERR_R_ASN1_LIB);
        goto err;
    }

    if (*outlen < (size_t)derlen) {
        GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
        goto err;
    }

    if ((derlen = i2d_PSKeyTransport_gost(pst, &out)) <= 0) {
        GOST_error(ERR_R_ASN1_LIB);
        goto err;
    }

    memcpy(secret, cek, sizeof(cek));
    *secretlen = sizeof(cek);
    *outlen = (size_t)derlen;
    ret = OSSL_OK;

err:
    OPENSSL_cleanse(cek, sizeof(cek));
    OPENSSL_cleanse(expkeys, sizeof(expkeys));
    OPENSSL_cleanse(exp_buf, sizeof(exp_buf));
    PSKeyTransport_gost_free(pst);
    GOST_KEY_free(eph);
    return ret;
}

/*
 * Decap(): recover the secret from a PSKeyTransport_gost DER capsule via
 * KEG + gost_kimp15(). Identical construction to
 * gost_asym_decrypt_2018(), just returning the recovered secret through
 * this operation's own "out" parameter instead of a caller-supplied "key".
 *
 * In the regular case the sender's public key is taken from the capsule's
 * own ephem_key field. In the "auth" case (ctx->authkey set by
 * gost_kem_auth_decapsulate_init()) that field is ignored -- the caller's
 * pre-authenticated sender public key is used instead, which is exactly
 * the point of the "auth" KEM variant: don't trust an identity the
 * ciphertext claims for itself.
 */
static int gost_kem_decapsulate(void *vctx,
                                unsigned char *out, size_t *outlen,
                                const unsigned char *in, size_t inlen)
{
    GOST_KEM_CTX *ctx = (GOST_KEM_CTX *)vctx;
    const unsigned char *p = in;
    PSKeyTransport_gost *pst = NULL;
    EVP_PKEY *eph_evp = NULL;
    GOST_KEY *eph = NULL;
    GOST_KEY *sender_pub;
    GOST_ECDHE_CTX kctx;
    unsigned char expkeys[GOST_KEG_EXPKEYS_LEN];
    size_t shared_len = 0;
    int ret = OSSL_ERR;

    if (ctx == NULL || ctx->key == NULL || outlen == NULL)
        return OSSL_ERR;

    if (out == NULL) {
        *outlen = GOST_CEK_LEN;
        return OSSL_OK;
    }

    if (*outlen < GOST_CEK_LEN) {
        GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
        return OSSL_ERR;
    }

    if (in == NULL)
        return OSSL_ERR;

    pst = d2i_PSKeyTransport_gost(NULL, &p, (long)inlen);
    if (pst == NULL || pst->ephem_key == NULL || pst->psexp == NULL
        || ASN1_STRING_get_length(pst->psexp)
           != GOST_CEK_LEN + ctx->alg->mac_len) {
        GOST_error(GOST_R_ERROR_PARSING_KEY_TRANSPORT_INFO);
        goto err;
    }

    /* Prefer an explicitly configured UKM; fall back to the one embedded
     * in the capsule otherwise (same convention as
     * gost_asym_decrypt_2018()). */
    if (ctx->ukm_len != ctx->alg->ukm_len) {
        if (pst->ukm == NULL
            || ASN1_STRING_get_length(pst->ukm) != ctx->alg->ukm_len) {
            GOST_error(GOST_R_UKM_NOT_SET);
            goto err;
        }
        memcpy(ctx->ukm, ASN1_STRING_get0_data(pst->ukm), ctx->alg->ukm_len);
        ctx->ukm_len = ctx->alg->ukm_len;
    }

    if (ctx->authkey != NULL) {
        sender_pub = ctx->authkey;
    } else {
        eph_evp = X509_PUBKEY_get(pst->ephem_key);
        eph = GOST_KEY_from_pubkey(ctx->provctx, eph_evp);
        if (eph == NULL) {
            GOST_error(GOST_R_INCOMPATIBLE_PEER_KEY);
            goto err;
        }
        sender_pub = eph;
    }

    memset(&kctx, 0, sizeof(kctx));
    kctx.provctx = ctx->provctx;
    kctx.key = ctx->key;
    kctx.peer = sender_pub;
    kctx.ukm = ctx->ukm;
    kctx.ukmlen = ctx->alg->ukm_len;

    if (!pkey_gost_ec_derive(&kctx, expkeys, sizeof(expkeys), &shared_len)
        || shared_len != sizeof(expkeys)) {
        GOST_error(GOST_R_ERROR_COMPUTING_EXPORT_KEYS);
        goto err;
    }

    if (!gost_kimp15(ASN1_STRING_get0_data(pst->psexp),
                     ASN1_STRING_get_length(pst->psexp),
                     ctx->alg->cipher_nid,
                     expkeys + GOST_KEG_CIPHER_KEY_OFFSET,
                     ctx->alg->mac_nid, expkeys + GOST_KEG_MAC_KEY_OFFSET,
                     ctx->ukm + ctx->ukm_len - GOST_KEXP15_NONCE_TAIL_LEN,
                     ctx->alg->nonce_len, out)) {
        GOST_error(GOST_R_CANNOT_UNPACK_EPHEMERAL_KEY);
        goto err;
    }

    *outlen = GOST_CEK_LEN;
    ret = OSSL_OK;

err:
    OPENSSL_cleanse(expkeys, sizeof(expkeys));
    EVP_PKEY_free(eph_evp);
    GOST_KEY_free(eph);
    PSKeyTransport_gost_free(pst);
    return ret;
}

typedef void (*fptr_t)(void);
static const OSSL_DISPATCH gost_kem_functions[] = {
    { OSSL_FUNC_KEM_NEWCTX, (fptr_t)gost_kem_newctx },
    { OSSL_FUNC_KEM_FREECTX, (fptr_t)gost_kem_freectx },
    { OSSL_FUNC_KEM_ENCAPSULATE_INIT, (fptr_t)gost_kem_encapsulate_init },
    { OSSL_FUNC_KEM_ENCAPSULATE, (fptr_t)gost_kem_encapsulate },
    { OSSL_FUNC_KEM_DECAPSULATE_INIT, (fptr_t)gost_kem_decapsulate_init },
    { OSSL_FUNC_KEM_DECAPSULATE, (fptr_t)gost_kem_decapsulate },
    { OSSL_FUNC_KEM_AUTH_ENCAPSULATE_INIT, (fptr_t)gost_kem_auth_encapsulate_init },
    { OSSL_FUNC_KEM_AUTH_DECAPSULATE_INIT, (fptr_t)gost_kem_auth_decapsulate_init },
    { OSSL_FUNC_KEM_SET_CTX_PARAMS, (fptr_t)gost_kem_set_ctx_params },
    { OSSL_FUNC_KEM_SETTABLE_CTX_PARAMS, (fptr_t)gost_kem_settable_ctx_params },
    { OSSL_FUNC_KEM_GET_CTX_PARAMS, (fptr_t)gost_kem_get_ctx_params },
    { OSSL_FUNC_KEM_GETTABLE_CTX_PARAMS, (fptr_t)gost_kem_gettable_ctx_params },
    OSSL_DISPATCH_END
};

/*
 * Only GOST2012-256/512 are registered: gost_keg() (used by
 * pkey_gost_ec_derive() for a 32-byte UKM) has no branch for legacy
 * GostR3410-2001 keys, and there is no KEM form of the legacy CryptoPro
 * transport to fall back to the way OSSL_OP_ASYM_CIPHER does.
 */
const OSSL_ALGORITHM GOST_prov_kem[] = {
    { ALG_NAME_GOST2012_256, PROPERTY_DEFINITION, gost_kem_functions,
      "GOST R 34.10-2012 KExp15 KEM" },
    { ALG_NAME_GOST2012_512, PROPERTY_DEFINITION, gost_kem_functions,
      "GOST R 34.10-2012 KExp15 KEM" },
    { NULL, NULL, NULL, NULL }
};
