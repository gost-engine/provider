/*
 * Copyright (c) 2005-2006 Cryptocom LTD
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on gost_ameth.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * GOST R 34.10 key encoding/decoding (RFC 4490/4491, RFC 9215):
 * SubjectPublicKeyInfo, PKCS#8 (incl. masked CryptoPro keys),
 * algorithm parameters, text printing. Declared in
 * <gost/codecs.h>. Formerly gost_ameth.c (EVP_PKEY_ASN1_METHOD in
 * gost-engine); the raw key helpers moved to source/ec/key.c.
 */

#include <openssl/asn1t.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h> /* PKCS8_encrypt_ex() */
#include <openssl/x509.h>
#include <gost/errors.h>
#include <gost/provider.h>
#include <gost/codecs.h>
#include <gost/compat.h>
#include "encode_local.h"

/*
 * ASN.1 structures of the GOST R 34.10 key formats. Used only by this
 * file (formerly in gost_asn1.c / gost_lcl.h).
 */

/* GostR3410-PublicKeyParameters (RFC 4491, RFC 9215) */
typedef struct {
    ASN1_OBJECT *key_params;
    ASN1_OBJECT *hash_params;
    ASN1_OBJECT *cipher_params;
} GOST_KEY_PARAMS;

DECLARE_ASN1_FUNCTIONS(GOST_KEY_PARAMS)

ASN1_NDEF_SEQUENCE(GOST_KEY_PARAMS) =
{
    ASN1_SIMPLE(GOST_KEY_PARAMS, key_params, ASN1_OBJECT),
    ASN1_OPT(GOST_KEY_PARAMS, hash_params, ASN1_OBJECT),
    ASN1_OPT(GOST_KEY_PARAMS, cipher_params, ASN1_OBJECT),
} ASN1_NDEF_SEQUENCE_END(GOST_KEY_PARAMS)
IMPLEMENT_ASN1_FUNCTIONS(GOST_KEY_PARAMS)

/* CryptoPro masked private key: masked key || public key */
typedef struct {
    ASN1_OCTET_STRING *masked_priv_key;
    ASN1_OCTET_STRING *public_key;
} MASKED_GOST_KEY;

DECLARE_ASN1_FUNCTIONS(MASKED_GOST_KEY)

ASN1_NDEF_SEQUENCE(MASKED_GOST_KEY) =
{
    ASN1_SIMPLE(MASKED_GOST_KEY, masked_priv_key, ASN1_OCTET_STRING),
    ASN1_SIMPLE(MASKED_GOST_KEY, public_key, ASN1_OCTET_STRING)
} ASN1_NDEF_SEQUENCE_END(MASKED_GOST_KEY)
IMPLEMENT_ASN1_FUNCTIONS(MASKED_GOST_KEY)

/* SubjectPublicKeyInfo with the key kept as a raw BIT STRING */
typedef struct {
    X509_ALGOR *algor;
    ASN1_BIT_STRING *wrapped;
} X509_PUBKEY_INTERNAL;

DECLARE_ASN1_FUNCTIONS(X509_PUBKEY_INTERNAL)

ASN1_SEQUENCE(X509_PUBKEY_INTERNAL) = {
    ASN1_SIMPLE(X509_PUBKEY_INTERNAL, algor, X509_ALGOR),
    ASN1_SIMPLE(X509_PUBKEY_INTERNAL, wrapped, ASN1_BIT_STRING)
} ASN1_SEQUENCE_END(X509_PUBKEY_INTERNAL)

IMPLEMENT_ASN1_FUNCTIONS(X509_PUBKEY_INTERNAL)

#define PK_WRAP_PARAM "LEGACY_PK_WRAP"
#define PK_MASK_PARAM "MASK"

static ASN1_STRING *gost_encode_params(const GOST_KEY_PARAMS *gkp)
{
    ASN1_STRING *params = NULL;
    unsigned char *out = NULL;
    int len;

    if (gkp == NULL)
        return NULL;
   
    len = i2d_GOST_KEY_PARAMS(gkp, &out);
    if (len <= 0) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        return NULL;
    }

    if ((params = ASN1_STRING_type_new(V_ASN1_SEQUENCE)) == NULL) {
        OPENSSL_free(out);
        GOST_error(ERR_R_MALLOC_FAILURE);
        return NULL;
    }

    ASN1_STRING_set0(params, out, len);
    return params;
}

static ASN1_STRING *internal_encode_algor_params(const GOST_KEY *key)
{
    ASN1_STRING *params = NULL;
    GOST_KEY_PARAMS *gkp = NULL;
    int pkey_param_nid;

    if (key == NULL || key->group == NULL)
        return NULL;
        
    pkey_param_nid = EC_GROUP_get_curve_name(key->group);
    if (pkey_param_nid == NID_undef) {
        GOST_error(GOST_R_INVALID_PARAMSET);
        return NULL;
    }

    if ((gkp = GOST_KEY_PARAMS_new()) == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        return NULL;
    }
    gkp->key_params = OBJ_nid2obj(pkey_param_nid);

    switch (key->type) {
    case NID_id_GostR3410_2012_256:
        switch (pkey_param_nid) {
        case NID_id_GostR3410_2001_TestParamSet:
        case NID_id_GostR3410_2001_CryptoPro_A_ParamSet:
        case NID_id_GostR3410_2001_CryptoPro_B_ParamSet:
        case NID_id_GostR3410_2001_CryptoPro_C_ParamSet:
        case NID_id_GostR3410_2001_CryptoPro_XchA_ParamSet:
        case NID_id_GostR3410_2001_CryptoPro_XchB_ParamSet:
            gkp->hash_params = OBJ_nid2obj(NID_id_GostR3411_2012_256);
        }
        break;
    case NID_id_GostR3410_2012_512:
        switch (pkey_param_nid) {
        case NID_id_tc26_gost_3410_2012_512_paramSetTest:
        case NID_id_tc26_gost_3410_2012_512_paramSetA:
        case NID_id_tc26_gost_3410_2012_512_paramSetB:
            gkp->hash_params = OBJ_nid2obj(NID_id_GostR3411_2012_512);
        }
        break;
    case NID_id_GostR3410_2001:
    case NID_id_GostR3410_2001DH:
        gkp->hash_params = OBJ_nid2obj(NID_id_GostR3411_94_CryptoProParamSet);
        break;
    }

    /*
     * gkp->cipher_params = OBJ_nid2obj(cipher_param_nid);
     */

    params = gost_encode_params(gkp);

    GOST_KEY_PARAMS_free(gkp);
    return params;
}

/*
 * Parses GOST algorithm parameters from X509_ALGOR and modifies pkey setting
 * NID and parameters
 */
static int decode_gost_algor_params(GOST_KEY *key, const X509_ALGOR *palg)
{
    const ASN1_OBJECT *palg_obj = NULL;
    int ptype = V_ASN1_UNDEF;
    int pkey_nid = NID_undef, param_nid = NID_undef;
    ASN1_STRING *pval = NULL;
    const unsigned char *p;
    GOST_KEY_PARAMS *gkp = NULL;

    if (key == NULL || palg == NULL)
        return 0;
    X509_ALGOR_get0(&palg_obj, &ptype, (const void **)&pval, palg);
    if (ptype != V_ASN1_SEQUENCE) {
        GOST_error(GOST_R_BAD_KEY_PARAMETERS_FORMAT);
        return 0;
    }
    p = ASN1_STRING_get0_data(pval);
    pkey_nid = OBJ_obj2nid(palg_obj);
    if (!is_gost_pkey_nid(pkey_nid))
        return 0;
    key->type = pkey_nid;
    gkp = d2i_GOST_KEY_PARAMS(NULL, &p, ASN1_STRING_get_length(pval));
    if (!gkp) {
        GOST_error(GOST_R_BAD_PKEY_PARAMETERS_FORMAT);
        return 0;
    }
    param_nid = OBJ_obj2nid(gkp->key_params);
    GOST_KEY_PARAMS_free(gkp);

    if (GOST_KEY_set_group(key, param_nid) != OSSL_OK) {
        GOST_error(GOST_R_INVALID_PARAMSET);
        return 0;
    }
    return 1;
}

/* ------------------ private key functions  -----------------------------*/
static BIGNUM *internal_unmask_priv_key(const EC_GROUP *group,
                                        const unsigned char *buf, int len,
                                        int num_masks)
{
    BIGNUM *pknum_masked = BN_lebin2bn(buf, len, BN_secure_new());

    if (pknum_masked == NULL)
        return NULL;

    if (num_masks > 0) {
        /*
         * XXX Remove sign by gost94
         */
        const unsigned char *p = buf + num_masks * len;
        BIGNUM *q;
        
        if (group == NULL || (q = BN_new()) == NULL) {
            BN_free(pknum_masked);
            return NULL;
        }
        if (EC_GROUP_get_order(group, q, NULL) <= 0) {
            BN_free(pknum_masked);
            BN_free(q);
            return NULL;
        }

        for (; p != buf; p -= len) {
            BIGNUM *mask = BN_lebin2bn(p, len, BN_secure_new());
            BN_CTX *ctx = BN_CTX_secure_new();

            BN_mod_mul(pknum_masked, pknum_masked, mask, q, ctx);

            BN_CTX_free(ctx);
            BN_free(mask);
        }
        BN_free(q);
    }

    return pknum_masked;
}

static int internal_priv_decode(GOST_KEY *key,
                                const PKCS8_PRIV_KEY_INFO *p8inf)
{
    const unsigned char *p = NULL;
    int buflen = 0;
    BIGNUM *pk_num = NULL;
    const X509_ALGOR *palg = NULL;
    const ASN1_OBJECT *palg_obj = NULL;
    int expected_key_len;
    int ret = 0;

    if (key == NULL || p8inf == NULL) {
        GOST_error(ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

    if (!PKCS8_pkey_get0(&palg_obj, &p, &buflen, &palg, p8inf)) {
        ERR_raise(ERR_LIB_EVP, EVP_R_DECODE_ERROR);
        return 0;
    }

    if (!decode_gost_algor_params(key, palg))
        return 0;

    expected_key_len = (GOST_KEY_get_bits(key) >> 3); /* key size in bytes */
    if (expected_key_len == 0) {
        ERR_raise(ERR_LIB_EVP, EVP_R_DECODE_ERROR);
        return 0;
    }

    if (buflen % expected_key_len == 0) {
        /* Key is not wrapped but masked */
        pk_num = internal_unmask_priv_key(key->group, p, expected_key_len,
                                          buflen / expected_key_len - 1);
    } else if (V_ASN1_OCTET_STRING == *p) {
        /* New format - Little endian octet string */
        ASN1_OCTET_STRING *s = d2i_ASN1_OCTET_STRING(NULL, &p, buflen);
        if (!s || ((ASN1_STRING_get_length(s) != 32) && (ASN1_STRING_get_length(s) != 64))) {
            ASN1_STRING_free(s);
            ERR_raise(ERR_LIB_EVP, EVP_R_DECODE_ERROR);
            return 0;
        }
        pk_num = BN_lebin2bn(ASN1_STRING_get0_data(s), ASN1_STRING_get_length(s), BN_secure_new());
        ASN1_STRING_free(s);
    } else if (V_ASN1_INTEGER == *p) {
        ASN1_INTEGER *priv_key = d2i_ASN1_INTEGER(NULL, &p, buflen);
        if (!priv_key) {
            ERR_raise(ERR_LIB_EVP, EVP_R_DECODE_ERROR);
            return 0;
        }
        pk_num = ASN1_INTEGER_to_BN(priv_key, BN_secure_new());
        ASN1_INTEGER_free(priv_key);
    } else if ((V_ASN1_SEQUENCE | V_ASN1_CONSTRUCTED) == *p) {
        MASKED_GOST_KEY *mgk = d2i_MASKED_GOST_KEY(NULL, &p, buflen);
        int masked_len;
        if (!mgk) {
            ERR_raise(ERR_LIB_EVP, EVP_R_DECODE_ERROR);
            return 0;
        }

        masked_len = ASN1_STRING_get_length(mgk->masked_priv_key);
        if (masked_len % expected_key_len) {
            MASKED_GOST_KEY_free(mgk);
            ERR_raise(ERR_LIB_EVP, EVP_R_DECODE_ERROR);
            return 0;
        }

        pk_num = internal_unmask_priv_key(key->group, ASN1_STRING_get0_data(mgk->masked_priv_key),
                                          expected_key_len,
                                          masked_len / expected_key_len - 1);
        MASKED_GOST_KEY_free(mgk);
    }

    if (pk_num == NULL) {
        ERR_raise(ERR_LIB_EVP, EVP_R_DECODE_ERROR);
        return 0;
    }

    /* set private key with compute public and check */
    if (GOST_KEY_set_private_key(key, pk_num, 
                                 KEY_COMPUTE_PUBLIC | KEY_CHECK_ALL) != OSSL_OK) {

        ERR_raise(ERR_LIB_EVP, EVP_R_DECODE_ERROR);
    } else {
        ret = 1; /* success */
    }

    BN_free(pk_num);
    return ret;
}

GOST_KEY *gost_ec_priv_decode_bio(PROVIDER_CTX *provctx, BIO *bp)
{
    PKCS8_PRIV_KEY_INFO *p8inf = NULL;
    GOST_KEY *ret = NULL;

    if (provctx == NULL || bp == NULL) {
        GOST_error(ERR_R_PASSED_NULL_PARAMETER);
        return NULL;
    }

    p8inf = d2i_PKCS8_PRIV_KEY_INFO_bio(bp, NULL);
    if (p8inf == NULL) {
        ERR_raise(ERR_LIB_EVP, EVP_R_DECODE_ERROR);
        return NULL;
    }

    ret = GOST_KEY_new(provctx, NID_undef);
    if (ret == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto err;
    }
    
    /* try to decode privkey info */
    if (!internal_priv_decode(ret, p8inf)) {
        GOST_KEY_free(ret);
        ret = NULL;
    }

err:
    PKCS8_PRIV_KEY_INFO_free(p8inf);
    return ret;
}

/* ---------------------------------------------------------------------- */
static int encode_pk_format(const unsigned char *data, int len, unsigned char **out)
{
    ASN1_STRING *octet = ASN1_STRING_new();
    int ret = 0;

    if (octet == NULL)
        return 0;
    
    if (ASN1_OCTET_STRING_set(octet, data, len) > 0) {
        ret = i2d_ASN1_OCTET_STRING(octet, out);
    }
        
    ASN1_STRING_free(octet);
    return ret;
}

/* Inverse of internal_unmask_priv_key() with num_masks == 1: picks a
 * random invertible mask M mod Q (Q = EC group order) and emits
 * I = K_M || M, where K_M = K * M^-1 mod Q -- the k=1 masked-key wire
 * format from Р 50.1.112-2016 section 4 / RFC 9548 section 5.1
 * ("PrivateKey OCTET STRING" of length 2*len). internal_unmask_priv_key()
 * recovers K by folding the trailing masks back in: K = K_M * M mod Q. */
static int internal_mask_priv_key(const EC_GROUP *group,
                                  const unsigned char *buf, int len,
                                  unsigned char **out)
{
    BIGNUM *k = NULL, *q = NULL, *m = NULL, *minv = NULL, *km = NULL;
    BN_CTX *bnctx = NULL;
    unsigned char *result = NULL;
    int ret = 0;

    if (group == NULL || buf == NULL || out == NULL)
        return 0;

    bnctx = BN_CTX_secure_new();
    q = BN_new();
    k = BN_lebin2bn(buf, len, BN_secure_new());
    m = BN_secure_new();
    km = BN_new();
    if (bnctx == NULL || q == NULL || k == NULL || m == NULL || km == NULL)
        goto done;

    if (EC_GROUP_get_order(group, q, bnctx) <= 0)
        goto done;

    do {
        if (!BN_priv_rand_range(m, q))
            goto done;
    } while (BN_is_zero(m));

    minv = BN_mod_inverse(NULL, m, q, bnctx);
    if (minv == NULL || !BN_mod_mul(km, k, minv, q, bnctx))
        goto done;

    result = OPENSSL_secure_malloc((size_t)len * 2);
    if (result == NULL)
        goto done;
    if (BN_bn2lebinpad(km, result, len) != len
        || BN_bn2lebinpad(m, result + len, len) != len)
        goto done;

    *out = result;
    result = NULL;
    ret = 1;

done:
    if (result != NULL)
        OPENSSL_secure_free(result);
    BN_clear_free(k);
    BN_free(q);
    BN_clear_free(m);
    BN_clear_free(minv);
    BN_clear_free(km);
    BN_CTX_free(bnctx);
    return ret;
}

static int i2d_gost_ec_priv_key(const GOST_KEY *key, unsigned char **rk)
{
    unsigned char *buf = NULL;
    int buflen = 0, ret = 0;

    if (rk == NULL || *rk != NULL)
        return 0;

    /* unmasked private key */
    const char *pk_format = provider_get_param(key->provctx, GOST_PARAM_PK_FORMAT);

    if (!gost_get_raw_priv_key(key, &buf, &buflen))
        return 0;

    if (pk_format != NULL && strcmp(pk_format, PK_MASK_PARAM) == 0) {
        unsigned char *masked = NULL;

        if (!internal_mask_priv_key(key->group, buf, buflen, &masked)) {
            ret = 0;
        } else {
            *rk = masked;
            ret = buflen * 2;
        }
    } else if (pk_format != NULL && strcmp(pk_format, PK_WRAP_PARAM) == 0) {
        ret = encode_pk_format(buf, buflen, rk);
    } else {
        /* default - unwrapped, unmasked key */
        if ((*rk = OPENSSL_memdup(buf, buflen)) == NULL) {
            ret = 0;
        } else {
            ret = buflen;
        }
    }

    OPENSSL_secure_free(buf);
    return ret;
}

static int internal_priv_encode(PKCS8_PRIV_KEY_INFO *p8, const GOST_KEY *key)
{
    unsigned char *buf = NULL;
    int buflen;
    ASN1_STRING *params;
   
    params = internal_encode_algor_params(key);
    if (params == NULL)
        return 0;

    buflen = i2d_gost_ec_priv_key(key, &buf);
    if (buflen <= 0) {
        ASN1_STRING_free(params);
        return 0;
    }

    if (!PKCS8_pkey_set0(p8, OBJ_nid2obj(key->type), 0,
                         V_ASN1_SEQUENCE, params, buf, buflen)) {
        ASN1_STRING_free(params);
        OPENSSL_clear_free(buf, buflen);
        return 0;
    }

    return 1;
}

PKCS8_PRIV_KEY_INFO *gost_ec_priv_encode_p8(const GOST_KEY *key)
{
    PKCS8_PRIV_KEY_INFO *p8;

    if (key == NULL || key->group == NULL || key->pkey == NULL)
        return NULL;

    if (!is_gost_pkey_nid(key->type))
        return NULL;

    p8 = PKCS8_PRIV_KEY_INFO_new();
    if (p8 == NULL)
        return NULL;

    if (!internal_priv_encode(p8, key)) {
        PKCS8_PRIV_KEY_INFO_free(p8);
        return NULL;
    }

    return p8;
}

#if 0 /* not used anywhere yet -- kept for future use */
int gost_ec_priv_encode_bio(const GOST_KEY *key, BIO *bio)
{
    PKCS8_PRIV_KEY_INFO *p8;
    int ret;

    if (bio == NULL)
        return OSSL_ERR;

    p8 = gost_ec_priv_encode_p8(key);
    if (p8 == NULL)
        return OSSL_ERR;

    ret = i2d_PKCS8_PRIV_KEY_INFO_bio(bio, p8) > 0 ? OSSL_OK : OSSL_ERR;
    PKCS8_PRIV_KEY_INFO_free(p8);
    return ret;
}
#endif

int gost_encrypt_p8_bio(BIO *out, PKCS8_PRIV_KEY_INFO *p8,
                        EVP_CIPHER *cipher, OSSL_LIB_CTX *libctx,
                        OSSL_PASSPHRASE_CALLBACK *cb, void *cbarg,
                        int pem)
{
    char pass[PEM_BUFSIZE];
    size_t passlen = 0;
    X509_SIG *enc8;
    int ret = OSSL_ERR;

    if (cb == NULL || !cb(pass, sizeof(pass), &passlen, NULL, cbarg))
        return OSSL_ERR;

    enc8 = PKCS8_encrypt_ex(-1, cipher, pass, (int)passlen,
                            NULL, 0, 0, p8, libctx, NULL);
    OPENSSL_cleanse(pass, sizeof(pass));
    if (enc8 == NULL)
        return OSSL_ERR;

    if (pem) {
        unsigned char *der = NULL;
        int derlen = i2d_X509_SIG(enc8, &der);

        if (derlen > 0
            && PEM_write_bio(out, "ENCRYPTED PRIVATE KEY", "", der, derlen))
            ret = OSSL_OK;
        OPENSSL_free(der);
    } else {
        ret = i2d_PKCS8_bio(out, enc8) > 0 ? OSSL_OK : OSSL_ERR;
    }
    X509_SIG_free(enc8);

    return ret;
}

/* --------- printing keys -------------------------------- */
static int bn_print(BIO *out, const BIGNUM *bn, int indent, int num)
{
    ASN1_INTEGER *val;
    if (bn == NULL) {
        BIO_printf(out, "<undefined>");
        return 1;
    }

    if ((val = BN_to_ASN1_INTEGER(bn, NULL)) == NULL) {
        BN_print(out, bn); /* try old format */
    } else {
        BIO_hex_string(out, indent, num,
                       ASN1_STRING_get0_data(val),
                       ASN1_STRING_get_length(val));
        ASN1_INTEGER_free(val);
    }
    return 1;
}
static int internal_print_gost_priv(BIO *out, const GOST_KEY *key)
{
    const BIGNUM *bn = (key != NULL) ? key->pkey : NULL;
    if (key != NULL && !is_gost_pkey_nid(key->type))
        bn = NULL;

    BIO_printf(out, "Private key:\n%*s", 4, "");
    bn_print(out, bn, 4, 16);
    BIO_printf(out, "\n");
    return 1;
}

static int internal_print_gost_ec_pub(BIO *out, const GOST_KEY *key)
{
    BIGNUM *X = NULL, *Y = NULL;
    BN_CTX *ctx;
    int ret = 0;

    if (key == NULL || key->group == NULL || key->pub.point == NULL)
        return 0;

    if (!is_gost_pkey_nid(key->type))
        return 0;

    if ((ctx = BN_CTX_new()) == NULL)
        return 0;

    BN_CTX_start(ctx);
    X = BN_CTX_get(ctx);
    Y = BN_CTX_get(ctx);
    if (X == NULL || Y == NULL ||
        !EC_POINT_get_affine_coordinates(key->group, key->pub.point, X, Y, ctx))
        goto err;

    BIO_printf(out, "Public key:\n");
    BIO_printf(out, " X: ");
    bn_print(out, X, 4, 16);
    BIO_puts(out, "\n");

    BIO_printf(out, " Y: ");
    bn_print(out, Y, 4, 16);
    BIO_puts(out, "\n");

    ret = 1;
err:
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return ret;
}

static int internal_print_gost_ec_param(BIO *out, const GOST_KEY *key)
{
    int param_nid;

    if (key->group == NULL)
        return 0;

    param_nid = EC_GROUP_get_curve_name(key->group);

    BIO_printf(out, "Parameter set: %s\n", OBJ_nid2ln(param_nid));
    return 1;
}

int gost_ec_param_print(const GOST_KEY *key, BIO *out, int selection)
{
    if (key == NULL || out == NULL) {
        return 0;
    }

    if (!internal_print_gost_ec_param(out, key))
        return 0;

    if (selection & KEY_CHECK_PAIR ) {
        if (!internal_print_gost_ec_pub(out, key))
            return 0;
    }

    if (selection & KEY_CHECK_PRIVATE) {
        if (!internal_print_gost_priv(out, key))
            return 0;
    }

    return 1;
}

/* ---------- Public key functions * --------------------------------------*/
static ASN1_OCTET_STRING *X509_PUBKEY_INTERNAL_get(const X509_PUBKEY_INTERNAL *pub)
{
    ASN1_OCTET_STRING *octet;
    const unsigned char *buf;
    int len;

    if (pub == NULL || pub->wrapped == NULL) {
        GOST_error(ERR_R_PASSED_NULL_PARAMETER);
        return NULL;
    }

    buf = ASN1_STRING_get0_data(pub->wrapped);
    len = ASN1_STRING_get_length(pub->wrapped);
    if (buf == NULL || len == 0) {
        GOST_error(ERR_R_PASSED_NULL_PARAMETER);
        return NULL;
    }

    octet = d2i_ASN1_OCTET_STRING(NULL, &buf, len);
    if (!octet) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        return NULL;
    }
    return octet;
}

static int internal_pub_decode_ec(GOST_KEY *key, const X509_PUBKEY_INTERNAL *pub)
{
    ASN1_OCTET_STRING *octet;
    int retval = 0;

    if (key == NULL || pub == NULL) {
        GOST_error(ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

    if (!decode_gost_algor_params(key, pub->algor)) {
        ERR_raise(ERR_LIB_EVP, EVP_R_DECODE_ERROR);
        return 0;
    }

    octet = X509_PUBKEY_INTERNAL_get(pub);
    if (!octet) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        return 0;
    }
  
    if (gost_set_raw_pub_key(key, ASN1_STRING_get0_data(octet), ASN1_STRING_get_length(octet)) == OSSL_OK) {
        retval = 1; /* success */
    } else {
        GOST_error(ERR_R_EC_LIB);
    }

    ASN1_OCTET_STRING_free(octet);
    return retval;
}

#if 0 /* not used anywhere yet -- kept for future use */
GOST_KEY *gost_ec_pub_decode(PROVIDER_CTX *provctx,
                             const unsigned char **p, int len)
{
    X509_PUBKEY_INTERNAL *pub = NULL;
    GOST_KEY *ret = NULL;
    if (provctx == NULL || p == NULL) {
        GOST_error(ERR_R_PASSED_NULL_PARAMETER);
        return NULL;
    }

    pub = d2i_X509_PUBKEY_INTERNAL(NULL, p, len);
    if (pub == NULL) {
        ERR_raise(ERR_LIB_EVP, EVP_R_DECODE_ERROR);
        return NULL;
    }
 
    ret = GOST_KEY_new(provctx, NID_undef);
    if (ret == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto err;
    }
    
    /* try to decode pubkey buffer */
    if (!internal_pub_decode_ec(ret, pub)) {
        GOST_KEY_free(ret);
        ret = NULL;
    }

err:
    X509_PUBKEY_INTERNAL_free(pub);
    return ret;
}
#endif

GOST_KEY *gost_ec_pub_decode_bio(PROVIDER_CTX *provctx, BIO *bp)
{
    X509_PUBKEY_INTERNAL *pub = NULL;
    GOST_KEY *ret = NULL;
    if (provctx == NULL || bp == NULL) {
        GOST_error(ERR_R_PASSED_NULL_PARAMETER);
        return NULL;
    }

    /*
     * Through the ASN1_ITEM, not ASN1_d2i_bio_of(): that macro has
     * ASN1_d2i_bio() call d2i_X509_PUBKEY_INTERNAL() through a pointer of
     * another type (d2i_of_void), which is undefined (clang
     * -fsanitize=function)
     */
    pub = ASN1_item_d2i_bio(ASN1_ITEM_rptr(X509_PUBKEY_INTERNAL), bp, NULL);
    if (pub == NULL) {
        ERR_raise(ERR_LIB_EVP, EVP_R_DECODE_ERROR);
        return NULL;
    }
 
    ret = GOST_KEY_new(provctx, NID_undef);
    if (ret == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto err;
    }
    
    /* try to decode pubkey buffer */
    if (!internal_pub_decode_ec(ret, pub)) {
        GOST_KEY_free(ret);
        ret = NULL;
    }

err:
    X509_PUBKEY_INTERNAL_free(pub);
    return ret;
}

int gost_pub_encode_x509(X509_PUBKEY *pub, const GOST_KEY *key)
{
    ASN1_OCTET_STRING *octet = NULL;
    ASN1_STRING *params = NULL;
    unsigned char *buf = NULL, *raw = NULL;
    size_t rawlen = 0, buflen = 0;
    int ret = 0;

    params = internal_encode_algor_params(key);
    if (!params) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        return 0;
    }

    if (gost_get_raw_pub_key(key, &raw, &rawlen) != OSSL_OK) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto err;
    }

    octet = ASN1_OCTET_STRING_new();
    if (octet == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto err;
    }

    if (0 == ASN1_STRING_set1_data(octet, raw, rawlen)) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto err;
    }

    buflen = i2d_ASN1_OCTET_STRING(octet, &buf);
    if (buflen <= 0) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto err;
    }

    ret = X509_PUBKEY_set0_param(pub, OBJ_nid2obj(key->type),
                                 V_ASN1_SEQUENCE, params,
                                 buf, (int)buflen);
    if (!ret) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto err;
    }
    /* success */
    params = NULL;
    buf = NULL;

err:
    OPENSSL_free(raw);
    OPENSSL_free(buf);
    ASN1_OCTET_STRING_free(octet);
    ASN1_STRING_free(params);
    return ret;
}

int gost_ec_pub_encode_bio(const GOST_KEY *key, BIO *bio)
{
    X509_PUBKEY *pub = NULL;
    int ret = OSSL_ERR;

    if (bio == NULL || key == NULL)
        return OSSL_ERR;

    if (key->type == NID_undef || key->group == NULL
        || key->pub.point == NULL) {
        return OSSL_ERR;
    }

    pub = X509_PUBKEY_new();
    if (pub == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        return OSSL_ERR;
    }

    if (!gost_pub_encode_x509(pub, key) ||
        !i2d_X509_PUBKEY_bio(bio, pub)) {

        GOST_error(ERR_R_INTERNAL_ERROR);
    } else {
        ret = OSSL_OK;
    }
    X509_PUBKEY_free(pub);
    return ret;
}

int gost_ec_param_encode_bio(const GOST_KEY *key, BIO *bio)
{
    int nid;
    if (bio == NULL || key == NULL || key->group == NULL)
        return OSSL_ERR;

    nid = EC_GROUP_get_curve_name(key->group);
    if (nid == NID_undef)
        return OSSL_ERR;

    /* Not ASN1_i2d_bio_of(): see gost_ec_pub_decode_bio() */
    return ASN1_item_i2d_bio(ASN1_ITEM_rptr(ASN1_OBJECT), bio, OBJ_nid2obj(nid));
}

int internal_gost_ec_param_decode(GOST_KEY *key, BIO *bio)
{
    ASN1_OBJECT *obj;
    int nid;

    obj = ASN1_item_d2i_bio(ASN1_ITEM_rptr(ASN1_OBJECT), bio, NULL);
    if (obj == NULL)
        return 0;
    nid = OBJ_obj2nid(obj);
    ASN1_OBJECT_free(obj);

    return GOST_KEY_set_group(key, nid) == OSSL_OK;
}

GOST_KEY *gost_ec_param_decode_bio(PROVIDER_CTX *provctx, BIO *bp, int nid)
{
    GOST_KEY *ret = NULL;

    if (provctx == NULL || bp == NULL) {
        GOST_error(ERR_R_PASSED_NULL_PARAMETER);
        return NULL;
    }

    if (!is_gost_pkey_nid(nid))
        return NULL;

    ret = GOST_KEY_new(provctx, nid);
    if (ret == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        return NULL;
    }

    if (!internal_gost_ec_param_decode(ret, bp)) {
        GOST_KEY_free(ret);
        return NULL;
    }

    return ret;
}

