/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/x509.h>
#include <gost/ec.h>
#include <gost/errors.h>
#include <gost/provider.h>

# define param_ctrl_string "paramset"

/* Algorithm name constants for initializing OSSL_ALGORITHM */
#define ALG_NAME_GOST2001      \
    SN_id_GostR3410_2001 ":"   \
    LN_id_GostR3410_2001 ":"   \
    OID_id_GostR3410_2001

#define ALG_NAME_GOST2001DH    \
    SN_id_GostR3410_2001DH ":" \
    LN_id_GostR3410_2001DH ":" \
    OID_id_GostR3410_2001DH

#define ALG_NAME_GOST2012_256  \
    SN_id_GostR3410_2012_256 ":" \
    LN_id_GostR3410_2012_256 ":" \
    OID_id_GostR3410_2012_256

#define ALG_NAME_GOST2012_512  \
    SN_id_GostR3410_2012_512 ":" \
    LN_id_GostR3410_2012_512 ":" \
    OID_id_GostR3410_2012_512


#define PARAMSET_NID "paramset_nid"

/*
 * The name of the only signature scheme of TLS 1.3 that the key may be used
 * with. It is added by the patches to OpenSSL, libssl checks it if it signs.
 */
#ifndef OSSL_PKEY_PARAM_TLS_SIGALG
# define OSSL_PKEY_PARAM_TLS_SIGALG "tls-sigalg"
#endif

/*
 * Forward declarations of all generic OSSL_DISPATCH functions, to make sure
 * they are correctly defined further down.  For the algorithm specific ones
 * MAKE_FUNCTIONS() does it for us.
 */
static OSSL_FUNC_keymgmt_query_operation_name_fn gost2001_operation_name;
static OSSL_FUNC_keymgmt_query_operation_name_fn gost2001dh_operation_name;
static OSSL_FUNC_keymgmt_query_operation_name_fn gost2012_256_operation_name;
static OSSL_FUNC_keymgmt_query_operation_name_fn gost2012_512_operation_name;
static OSSL_FUNC_keymgmt_free_fn keymgmt_free;
static OSSL_FUNC_keymgmt_has_fn keymgmt_has;
static OSSL_FUNC_keymgmt_gen_cleanup_fn keymgmt_gen_cleanup;
static OSSL_FUNC_keymgmt_gen_fn keymgmt_gen;
static OSSL_FUNC_keymgmt_settable_params_fn keymgmt_settable_params;
static OSSL_FUNC_keymgmt_set_params_fn keymgmt_set_params;
static OSSL_FUNC_keymgmt_gen_settable_params_fn keymgmt_gen_settable_params;
static OSSL_FUNC_keymgmt_gen_set_params_fn keymgmt_gen_set_params;
static OSSL_FUNC_keymgmt_gettable_params_fn keymgmt_gettable_params;
static OSSL_FUNC_keymgmt_get_params_fn keymgmt_get_params;
static OSSL_FUNC_keymgmt_gen_gettable_params_fn keymgmt_gen_gettable_params;
static OSSL_FUNC_keymgmt_gen_get_params_fn keymgmt_gen_get_params;
static OSSL_FUNC_keymgmt_load_fn keymgmt_load;
static OSSL_FUNC_keymgmt_dup_fn keymgmt_dup;
static OSSL_FUNC_keymgmt_match_fn keymgmt_match;
static OSSL_FUNC_keymgmt_validate_fn keymgmt_validate;
static OSSL_FUNC_keymgmt_gen_set_template_fn keymgmt_gen_set_template;

static const char *gost2012_256_operation_name(int operation_id)
{
    switch (operation_id) {
    case OSSL_OP_SIGNATURE:
        return SN_id_GostR3410_2012_256;
    case OSSL_OP_KEYEXCH:
        return "ECDHE";
    default:
        return NULL;
    }
}

static const char *gost2012_512_operation_name(int operation_id)
{
    switch (operation_id) {
    case OSSL_OP_SIGNATURE:
        return SN_id_GostR3410_2012_512;
    case OSSL_OP_KEYEXCH:
        return "ECDHE";
    default:
        return NULL;
    }
}

static const char *gost2001_operation_name(int operation_id)
{
    if (operation_id == OSSL_OP_SIGNATURE)
        return SN_id_GostR3410_2001;
    if (operation_id == OSSL_OP_KEYEXCH)
        return "ECDHE";
    return NULL;
}

static const char *gost2001dh_operation_name(int operation_id)
{
    if (operation_id == OSSL_OP_SIGNATURE)
        return SN_id_GostR3410_2001;
    if (operation_id == OSSL_OP_KEYEXCH)
        return "ECDHE";
    return NULL;
}

static void keymgmt_free(void *keydata)
{
    GOST_KEY_free((GOST_KEY *)keydata);
}

static int keymgmt_has(const void *keydata, int selection)
{
    const GOST_KEY *key = (const GOST_KEY *)keydata;

    if (key == NULL)
        return OSSL_ERR;

    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY)
        && GOST_KEY_get_public(key) == NULL)
        return OSSL_ERR;

    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) 
        && GOST_KEY_get_private(key) == NULL)
        return OSSL_ERR;

    if ((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS)
        && GOST_KEY_get_group(key) == NULL)
        return OSSL_ERR;

    return OSSL_OK;
}

static void keymgmt_gen_cleanup(void *genctx)
{
    GOST_GEN_CTX_free((GOST_GEN_CTX *)genctx);
}

static void *keymgmt_gen_init(void *provctx, int selection, const OSSL_PARAM params[], int type)
{
    GOST_GEN_CTX *gctx;

    if ((selection & OSSL_KEYMGMT_SELECT_ALL) == 0 ||
        (selection & OSSL_KEYMGMT_SELECT_KEYPAIR)
            == OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        return NULL;
    }

    gctx = GOST_GEN_CTX_new(provctx, type,
                            selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY);
    if (gctx == NULL)
        return NULL;

    if (params && !keymgmt_gen_set_params(gctx, params)) {
        GOST_GEN_CTX_free(gctx);
        return NULL;
    }

    return gctx;
}

static void *keymgmt_gen(void *genctx, OSSL_CALLBACK *cb, void *cbarg)
{
    GOST_GEN_CTX *gctx = (GOST_GEN_CTX *)genctx;
    GOST_KEY *key = NULL;
    (void)cb; /* mark as unused */
    (void)cbarg; /* mark as unused */
    
    if (gctx == NULL)
        return NULL;

    key = GOST_GEN_CTX_generate(gctx);
    if (key == NULL) {
        return NULL;
    }
    return key;
}

static const OSSL_PARAM *keymgmt_settable_params(void *provctx)
{
    (void)provctx; /* mark as unused */
  
    /* TODO: add group parameters: OSSL_PKEY_PARAM_EC_A ...  */
    static const OSSL_PARAM settable_params[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
        OSSL_PARAM_END
    };
    return settable_params;
}

static int keymgmt_set_params(void *keydata, const OSSL_PARAM params[])
{
    const OSSL_PARAM *p;
    GOST_KEY *key = (GOST_KEY *)keydata;

    if (key == NULL)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
    if (p != NULL) {
        const unsigned char *buf = NULL;
        size_t buflen = 0;

        if (!OSSL_PARAM_get_octet_string_ptr(p, (const void **)&buf, &buflen))
            return OSSL_ERR;

        return gost_set_raw_pub_key(key, buf, buflen);
    }

    return OSSL_OK;
}

static const OSSL_PARAM *keymgmt_gen_settable_params(void *genctx, void *provctx)
{
    (void)genctx; /* mark as unused */
    (void)provctx; /* mark as unused */
    static const OSSL_PARAM settable_params[] = {
        OSSL_PARAM_utf8_string(param_ctrl_string, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
        OSSL_PARAM_END
    };

    return settable_params;
}

static int keymgmt_gen_set_params(void *p0, const OSSL_PARAM params[])
{
    GOST_GEN_CTX *gctx = (GOST_GEN_CTX *)p0;
    const OSSL_PARAM *p;

    if (gctx == NULL)
        return OSSL_ERR;
    
    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate_const(params, param_ctrl_string);
    if (p != NULL) {
        const char *paramset = NULL;
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &paramset))
            return OSSL_ERR;

        if (GOST_GEN_CTX_set_paramset_str(gctx, paramset) != OSSL_OK)
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_GROUP_NAME);
    if (p != NULL) {
        const char *paramset = NULL;
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &paramset))
            return OSSL_ERR;

        if (GOST_GEN_CTX_set_paramset_str(gctx, paramset) != OSSL_OK)
            return OSSL_ERR;
    }

    return OSSL_OK;
}

static const OSSL_PARAM *keymgmt_gettable_params(void *provctx)
{
    (void)provctx; /* mark as unused */
    static const OSSL_PARAM gettable_params[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_CMS_SIGNATURE_ALGORITHM_ID, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_TLS_SIGALG, NULL, 0),
        OSSL_PARAM_END
    };
    return gettable_params;
}

/*
 * signatureAlgorithm of a CMS/PKCS#7 SignerInfo: the public key algorithm
 * identifier with NULL parameters (TK26CMS section 5, examples B.3/B.4),
 * not the signwithdigest one used in certificates (signature.c).
 */
static int keymgmt_get_cms_signature_algorithm_id(const GOST_KEY *key,
                                                  OSSL_PARAM *p)
{
    X509_ALGOR *algor;
    unsigned char *der = NULL;
    int derlen, ret = 0;

    if ((algor = X509_ALGOR_new()) == NULL)
        return 0;
    if (X509_ALGOR_set0(algor, OBJ_nid2obj(key->type), V_ASN1_NULL, NULL)
        && (derlen = i2d_X509_ALGOR(algor, &der)) > 0)
        ret = OSSL_PARAM_set_octet_string(p, der, derlen);
    OPENSSL_free(der);
    X509_ALGOR_free(algor);
    return ret;
}

/*
 * RFC 9367, 5.2: each signature scheme has its curve. The curves of RFC 4357
 * have several identifiers. The name is empty for a curve without a scheme.
 * The parameter is not set for the keys of GOST R 34.10-2001.
 */
static int get_tls_sigalg(const GOST_KEY *key, OSSL_PARAM *p)
{
    const char *name;

    if ((key->type != NID_id_GostR3410_2012_256
         && key->type != NID_id_GostR3410_2012_512)
        || GOST_KEY_get_group(key) == NULL)
        return 1;

    switch (EC_GROUP_get_curve_name(GOST_KEY_get_group(key))) {
    case NID_id_tc26_gost_3410_2012_256_paramSetA:
        name = "gostr34102012_256a";
        break;

    case NID_id_tc26_gost_3410_2012_256_paramSetB:
    case NID_id_GostR3410_2001_CryptoPro_A_ParamSet:
    case NID_id_GostR3410_2001_CryptoPro_XchA_ParamSet:
        name = "gostr34102012_256b";
        break;

    case NID_id_tc26_gost_3410_2012_256_paramSetC:
    case NID_id_GostR3410_2001_CryptoPro_B_ParamSet:
        name = "gostr34102012_256c";
        break;

    case NID_id_tc26_gost_3410_2012_256_paramSetD:
    case NID_id_GostR3410_2001_CryptoPro_C_ParamSet:
    case NID_id_GostR3410_2001_CryptoPro_XchB_ParamSet:
        name = "gostr34102012_256d";
        break;

    case NID_id_tc26_gost_3410_2012_512_paramSetA:
        name = "gostr34102012_512a";
        break;

    case NID_id_tc26_gost_3410_2012_512_paramSetB:
        name = "gostr34102012_512b";
        break;

    case NID_id_tc26_gost_3410_2012_512_paramSetC:
        name = "gostr34102012_512c";
        break;

    default:
        name = "";
        break;
    }

    return OSSL_PARAM_set_utf8_string(p, name);
}

static int keymgmt_get_params(void *keydata, OSSL_PARAM params[])
{
    GOST_KEY *key = (GOST_KEY *)keydata;
    OSSL_PARAM *p;
    
    if (key == NULL)
        return OSSL_ERR;
    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
    if (p != NULL) {
        unsigned char *buf = NULL;
        size_t len = 0;
        int ret = OSSL_ERR;

        if (gost_get_raw_pub_key(key, &buf, &len) == OSSL_OK &&
            OSSL_PARAM_set_octet_string(p, buf, len)) {
            ret = OSSL_OK;
        }
        OPENSSL_free(buf);
        if (ret != OSSL_OK)
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE);
    if (p != NULL) {
        int exch_size = GOST_KEY_keyexch_size(key),
            sign_size = GOST_KEY_signature_size(key),
            max_size = exch_size > sign_size ? exch_size : sign_size;

        if (exch_size == 0 || sign_size == 0 || 
            !OSSL_PARAM_set_int(p, max_size))
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS);
    if (p != NULL) {
        int bits = GOST_KEY_get_bits(key);
        if (bits == 0 || !OSSL_PARAM_set_int(p, bits))
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS);
    if (p != NULL) {
        int bits = GOST_KEY_get_bits(key);
        if (bits == 0 || !OSSL_PARAM_set_int(p, bits >> 1))
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_GROUP_NAME);
    if (p != NULL) {
        int nid = EC_GROUP_get_curve_name(GOST_KEY_get_group(key));
        const char *name = (nid != NID_undef) ? OBJ_nid2sn(nid) : NULL;
        if (name == NULL || !OSSL_PARAM_set_utf8_string(p, name))
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MANDATORY_DIGEST);
    if (p != NULL) {
        const char *digest = GOST_KEY_get_digest_name(key);
        if (digest == NULL || !OSSL_PARAM_set_utf8_string(p, digest))
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_CMS_SIGNATURE_ALGORITHM_ID);
    if (p != NULL && !keymgmt_get_cms_signature_algorithm_id(key, p))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_TLS_SIGALG);
    if (p != NULL && !get_tls_sigalg(key, p))
        return OSSL_ERR;

    return OSSL_OK;
}

static int keymgmt_gen_get_params(void *genctx, OSSL_PARAM params[])
{
    GOST_GEN_CTX *ctx = (GOST_GEN_CTX *)genctx;
    OSSL_PARAM *p;
    int nid;

    if (ctx == NULL || params == NULL)
        return OSSL_ERR;

    if ((nid = GOST_GEN_CTX_get_paramset(ctx)) == NID_undef)
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, PARAMSET_NID);
    if (p != NULL && !OSSL_PARAM_set_int(p, nid))
        return OSSL_ERR;

    return OSSL_OK;
}

static const OSSL_PARAM *keymgmt_gen_gettable_params(void *provctx, void *unused)
{
    static const OSSL_PARAM gettable_params[] = {
        OSSL_PARAM_int(PARAMSET_NID, NULL),
        OSSL_PARAM_END
    };
    (void)provctx; /* mark as unused */
    (void)unused; /* mark as unused */
    return gettable_params;
}

static void *keymgmt_load(const void *reference, size_t size)
{
    return GOST_KEY_load(reference, size);
}

static void *keymgmt_dup(const void *key, int selection)
{
    return GOST_KEY_dupex((const GOST_KEY *)key, selection);
}

static int keymgmt_match(const void *keydata1, const void *keydata2, int selection)
{
    return GOST_KEY_match((const GOST_KEY *)keydata1,
                          (const GOST_KEY *)keydata2,
                          selection);
}

static int keymgmt_validate(const void *keydata, int selection, int checktype)
{
    return GOST_KEY_validate((const GOST_KEY *)keydata, selection, checktype);
}

static int keymgmt_gen_set_template(void *ctx, void *tmpl)
{
    return GOST_GEN_CTX_set_template((GOST_GEN_CTX *)ctx, (GOST_KEY *)tmpl);
}

typedef void (*fptr_t)(void);
#define IMPLEMENT_KEYMGMT_FUNCTIONS(alg, nid, operation_name_fn)                               \
    static OSSL_FUNC_keymgmt_gen_init_fn alg##_gen_init;                                       \
    static void *alg##_gen_init(void *provctx, int selection, const OSSL_PARAM params[])       \
    {                                                                                          \
        return keymgmt_gen_init(provctx, selection, params, nid);                              \
    }                                                                                          \
    static OSSL_FUNC_keymgmt_new_fn alg##_new;                                                 \
    static void *alg##_new(void *provctx)                                                      \
    {                                                                                          \
        return GOST_KEY_new(provctx, nid);                                                     \
    }                                                                                          \
    static const OSSL_DISPATCH alg##_keymgmt_functions[] = {                                   \
        { OSSL_FUNC_KEYMGMT_NEW, (fptr_t)alg##_new},                                           \
        { OSSL_FUNC_KEYMGMT_FREE, (fptr_t)keymgmt_free },                                      \
        { OSSL_FUNC_KEYMGMT_HAS, (fptr_t)keymgmt_has },                                        \
        { OSSL_FUNC_KEYMGMT_GEN_INIT, (fptr_t)alg##_gen_init },                                \
        { OSSL_FUNC_KEYMGMT_GEN, (fptr_t)keymgmt_gen },                                        \
        { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (fptr_t)keymgmt_gen_cleanup },                        \
        { OSSL_FUNC_KEYMGMT_GEN_SET_TEMPLATE, (fptr_t)keymgmt_gen_set_template},               \
        { OSSL_FUNC_KEYMGMT_SET_PARAMS, (fptr_t)keymgmt_set_params },                          \
        { OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS, (fptr_t)keymgmt_settable_params },                \
        { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (fptr_t)keymgmt_gen_set_params },                  \
        { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (fptr_t)keymgmt_gen_settable_params },        \
        { OSSL_FUNC_KEYMGMT_GET_PARAMS, (fptr_t)keymgmt_get_params},                           \
        { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (fptr_t)keymgmt_gettable_params},                 \
        { OSSL_FUNC_KEYMGMT_GEN_GET_PARAMS, (fptr_t)keymgmt_gen_get_params},                   \
        { OSSL_FUNC_KEYMGMT_GEN_GETTABLE_PARAMS, (fptr_t)keymgmt_gen_gettable_params},         \
        { OSSL_FUNC_KEYMGMT_LOAD, (fptr_t)keymgmt_load},                                       \
        { OSSL_FUNC_KEYMGMT_MATCH, (fptr_t)keymgmt_match},                                     \
        { OSSL_FUNC_KEYMGMT_VALIDATE, (fptr_t)keymgmt_validate},                               \
        { OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME, (fptr_t)operation_name_fn},                  \
        { OSSL_FUNC_KEYMGMT_DUP, (fptr_t)keymgmt_dup},                                         \
        OSSL_DISPATCH_END                                                                      \
    };

/* 
    Note: keymgmt_import and keymgmt_export functions are not implemented,
    as they are not required for the basic functionality of the provider.
    If needed, they can be implemented in the future.
        { OSSL_FUNC_KEYMGMT_IMPORT, (fptr_t)keymgmt_import},
        { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (fptr_t)keymgmt_import_types},
        { OSSL_FUNC_KEYMGMT_EXPORT, (fptr_t)keymgmt_export},
        { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (fptr_t)keymgmt_export_types},
*/

IMPLEMENT_KEYMGMT_FUNCTIONS(gost2001dh, NID_id_GostR3410_2001DH,
                            gost2001dh_operation_name);
IMPLEMENT_KEYMGMT_FUNCTIONS(gost2001, NID_id_GostR3410_2001,
                            gost2001_operation_name);
IMPLEMENT_KEYMGMT_FUNCTIONS(gost2012_256, NID_id_GostR3410_2012_256,
                            gost2012_256_operation_name);
IMPLEMENT_KEYMGMT_FUNCTIONS(gost2012_512, NID_id_GostR3410_2012_512,
                            gost2012_512_operation_name);

/* The OSSL_ALGORITHM for the provider's operation query function */
const OSSL_ALGORITHM GOST_prov_keymgmt[] = {
    {
        ALG_NAME_GOST2001, PROPERTY_DEFINITION, gost2001_keymgmt_functions,
        "GOST R 34.10-2001 with ECDSA keymgmt"
    },
    { 
        ALG_NAME_GOST2001DH, PROPERTY_DEFINITION, gost2001dh_keymgmt_functions,
        "GOST R 34.10-2001 with Diffie-Hellman keymgmt"
    },
    {
        ALG_NAME_GOST2012_256, PROPERTY_DEFINITION, gost2012_256_keymgmt_functions,
        "GOST R 34.10-2012 with 256 bit keymgmt"
    },
    { 
        ALG_NAME_GOST2012_512, PROPERTY_DEFINITION, gost2012_512_keymgmt_functions,
        "GOST R 34.10-2012 with 512 bit keymgmt"
    },
    {
        SN_gost_mac_12, PROPERTY_DEFINITION,
        gost28147_89_12_mac_legacy_keymgmt_functions,
        "GOST 28147-89 MAC (TC26 param Z) key, MAC-as-signature form"
    },
    {
        SN_magma_mac, PROPERTY_DEFINITION,
        magma_mac_legacy_keymgmt_functions,
        "Magma OMAC key, MAC-as-signature form (TLS 1.2 CTR_OMAC)"
    },
    {
        SN_kuznyechik_mac, PROPERTY_DEFINITION,
        grasshopper_mac_legacy_keymgmt_functions,
        "Kuznyechik OMAC key, MAC-as-signature form (TLS 1.2 CTR_OMAC)"
    },
#ifdef GOST_LEGACY_TLS
    {
        SN_id_Gost28147_89_MAC, PROPERTY_DEFINITION,
        gost28147_89_mac_legacy_keymgmt_functions,
        "GOST 28147-89 MAC (CryptoPro-A) key, MAC-as-signature form (legacy TLS)"
    },
#endif
    { NULL, NULL, NULL, NULL }
};