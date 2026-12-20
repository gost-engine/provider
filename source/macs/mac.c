/*
 * Copyright (c) 2005-2006 Cryptocom LTD
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Partly based on gost_crypt.c of gost-engine
 * (https://github.com/gost-engine/engine):
 * the GOST 28147-89 MAC (imitovstavka) computation.
 */

#include <assert.h>
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <gost/errors.h>
#include <gost/crypto.h>
#include <gost/provider.h>
#include "mac_local.h"

/* Context for MAC */
typedef struct ossl_gost_imit_ctx {
    unsigned char buffer[8];
    unsigned char partial_block[8];
    gost_ctx cctx;
    const struct gost_mac_st *alg;
    unsigned int count;
    int key_meshing;
    int bytes_left;
    int key_set;
    int block_set;
    size_t mac_size;
    size_t block_size;
} gost_mac_ctx;

/* Algorithm name constants for initializing OSSL_ALGORITHM */
#define ALG_NAME_GOST_MAC \
    SN_id_Gost28147_89_MAC ":" \
    "1.2.643.2.2.22"

#define ALG_NAME_GOST_MAC_12 \
    SN_gost_mac_12

#define ALG_NAME_MAGMA_MAC \
    SN_magma_mac

#define ALG_NAME_GRASSHOPPER_MAC \
    SN_grasshopper_mac ":" \
    "grasshopper-mac"

#define ALG_NAME_MAGMA_CTR_ACPKM_MAC \
    SN_magma_ctr_acpkm_omac ":" \
    "id-tc26-cipher-gostr3412-2015-magma-ctracpkm-omac" ":" \
    "1.2.643.7.1.1.5.1.2"

#define ALG_NAME_GRASSHOPPER_CTR_ACPKM_MAC \
    SN_kuznyechik_ctr_acpkm_omac ":" \
    "id-tc26-cipher-gostr3412-2015-kuznyechik-ctracpkm-omac" ":" \
    "1.2.643.7.1.1.5.2.2"

/* -> openssl patch */
#define OSSL_MAC_PARAM_PARAMSET "paramset"

typedef struct gost_mac_st {
    int nid;
    int param_nid;
    size_t mac_size;
    size_t block_size;
    int key_meshing;
} GOST_mac;

static GOST_mac Gost28147_89_mac = {
    NID_id_Gost28147_89_MAC,
    NID_id_Gost28147_89_CryptoPro_A_ParamSet,
    4,  /* mac size */
    8,  /* block size */
    1   /* key meshing */
};

static GOST_mac Gost28147_89_12_mac = {
    NID_gost_mac_12,
    NID_id_tc26_gost_28147_param_Z,
    4,  /* mac size */
    8,  /* block size */
    1   /* key meshing */
};

/*
 * Forward declarations of all generic OSSL_DISPATCH functions, to make sure
 * they are correctly defined further down.  For the algorithm specific ones
 * MAKE_FUNCTIONS() does it for us.
 */
static OSSL_FUNC_mac_freectx_fn gost_mac_freectx;
static OSSL_FUNC_mac_dupctx_fn gost_mac_dupctx;
static OSSL_FUNC_mac_init_fn gost_mac_ctx_init;
static OSSL_FUNC_mac_gettable_params_fn gost_mac_gettable_params;
static OSSL_FUNC_mac_gettable_ctx_params_fn gost_mac_gettable_ctx_params;
static OSSL_FUNC_mac_get_ctx_params_fn gost_mac_get_ctx_params;
static OSSL_FUNC_mac_settable_ctx_params_fn gost_mac_settable_ctx_params;
static OSSL_FUNC_mac_set_ctx_params_fn gost_mac_set_ctx_params;
static OSSL_FUNC_mac_update_fn gost_mac_update;
static OSSL_FUNC_mac_final_fn gost_mac_final;

static const OSSL_PARAM *gost_mac_gettable_params(void *provctx)
{
    static const OSSL_PARAM gettable_params[] = {
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_KEYLEN, NULL),
        OSSL_PARAM_END
    };

    (void)provctx; /* mark as unused */
    return gettable_params;
}

static int gost_mac_get_params(OSSL_PARAM params[], const GOST_mac *alg)
{
    OSSL_PARAM *p;
    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate(params, OSSL_MAC_PARAM_BLOCK_SIZE);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, alg->block_size))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_MAC_PARAM_KEYLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, GOST_MAC_KEYLEN))
        return OSSL_ERR;

    return OSSL_OK;
}

#define IMPLEMENT_GET_PARAMS(name) \
static OSSL_FUNC_mac_get_params_fn name##_get_params;   \
static int name##_get_params(OSSL_PARAM *params)        \
{                                                       \
    return gost_mac_get_params(params, &name##_mac);    \
}

static const OSSL_PARAM *gost_mac_gettable_ctx_params(void *mctx, void *provctx)
{
    static const OSSL_PARAM known_gettable_ctx_params[] = {
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_SIZE, NULL),
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_KEYLEN, NULL),
        OSSL_PARAM_END
    };

    (void)mctx;     /* mark as unused */
    (void)provctx;  /* mark as unused */
    return known_gettable_ctx_params;
}

static int gost_mac_get_ctx_params(void *vmctx, OSSL_PARAM params[])
{
    gost_mac_ctx *ctx = (gost_mac_ctx *)vmctx;
    OSSL_PARAM *p;

    if (ctx == NULL || ctx->alg == NULL)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate(params, OSSL_MAC_PARAM_SIZE);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->mac_size))
        return OSSL_ERR;

    return gost_mac_get_params(params, ctx->alg);
}

static const OSSL_PARAM *gost_mac_settable_ctx_params(void *mctx, void *provctx)
{
    static const OSSL_PARAM settable_ctx_params[] = {
        OSSL_PARAM_octet_string(OSSL_MAC_PARAM_KEY, NULL, 0),
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_SIZE, NULL),
        OSSL_PARAM_utf8_string(OSSL_MAC_PARAM_PARAMSET, NULL, 0),
        OSSL_PARAM_END
    };

    (void)mctx;     /* mark as unused */
    (void)provctx;  /* mark as unused */
    return settable_ctx_params;
}

static int gost_mac_set_key(gost_mac_ctx *ctx, const void *key, size_t keylen)
{
    if (ctx == NULL || key == NULL)
        return OSSL_ERR;

    if (keylen != GOST_MAC_KEYLEN)
        return OSSL_ERR;

    if (!gost_key(&ctx->cctx, key)) {
        GOST_error(GOST_R_RNG_ERROR);
        return OSSL_ERR;
    }
    ctx->key_set = 1;

    return OSSL_OK;
}

static int gost_mac_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    gost_mac_ctx *ctx = (gost_mac_ctx *)vctx;
    const OSSL_PARAM *p;

    if (ctx == NULL)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate_const(params, OSSL_MAC_PARAM_PARAMSET);
    if (p != NULL) {
        const struct gost_cipher_info *param;
        const char *txt = NULL;

        if (!OSSL_PARAM_get_utf8_string_ptr(p, &txt))
            return OSSL_ERR;

        param = get_encryption_params_by_nid(OBJ_txt2nid(txt));
        if (param == NULL) {
            GOST_error(GOST_R_INVALID_MAC_PARAMS);
            return OSSL_ERR;
        }
        gost_init(&ctx->cctx, param->sblock);
        ctx->block_set = 1;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_MAC_PARAM_KEY);
    if (p != NULL) {
        const void *key;
        size_t keylen;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &key, &keylen))
            return OSSL_ERR;

        if (gost_mac_set_key(ctx, key, keylen) != OSSL_OK)
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_MAC_PARAM_SIZE);
    if (p != NULL) {
        size_t len;
        if (!OSSL_PARAM_get_size_t(p, &len)) {
            GOST_error(GOST_R_INVALID_MAC_SIZE);
            return OSSL_ERR;
        }

        if (len < 1 || len > 8) {
            GOST_error(GOST_R_INVALID_MAC_SIZE);
            return OSSL_ERR;
        }
        ctx->mac_size = len;
    }

    return OSSL_OK;
}

static inline void gost_mac_reset(gost_mac_ctx *ctx)
{
    memset(ctx->buffer, 0, sizeof(ctx->buffer));
    memset(ctx->partial_block, 0, sizeof(ctx->partial_block));
    ctx->count = 0;
    ctx->bytes_left = 0;
}

static int gost_mac_ctx_init(void *vmctx,
                             const unsigned char *key,
                             size_t keylen,
                             const OSSL_PARAM params[])
{
    gost_mac_ctx *ctx = (gost_mac_ctx *)vmctx;
    if (ctx == NULL || ctx->alg == NULL)
        return OSSL_ERR;

    gost_mac_reset(ctx);

    /* Apply any parameters passed during initialization */
    if (gost_mac_set_ctx_params(ctx, params) != OSSL_OK)
        return OSSL_ERR;
    
    if (!ctx->block_set) {
        /* If no parameters were passed, 
         * need to initialize the context with default values
         */
        const struct gost_cipher_info *param;
        param = get_encryption_params_by_nid(ctx->alg->param_nid);
        if (param == NULL) {
            GOST_error(GOST_R_INVALID_MAC_PARAMS);
            return OSSL_ERR;
        }
        gost_init(&ctx->cctx, param->sblock);
        ctx->block_set = 1;
    }

    if (key != NULL && gost_mac_set_key(ctx, key, keylen) != OSSL_OK)
        return OSSL_ERR;

    if (!ctx->key_set) {
        GOST_error(GOST_R_MAC_KEY_NOT_SET);
        return OSSL_ERR;
    }

    return OSSL_OK;
}

static inline void gost_mac_ctx_set(gost_mac_ctx *ctx, const GOST_mac *alg)
{
    ctx->alg = alg;
    ctx->mac_size = alg->mac_size;
    ctx->block_size = alg->block_size;
    ctx->key_meshing = alg->key_meshing;
}

#define IMPLEMENT_NEWCTX_FUNC(name) \
static OSSL_FUNC_mac_newctx_fn name##_mac_newctx;     \
static void *name##_mac_newctx(void *provctx)         \
{                                                     \
    (void)provctx; /* mark as unused */               \
    gost_mac_ctx *ctx = OPENSSL_zalloc(sizeof(*ctx)); \
    if (ctx == NULL)                                  \
        return NULL;                                  \
    gost_mac_ctx_set(ctx, &name##_mac);               \
    return ctx;                                       \
}

static void gost_mac_freectx(void *mctx)
{
    gost_mac_ctx *ctx = (gost_mac_ctx *)mctx;
    OPENSSL_clear_free(ctx, sizeof(*ctx));
}

static void *gost_mac_dupctx(void *mctx)
{
    gost_mac_ctx *ctx = (gost_mac_ctx *)mctx;
    gost_mac_ctx *ret;
    if (ctx == NULL)
        return NULL;

    ret = OPENSSL_malloc(sizeof(*ret));
    if (ret == NULL)
        return NULL;

    *ret = *ctx;
    gost_ctx_forget_masks(&ret->cctx);
    return ret;
}

static void gost_mac_block_mesh(gost_mac_ctx *ctx,
                                const unsigned char *data)
{
    /*
     * We are using NULL for iv because CryptoPro doesn't interpret
     * internal state of MAC algorithm as iv during keymeshing (but does
     * initialize internal state from iv in key transport
     */
    assert(ctx->count % 8 == 0 && ctx->count <= 1024);
    if (ctx->key_meshing && ctx->count == 1024)
        cryptopro_key_meshing(&ctx->cctx, NULL);

    mac_block(&(ctx->cctx), ctx->buffer, data);
    ctx->count = ctx->count % 1024 + 8;
}

static int gost_mac_update(void *vmctx, const unsigned char *data, size_t datalen)
{
    gost_mac_ctx *ctx = (gost_mac_ctx *)vmctx;
    size_t bytes = datalen;

    if (ctx == NULL || data == NULL)
        return OSSL_ERR;

    if (!ctx->key_set) {
        GOST_error(GOST_R_MAC_KEY_NOT_SET);
        return OSSL_ERR;
    }

    if (ctx->bytes_left) {
        int i;
        for (i = ctx->bytes_left; i < 8 && bytes > 0; bytes--, i++, data++)
            ctx->partial_block[i] = *data;

        if (i == 8) {
            gost_mac_block_mesh(ctx, ctx->partial_block);
            ctx->bytes_left = 0;
        } else {
            ctx->bytes_left = i;
            return OSSL_OK;
        }
    }

    while (bytes > 8) {
        gost_mac_block_mesh(ctx, data);
        data += 8;
        bytes -= 8;
    }

    if (bytes > 0)
        memcpy(ctx->partial_block, data, bytes);

    ctx->bytes_left = (int)bytes;
    return OSSL_OK;
}

static int gost_mac_final(void *vmctx,
                          unsigned char *out, size_t *outlen,
                          size_t outsize)
{
    gost_mac_ctx *ctx = (gost_mac_ctx *)vmctx;
    if (ctx == NULL)
        return OSSL_ERR;

    if (out == NULL) {
        if (outlen != NULL)
            *outlen = ctx->mac_size;
        return OSSL_OK;
    }

    if (!ctx->key_set) {
        GOST_error(GOST_R_MAC_KEY_NOT_SET);
        return OSSL_ERR;
    }

    /* imit size check */
    if (outsize < ctx->mac_size)
        return OSSL_ERR;

    if (ctx->count == 0 && ctx->bytes_left) {
        unsigned char block[8];
        memset(block, 0, sizeof(block));
        if (gost_mac_update(ctx, block, sizeof(block)) != OSSL_OK)
            return OSSL_ERR;
    }

    if (ctx->bytes_left) {
        int i;
        for (i = ctx->bytes_left; i < 8; i++)
            ctx->partial_block[i] = 0;
        gost_mac_block_mesh(ctx, ctx->partial_block);
        ctx->bytes_left = 0;
    }

    get_mac(ctx->buffer, (int)(ctx->mac_size << 3), out);
    if (outlen != NULL)
        *outlen = ctx->mac_size;

    return OSSL_OK;
}

typedef void (*fptr_t)(void);
#define IMPLEMENT_GOST_MAC_FUNCTIONS(name)                          \
    IMPLEMENT_NEWCTX_FUNC(name)                                     \
    IMPLEMENT_GET_PARAMS(name)                                      \
    static const OSSL_DISPATCH name##_mac_functions[] = {           \
        { OSSL_FUNC_MAC_NEWCTX, (fptr_t)name##_mac_newctx },        \
        { OSSL_FUNC_MAC_DUPCTX, (fptr_t)gost_mac_dupctx },          \
        { OSSL_FUNC_MAC_FREECTX, (fptr_t)gost_mac_freectx },        \
        { OSSL_FUNC_MAC_INIT, (fptr_t)gost_mac_ctx_init },          \
        { OSSL_FUNC_MAC_UPDATE, (fptr_t)gost_mac_update },          \
        { OSSL_FUNC_MAC_FINAL, (fptr_t)gost_mac_final },            \
        { OSSL_FUNC_MAC_GET_PARAMS, (fptr_t)name##_get_params },    \
        { OSSL_FUNC_MAC_GET_CTX_PARAMS, (fptr_t)gost_mac_get_ctx_params },  \
        { OSSL_FUNC_MAC_SET_CTX_PARAMS, (fptr_t)gost_mac_set_ctx_params },  \
        { OSSL_FUNC_MAC_GETTABLE_PARAMS, (fptr_t)gost_mac_gettable_params },\
        { OSSL_FUNC_MAC_GETTABLE_CTX_PARAMS, (fptr_t)gost_mac_gettable_ctx_params }, \
        { OSSL_FUNC_MAC_SETTABLE_CTX_PARAMS, (fptr_t)gost_mac_settable_ctx_params }, \
        OSSL_DISPATCH_END                                           \
    }

IMPLEMENT_GOST_MAC_FUNCTIONS(Gost28147_89);
IMPLEMENT_GOST_MAC_FUNCTIONS(Gost28147_89_12);

extern const OSSL_DISPATCH magma_mac_functions[];
extern const OSSL_DISPATCH grasshopper_mac_functions[];
extern const OSSL_DISPATCH magma_ctracpkm_mac_functions[];
extern const OSSL_DISPATCH grasshopper_ctracpkm_mac_functions[];

const OSSL_ALGORITHM GOST_prov_macs[] = {
    { ALG_NAME_GOST_MAC, PROPERTY_DEFINITION,
      Gost28147_89_mac_functions,
      "GOST 28147-89 MAC" },
    { ALG_NAME_GOST_MAC_12, PROPERTY_DEFINITION,
      Gost28147_89_12_mac_functions,
      "GOST 28147-89 MAC with 2012 params" },
    { ALG_NAME_MAGMA_MAC, PROPERTY_DEFINITION, magma_mac_functions,
      "GOST R 34.13-2015 Magma MAC" },
    { ALG_NAME_GRASSHOPPER_MAC, PROPERTY_DEFINITION,
      grasshopper_mac_functions,
      "GOST R 34.13-2015 Grasshopper MAC" },
    { ALG_NAME_MAGMA_CTR_ACPKM_MAC, PROPERTY_DEFINITION,
      magma_ctracpkm_mac_functions, "GOST R 34.13-2015 Magma MAC ACPKM" },
    { ALG_NAME_GRASSHOPPER_CTR_ACPKM_MAC, PROPERTY_DEFINITION,
      grasshopper_ctracpkm_mac_functions,
      "GOST R 34.13-2015 Grasshopper MAC ACPKM" },
    { NULL, NULL, NULL, NULL }
};
