/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>
#include <openssl/evp.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/objects.h>
#include <openssl/opensslv.h>
#include <openssl/params.h>
#include <openssl/pkcs12.h>
#include <gost/errors.h>
#include <gost/cryptopro.h>
#include <gost/ec.h>
#include <gost/lsan.h>
#include <gost/provider.h>
#include <gost/tls.h>

#ifndef GOST_PROVIDER_VERSION_STR
#error "GOST_PROVIDER_VERSION_STR is not defined (set by CMakeLists.txt)"
#endif
#ifndef OPENSSL_GOST_PATCH
#error "OpenSSL is not patched for gost-provider (see patches/README.md)"
#endif
/* "buildinfo": the OpenSSL the provider was compiled against */
#define GOST_PROVIDER_BUILDINFO \
    "OpenSSL " OPENSSL_FULL_VERSION_STR " with the gost-provider patch"

extern const OSSL_ALGORITHM GOST_prov_decoder[];
extern const OSSL_ALGORITHM GOST_prov_encoder[];
extern const OSSL_ALGORITHM GOST_prov_digests[];
extern const OSSL_ALGORITHM GOST_prov_cipher[];
extern const OSSL_ALGORITHM GOST_prov_kdf[];
extern const OSSL_ALGORITHM GOST_prov_macs[];
extern const OSSL_ALGORITHM GOST_prov_keymgmt[];
extern const OSSL_ALGORITHM GOST_prov_keyexch[];
extern const OSSL_ALGORITHM GOST_prov_signature[];
extern const OSSL_ALGORITHM GOST_prov_asym_cipher[];
extern const OSSL_ALGORITHM GOST_prov_kem[];

const char PROPERTY_DEFINITION[] = "provider=" PROVIDER_NAME;

/* Core function to get parameters */
static OSSL_FUNC_core_get_params_fn *c_get_params = NULL;

static void gost_provider_ctx_free(void *provctx)
{
    PROVIDER_CTX *ctx = (PROVIDER_CTX *)provctx;

    if (ctx != NULL) {
        int i;

        /* free params */
        for (i = 0; i < GOST_PARAM_MAX; i++)
            OPENSSL_free(ctx->params[i]);
        GOST_GROUPS_cleanup(ctx->groups);
        OSSL_LIB_CTX_free(ctx->libctx);
        /*
         * The core frees its handle after teardown: stop reporting errors
         * through it (see source/errors.c)
         */
        GOST_err_detach(ctx->handle);
        OPENSSL_clear_free(ctx, sizeof(*ctx));
    }
}

static void gost_teardown(void *provctx)
{
    gost_provider_ctx_free(provctx);
    GOST_LEAK_CHECK();
}

/* Parameters we provide to the core */
static const OSSL_PARAM gost_param_types[] = {
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_NAME, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_VERSION, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_BUILDINFO, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_STATUS, OSSL_PARAM_INTEGER, NULL, 0),
    OSSL_PARAM_END,
};

static const OSSL_PARAM *gost_gettable_params(void *provctx)
{
    (void)provctx;
    return gost_param_types;
}

static int gost_get_params(void *provctx, OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    (void)provctx;

    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, "GOST Provider"))
        return OSSL_ERR;
    /* the provider's own version (project() in CMakeLists.txt) */
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, GOST_PROVIDER_VERSION_STR))
        return OSSL_ERR;
    /* the OpenSSL (patched) the provider was compiled against */
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_BUILDINFO);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, GOST_PROVIDER_BUILDINFO))
        return OSSL_ERR;
    /* always 1 */
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS);
    if (p != NULL && !OSSL_PARAM_set_int(p, 1))
        return OSSL_ERR;
    return OSSL_OK;
}

/* Query operation */
static const OSSL_ALGORITHM *gost_query(void *provctx, int operation_id,
    int *no_cache)
{
    (void)provctx;
    *no_cache = 0;

    switch (operation_id) {
    case OSSL_OP_DIGEST:
        return GOST_prov_digests;
    case OSSL_OP_CIPHER:
        return GOST_prov_cipher;
    case OSSL_OP_MAC:
        return GOST_prov_macs;
    case OSSL_OP_KDF:
        return GOST_prov_kdf;
    case OSSL_OP_RAND:
        return NULL; /* not implemented */
    case OSSL_OP_KEYMGMT:
        return GOST_prov_keymgmt;
    case OSSL_OP_KEYEXCH:
        return GOST_prov_keyexch;
    case OSSL_OP_SIGNATURE:
        return GOST_prov_signature;
    case OSSL_OP_ASYM_CIPHER:
        return GOST_prov_asym_cipher;
    case OSSL_OP_KEM:
        return GOST_prov_kem;
    case OSSL_OP_ENCODER:
        return GOST_prov_encoder;
    case OSSL_OP_DECODER:
        return GOST_prov_decoder;
    case OSSL_OP_STORE:
        return NULL; /* not implemented */
    }
    return NULL;
}

/* Get capabilities */
static int gost_get_capabilities(void *provctx, const char *capability,
    OSSL_CALLBACK *cb, void *arg)
{
    (void)provctx;
    if (OPENSSL_strcasecmp(capability, "TLS-GROUP") == 0)
        return tls_group_capabilities(cb, arg);

    if (OPENSSL_strcasecmp(capability, "TLS-SIGALG") == 0)
        return tls_sigalg_capabilities(cb, arg);

    return OSSL_OK;
}

/* Legacy PKCS#12 PBE for GOST 28147-89 (RFC 7292 Appendix B.2 KDF) */
static int register_gost_pbe(void)
{
    if (!EVP_PBE_alg_add_type(EVP_PBE_TYPE_OUTER, NID_id_Gost28147_89,
            NID_id_Gost28147_89, NID_id_GostR3411_94,
            PKCS12_PBE_keyivgen))
        return 0;

    if (!EVP_PBE_alg_add_type(EVP_PBE_TYPE_OUTER, NID_gost89_cbc,
            NID_gost89_cbc, NID_id_GostR3411_94,
            PKCS12_PBE_keyivgen))
        return 0;

    return 1;
}

/* ========================================================================
 * Provider Entry Point
 * ======================================================================== */

static const OSSL_DISPATCH gost_dispatch_table[] = {
    { OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))gost_teardown },
    { OSSL_FUNC_PROVIDER_GETTABLE_PARAMS, (void (*)(void))gost_gettable_params },
    { OSSL_FUNC_PROVIDER_GET_PARAMS, (void (*)(void))gost_get_params },
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))gost_query },
    { OSSL_FUNC_PROVIDER_GET_CAPABILITIES, (void (*)(void))gost_get_capabilities },
    { OSSL_FUNC_PROVIDER_GET_REASON_STRINGS, (void (*)(void))GOST_get_strings },
    { 0, NULL },
};

/*
 * The provider only works inside an OpenSSL that carries the gost-provider
 * patch (patches/): it relies on what the patch adds to libcrypto/libssl
 * -- NIDs, parameter names and code paths -- not only at build time but
 * also at run time. The patched core reports its full version in the
 * "gost-patch" core parameter; a stock core leaves it unset. Refuse to
 * load into an unpatched OpenSSL.
 */
static int gost_provider_check_core(const OSSL_CORE_HANDLE *handle)
{
    const char *patched = NULL;
    const char *version = NULL;
    OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_CORE_GOST_PATCH, &patched, 0),
        OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_CORE_VERSION, &version, 0),
        OSSL_PARAM_END
    };

    if (c_get_params == NULL || !c_get_params(handle, params)) {
        GOST_error(ERR_R_INIT_FAIL);
        return OSSL_ERR;
    }
    if (patched == NULL) {
        GOST_error_data(GOST_R_OPENSSL_NOT_PATCHED,
            "built for OpenSSL %s with the gost-provider patch, "
            "loaded into OpenSSL %s without it",
            OPENSSL_FULL_VERSION_STR,
            version != NULL ? version : "(unknown)");
        return OSSL_ERR;
    }
    /*
     * Kept for the future, disabled for now: a patched OpenSSL is
     * accepted whatever its version. When enabled, the provider also
     * refuses to load into a patched OpenSSL of another version than the
     * one it was built against ("gost-patch" holds that OpenSSL's full
     * version; GOST_R_OPENSSL_VERSION_MISMATCH is kept for this).
     *
    if (strcmp(patched, OPENSSL_FULL_VERSION_STR) != 0) {
        GOST_error_data(GOST_R_OPENSSL_VERSION_MISMATCH,
            "built for OpenSSL %s, loaded into OpenSSL %s",
            OPENSSL_FULL_VERSION_STR, patched);
        return OSSL_ERR;
    }
     */
    return OSSL_OK;
}

static int gost_provider_init_params(PROVIDER_CTX *ctx,
    const OSSL_CORE_HANDLE *handle)
{
    char *list[GOST_PARAM_MAX] = { NULL };
    OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_ptr("crypt_params", &list[GOST_PARAM_CRYPT_PARAMS], 0),
        OSSL_PARAM_utf8_ptr("pbe_hmac", &list[GOST_PARAM_PBE_PARAMS], 0),
        OSSL_PARAM_utf8_ptr("pk_format", &list[GOST_PARAM_PK_FORMAT], 0),
        OSSL_PARAM_END
    };

    if (c_get_params == NULL)
        return OSSL_ERR;
    if (c_get_params(handle, params)) {
        size_t i;

        for (i = 0; i < GOST_PARAM_MAX; i++) {
            char *value = list[i];

            if (value != NULL && value[0] != '\0') {
                ctx->params[i] = OPENSSL_strdup(value);
                if (ctx->params[i] == NULL)
                    return OSSL_ERR;
            }
        }
        return OSSL_OK;
    }

    return OSSL_ERR;
}

const char *provider_get_param(PROVIDER_CTX *ctx, int control)
{
    /* Environment variables that supply the settings */
    static const char *const gost_envnames[GOST_PARAM_MAX] = {
        [GOST_PARAM_CRYPT_PARAMS] = "CRYPT_PARAMS",
        [GOST_PARAM_PBE_PARAMS] = "GOST_PBE_HMAC",
        [GOST_PARAM_PK_FORMAT] = "GOST_PK_FORMAT",
    };

    if (ctx == NULL)
        return NULL;

    if (control < 0 || control >= GOST_PARAM_MAX)
        return NULL; /* invalid control */

    if (gost_envnames[control] != NULL) {
        const char *env = getenv(gost_envnames[control]);

        if (env != NULL && *env != '\0')
            return env;
    }
    return ctx->params[control];
}

int OSSL_provider_init(const OSSL_CORE_HANDLE *handle,
    const OSSL_DISPATCH *in,
    const OSSL_DISPATCH **out,
    void **provctx)
{
    PROVIDER_CTX *ctx;

    *provctx = NULL;

    ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx == NULL)
        return OSSL_ERR;

    ctx->handle = handle;

    /*
     * Report errors through the core from here on (provider-base(7):
     * core_new_error/core_set_error_debug/core_vset_error), so that they
     * carry the library number the core assigned to this provider and
     * its reason strings (GOST_get_strings). Not fatal if it fails: the
     * errors are then still raised, only without the provider's strings.
     */
    (void)GOST_err_attach(handle, in);

    /*
     * Child library context (OSSL_LIB_CTX(3)): it mirrors the providers
     * of the application's context, this provider included (the same
     * instance, not a new copy). Algorithms the application chooses are
     * fetched here: the cipher that encrypts a private key (encoder.c),
     * with PBKDF2/HMAC of PBES2. The application's provider set and
     * properties apply; nothing is loaded behind its back. Fetch nothing
     * in it during this init: while the application's context is still
     * empty, a fetch would load the fallback "default" into it.
     */
    ctx->libctx = OSSL_LIB_CTX_new_child(handle, in);
    if (ctx->libctx == NULL) {
        GOST_err_detach(handle);
        OPENSSL_free(ctx);
        return OSSL_ERR;
    }

    /* Get the core functions we need */
    for (; in->function_id != 0; in++) {
        switch (in->function_id) {
        case OSSL_FUNC_CORE_GET_PARAMS:
            c_get_params = OSSL_FUNC_core_get_params(in);
            break;
        }
    }

    /* Only inside a patched OpenSSL */
    if (gost_provider_check_core(handle) != OSSL_OK) {
        gost_provider_ctx_free(ctx);
        return OSSL_ERR;
    }

    /* Get the parameters from the configuration file */
    if (gost_provider_init_params(ctx, handle) != OSSL_OK) {
        gost_provider_ctx_free(ctx);
        return OSSL_ERR;
    }

    /* Initialize gost groups */
    ctx->groups = GOST_GROUPS_init();
    if (ctx->groups == NULL) {
        gost_provider_ctx_free(ctx);
        return OSSL_ERR;
    }

    /*
     * Register legacy PKCS#12 PBE for GOST 28147-89 (libcrypto-global,
     * no provider dispatch table exists for it — see gost_pbe.c).
     */
    if (!register_gost_pbe()) {
        gost_provider_ctx_free(ctx);
        return OSSL_ERR;
    }

    /*
     * Decode-only CryptoPro proprietary keybag PBE (OID
     * 1.2.840.113549.1.12.1.80) — lets `openssl pkcs12` read PFX files
     * exported by CryptoPro CSP's `certmgr -export -pfx`. OID/NID
     * registration must happen before the EVP_PBE_alg_add_type call,
     * which consumes the NIDs cached here. See cryptopro/keybag.c.
     */
    if (!bind_cryptopro_keybag_oids()
        || !register_cryptopro_keybag_pbe()) {
        gost_provider_ctx_free(ctx);
        return OSSL_ERR;
    }

    *out = gost_dispatch_table;
    *provctx = ctx;

    return OSSL_OK;
}

/*
 * ====================================================================
 * Module destructor: frees what source/errors.c allocates once per
 * module load (the lock of its instance list), so that unloading the
 * module leaks nothing. Done as libcrypto and the FIPS provider do it
 * (crypto/dllmain.c, providers/fips/self_test.c): DllMain on Windows, a
 * destructor with GCC/Clang. With other compilers nothing is freed: the
 * lock then leaks once per module unload, as before.
 *
 * TODO: refactor the error reporting so that it needs no global state:
 * pass the provider context to every GOST_error() call and take the core
 * handle from it (as pkcs11-provider does). The instance list, its lock
 * and this destructor then go away. See the comment in source/errors.c.
 * ====================================================================
 */
#if defined(_WIN32)
#include <windows.h>

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved);
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)
{
    (void)hinstDLL;
    /*
     * Only on FreeLibrary() (lpvReserved == NULL): at process termination
     * other DLLs, libcrypto among them, may already be gone, and the OS
     * reclaims the memory anyway
     */
    if (fdwReason == DLL_PROCESS_DETACH && lpvReserved == NULL)
        GOST_err_cleanup();
    return TRUE;
}
#elif defined(__GNUC__)
static void gost_module_destructor(void) __attribute__((destructor));
static void gost_module_destructor(void)
{
    GOST_err_cleanup();
}
#endif
