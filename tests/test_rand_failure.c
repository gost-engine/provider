/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on test_rand_failure.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * Test what is done without random numbers: the generator for the secrets
 * (RAND_priv_bytes) is stopped, the public one works.
 *
 * A key of GOST 28147-89 and Magma is masked in memory with a random mask
 * (source/ciphers/gost89.c). Without a new mask a key of the user cannot be
 * set: the cipher, the MAC and the key transport fail. A change of the key
 * inside of a message (key meshing, ACPKM) goes on with the previous mask,
 * which is random, and the message is not broken.
 *
 * The first part goes through EVP and the provider, the second one checks
 * gost_key()/magma_key() and the key wrap of RFC 4357 directly (gost_core):
 * a new context, a context after gost_destroy(), the pool of masks used up
 * during the changes of the key.
 *
 * The other secrets come from the private generator too: the keys, the
 * mask of a private key written masked, the content encryption key of KEM.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <gost/crypto.h>
#include <gost/cryptopro.h>

#define T(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        OpenSSLDie(__FILE__, __LINE__, #e); \
    }

/* Replace it with the test generator, which has no data to give */
static void stop_private(void)
{
    EVP_RAND *rand = EVP_RAND_fetch(NULL, "TEST-RAND", NULL);
    EVP_RAND_CTX *ctx;
    unsigned char byte;

    T(rand);
    T(ctx = EVP_RAND_CTX_new(rand, NULL));
    EVP_RAND_free(rand);
    T(EVP_RAND_instantiate(ctx, 0, 0, NULL, 0, NULL) > 0);
    T(RAND_set0_private(NULL, ctx) > 0);
    T(RAND_priv_bytes(&byte, 1) <= 0);
    T(RAND_bytes(&byte, 1) > 0);
    ERR_clear_error();
}

/* The next call creates the usual one */
static void start_private(void)
{
    unsigned char byte;

    T(RAND_set0_private(NULL, NULL) > 0);
    T(RAND_priv_bytes(&byte, 1) > 0);
}

static EVP_PKEY *generate(const char *algo, const char *paramset)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, algo, NULL);
    EVP_PKEY *pkey = NULL;

    T(ctx);
    T(EVP_PKEY_keygen_init(ctx) > 0);
    T(EVP_PKEY_CTX_ctrl_str(ctx, "paramset", paramset) > 0);
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static int sign(EVP_PKEY *pkey)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    unsigned char digest[64] = { 1, 2, 3 }, sig[128];
    size_t len = sizeof(sig);
    int ret;

    T(ctx);
    T(EVP_PKEY_sign_init(ctx) > 0);
    ret = EVP_PKEY_sign(ctx, sig, &len, digest, EVP_PKEY_get_size(pkey) / 2) > 0;
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

static void test_keys(const char *algo, const char *paramset)
{
    EVP_PKEY *pkey;

    T(pkey = generate(algo, paramset));
    T(sign(pkey));
    stop_private();
    T(generate(algo, paramset) == NULL);
    T(!sign(pkey));
    start_private();
    T(sign(pkey));
    EVP_PKEY_free(pkey);
    ERR_clear_error();
    printf("%s: passed\n", algo);
}

static const unsigned char key[32] = { 5, 4, 3, 2, 1 }, iv[16] = { 7, 8, 9 };
static unsigned char plain[20000];

/*
 * stop: the generator is stopped after the key is set (1) or after the
 * first part of the message (2)
 */
static int crypt(EVP_CIPHER *cipher, unsigned char *out, int stop)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len, len2 = 0, ret;

    T(ctx);
    ret = EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv) > 0;
    if (ret) {
        if (stop == 2)
            ret = EVP_EncryptUpdate(ctx, out, &len2, plain, 1024) > 0;
        if (stop)
            stop_private();
        ret = ret && EVP_EncryptUpdate(ctx, out + len2, &len, plain + len2,
                                       sizeof(plain) - len2) > 0
            && len2 + len == (int)sizeof(plain);
        if (stop)
            start_private();
    }
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

/*
 * Without a mask the key cannot be set, but a change of the key inside of
 * a message does not break the message.
 */
static void test_cipher(const char *name)
{
    static unsigned char out[sizeof(plain) + 16], out2[sizeof(plain) + 16];
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, name, NULL);

    T(cipher);

    T(crypt(cipher, out, 0));
    T(crypt(cipher, out2, 1));
    T(memcmp(out, out2, sizeof(plain)) == 0);

    stop_private();
    T(!crypt(cipher, out2, 0));
    start_private();
    T(crypt(cipher, out2, 0));
    T(memcmp(out, out2, sizeof(plain)) == 0);

    EVP_CIPHER_free(cipher);
    ERR_clear_error();
    printf("%s: passed\n", name);
}

/*
 * MGM sets the key on the first update, not in init: the message cannot
 * start without random numbers, but goes on after it has started.
 */
static void test_mgm(const char *name)
{
    static unsigned char out[sizeof(plain) + 16], out2[sizeof(plain) + 16];
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, name, NULL);

    T(cipher);

    T(crypt(cipher, out, 0));
    T(!crypt(cipher, out2, 1));
    T(crypt(cipher, out2, 2));
    T(memcmp(out, out2, sizeof(plain)) == 0);

    EVP_CIPHER_free(cipher);
    ERR_clear_error();
    printf("%s: passed\n", name);
}

/* A new message under the same key sets the key again */
static void test_cipher_reinit(const char *name)
{
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, name, NULL);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

    T(cipher);
    T(ctx);
    T(EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv) > 0);
    stop_private();
    T(EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv) <= 0);
    start_private();
    T(EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv) > 0);

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    ERR_clear_error();
    printf("%s, new message: passed\n", name);
}

/* The length of the MAC, 0 if it fails */
static size_t mac(EVP_MAC *m, unsigned char *out, size_t outsize)
{
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(m);
    size_t len = 0;

    T(ctx);
    if (EVP_MAC_init(ctx, key, sizeof(key), NULL) <= 0
        || EVP_MAC_update(ctx, plain, sizeof(plain)) <= 0
        || EVP_MAC_final(ctx, out, &len, outsize) <= 0)
        len = 0;
    EVP_MAC_CTX_free(ctx);
    return len;
}

static void test_mac(const char *name)
{
    EVP_MAC *m = EVP_MAC_fetch(NULL, name, NULL);
    unsigned char out[8], out2[8];
    size_t len;

    T(m);
    T((len = mac(m, out, sizeof(out))) > 0);
    stop_private();
    T(mac(m, out2, sizeof(out2)) == 0);
    start_private();
    T(mac(m, out2, sizeof(out2)) == len);
    T(memcmp(out, out2, len) == 0);

    EVP_MAC_free(m);
    ERR_clear_error();
    printf("%s: passed\n", name);
}

/* Key transport of RFC 4357: the key wrap runs in a context on the stack */
static void test_key_transport(const char *algo, const char *paramset)
{
    EVP_PKEY *pkey;
    EVP_PKEY_CTX *ctx;
    unsigned char ct[256], pt[32];
    size_t ctlen = sizeof(ct), len = sizeof(ct), ptlen = sizeof(pt);

    T(pkey = generate(algo, paramset));

    T(ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL));
    T(EVP_PKEY_encrypt_init(ctx) > 0);
    stop_private();
    T(EVP_PKEY_encrypt(ctx, ct, &len, key, sizeof(key)) <= 0);
    start_private();
    EVP_PKEY_CTX_free(ctx);

    T(ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL));
    T(EVP_PKEY_encrypt_init(ctx) > 0);
    T(EVP_PKEY_encrypt(ctx, ct, &ctlen, key, sizeof(key)) > 0);
    EVP_PKEY_CTX_free(ctx);

    T(ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL));
    T(EVP_PKEY_decrypt_init(ctx) > 0);
    stop_private();
    T(EVP_PKEY_decrypt(ctx, pt, &ptlen, ct, ctlen) <= 0);
    start_private();
    ptlen = sizeof(pt);
    T(EVP_PKEY_decrypt(ctx, pt, &ptlen, ct, ctlen) > 0);
    T(ptlen == sizeof(key) && memcmp(pt, key, sizeof(key)) == 0);
    EVP_PKEY_CTX_free(ctx);

    EVP_PKEY_free(pkey);
    ERR_clear_error();
    printf("%s, key transport: passed\n", algo);
}

/* The masked private key (GOST_PK_FORMAT=MASK): the mask is a secret */
static void test_masked_key(const char *algo, const char *paramset)
{
    EVP_PKEY *pkey;
    unsigned char *der = NULL;

    T(pkey = generate(algo, paramset));
    T(setenv("GOST_PK_FORMAT", "MASK", 1) == 0);
    stop_private();
    T(i2d_PrivateKey(pkey, &der) <= 0);
    start_private();
    T(i2d_PrivateKey(pkey, &der) > 0);
    T(unsetenv("GOST_PK_FORMAT") == 0);

    OPENSSL_free(der);
    EVP_PKEY_free(pkey);
    ERR_clear_error();
    printf("%s, masked private key: passed\n", algo);
}

/*
 * KEM: the content encryption key is a secret. With the key of the sender
 * no ephemeral key is generated, and Kuznyechik has no key mask: only the
 * CEK needs the generator.
 */
static void test_kem(const char *algo, const char *paramset)
{
    EVP_PKEY *pkey, *auth;
    EVP_PKEY_CTX *ctx;
    unsigned char ct[512], secret[64];
    size_t ctlen = sizeof(ct), secretlen = sizeof(secret);

    T(pkey = generate(algo, paramset));
    T(auth = generate(algo, paramset));
    T(ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL));
    T(EVP_PKEY_auth_encapsulate_init(ctx, auth, NULL) > 0);
    T(EVP_PKEY_CTX_set_kem_op(ctx, "kuznyechik-ctr") > 0);
    stop_private();
    T(EVP_PKEY_encapsulate(ctx, ct, &ctlen, secret, &secretlen) <= 0);
    start_private();
    ctlen = sizeof(ct);
    secretlen = sizeof(secret);
    T(EVP_PKEY_encapsulate(ctx, ct, &ctlen, secret, &secretlen) > 0);

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(auth);
    EVP_PKEY_free(pkey);
    ERR_clear_error();
    printf("%s, KEM: passed\n", algo);
}

/* 1 if c holds the GOST 28147-89 key k */
static int has_key(const gost_ctx *c, const unsigned char *k)
{
    int i;

    for (i = 0; i < 8; i++) {
        word32 w = k[4 * i] | (k[4 * i + 1] << 8) | (k[4 * i + 2] << 16)
            | ((word32)k[4 * i + 3] << 24);

        if (c->key[i] + c->mask[i] != w)
            return 0;
    }
    return 1;
}

static int mask_is_zero(const gost_ctx *c)
{
    word32 any = 0;
    int i;

    for (i = 0; i < 8; i++)
        any |= c->mask[i];
    return any == 0;
}

static void test_gost_key(void)
{
    gost_ctx *c = calloc(1, sizeof(*c));   /* as OPENSSL_zalloc() */
    word32 mask[8];
    unsigned char k2[32] = { 9, 8, 7 }, wrapped[44], out[32];
    const unsigned char ukm[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    int i;

    T(c);

    /* A new context: no mask, an error */
    gost_init(c, &Gost28147_CryptoProParamSetA);
    stop_private();
    T(!gost_key(c, key));
    T(mask_is_zero(c) && has_key(c, key));
    T(!magma_key(c, key));
    start_private();

    /* The pool is used up: the last mask stays, the key is right */
    T(gost_key(c, key));
    T(!mask_is_zero(c) && has_key(c, key));
    stop_private();
    for (i = 1; i < GOST_MASK_POOL; i++)
        T(gost_key(c, i % 2 ? k2 : key));
    memcpy(mask, c->mask, sizeof(mask));
    T(!gost_key(c, key));
    T(memcmp(mask, c->mask, sizeof(mask)) == 0 && has_key(c, key));
    start_private();

    /* After gost_destroy(): no mask, an error */
    gost_destroy(c);
    stop_private();
    T(!gost_key(c, key));
    T(mask_is_zero(c) && has_key(c, key));
    start_private();

    /* Key wrap of RFC 4357 */
    gost_init(c, &Gost28147_CryptoProParamSetA);
    stop_private();
    T(!keyWrapCryptoPro(c, k2, ukm, key, wrapped));
    start_private();
    gost_init(c, &Gost28147_CryptoProParamSetA);
    T(keyWrapCryptoPro(c, k2, ukm, key, wrapped));
    gost_init(c, &Gost28147_CryptoProParamSetA);
    stop_private();
    memset(out, 0xA5, sizeof(out));
    T(!keyUnwrapCryptoPro(c, k2, wrapped, out));
    for (i = 0; i < (int)sizeof(out); i++)
        T(out[i] == 0xA5);
    start_private();
    gost_init(c, &Gost28147_CryptoProParamSetA);
    T(keyUnwrapCryptoPro(c, k2, wrapped, out));
    T(memcmp(out, key, sizeof(key)) == 0);

    gost_destroy(c);
    free(c);
    ERR_clear_error();
    printf("gost_key: passed\n");
}

int main(void)
{
    OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, NULL);

    test_keys("gost2001", "A");
    test_keys("gost2012_256", "A");
    test_keys("gost2012_512", "A");
    test_cipher("gost89");
    test_cipher("gost89-cnt-12");
    test_cipher("magma-ctr");
    test_cipher("magma-ctr-acpkm");
    test_mgm("magma-mgm");
    test_cipher_reinit("magma-ctr");
    test_mac("gost-mac");
    test_key_transport("gost2001", "A");
    test_masked_key("gost2012_256", "A");
    test_kem("gost2012_256", "A");
    test_gost_key();
    return 0;
}
