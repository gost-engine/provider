/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on test_tls13handshake.c of gost-engine
 * (https://github.com/gost-engine/engine), commit 437a4b7.
 */

/*
 * The signature scheme of TLS 1.3 is for the curve of the key.
 *
 * RFC 9367, 5.2: each curve of GOST R 34.10-2012 has its own signature
 * scheme (gostr34102012_256a..d, gostr34102012_512a..c). Without the
 * "tls-sigalg" parameter of a key and the patch to libssl (patches/) libssl
 * knows only the type of the key and takes the first scheme of this type
 * that the peer supports: it signs with a key of the curve B under the
 * scheme gostr34102012_256a.
 *
 * Both parties offer all the schemes, each has a key of another curve: the
 * scheme of each signature must be the one for the curve of the key. The
 * curves of RFC 4357 have other identifiers, the schemes are the same. If
 * the peer supports only the scheme of another curve, there is nothing to
 * sign with.
 */

#include <stdio.h>
#include <string.h>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#define T(e) \
    do { \
        if (!(e)) { \
            ERR_print_errors_fp(stderr); \
            OpenSSLDie(__FILE__, __LINE__, #e); \
        } \
    } while (0)

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static const char suite[] = "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L";
static const char group[] = "GC256A";

struct cert {
    EVP_PKEY *pkey;
    X509 *x509;
};

#define ID(sigalg, algname, paramset) \
    { sigalg, algname, paramset, { NULL, NULL }, { NULL, NULL } }

/* A certificate and its CA for each signature algorithm */
static struct identity {
    const char *sigalg;
    const char *algname;
    const char *paramset;
    struct cert ca, cert;
} ids[] = {
    ID("gostr34102012_256a", "gost2012_256", "TCA"),
    ID("gostr34102012_256b", "gost2012_256", "TCB"),
    ID("gostr34102012_256c", "gost2012_256", "TCC"),
    ID("gostr34102012_256d", "gost2012_256", "TCD"),
    ID("gostr34102012_512a", "gost2012_512", "A"),
    ID("gostr34102012_512b", "gost2012_512", "B"),
    ID("gostr34102012_512c", "gost2012_512", "C"),
};

/* The other identifiers of the curves, and the schemes for them */
static struct identity aliases[] = {
    ID("gostr34102012_256b", "gost2012_256", "A"),
    ID("gostr34102012_256b", "gost2012_256", "XA"),
    ID("gostr34102012_256c", "gost2012_256", "B"),
    ID("gostr34102012_256d", "gost2012_256", "C"),
    ID("gostr34102012_256d", "gost2012_256", "XB"),
};

static const char all_sigalgs[] =
    "gostr34102012_256a:gostr34102012_256b:gostr34102012_256c:"
    "gostr34102012_256d:gostr34102012_512a:gostr34102012_512b:"
    "gostr34102012_512c";

static void certgen(const struct identity *id, const char *cn,
                    const struct cert *ca, struct cert *out)
{
    EVP_PKEY_CTX *pctx;
    EVP_MD_CTX *mctx;
    X509_EXTENSION *ext;
    X509_NAME *name;
    X509 *x509;

    out->pkey = NULL;
    T(pctx = EVP_PKEY_CTX_new_from_name(NULL, id->algname, NULL));
    T(EVP_PKEY_keygen_init(pctx) > 0);
    T(EVP_PKEY_CTX_ctrl_str(pctx, "paramset", id->paramset) > 0);
    T(EVP_PKEY_keygen(pctx, &out->pkey) > 0);
    EVP_PKEY_CTX_free(pctx);

    T(x509 = X509_new());
    T(X509_set_version(x509, X509_VERSION_3));
    T(ASN1_INTEGER_set(X509_get_serialNumber(x509), ca != NULL ? 2 : 1));
    T(X509_gmtime_adj(X509_getm_notBefore(x509), -60 * 60));
    T(X509_gmtime_adj(X509_getm_notAfter(x509), 24 * 60 * 60));
    T(name = X509_NAME_new());
    T(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                 (const unsigned char *)cn, -1, -1, 0));
    T(X509_set_subject_name(x509, name));
    T(X509_set_issuer_name(x509, ca != NULL ? X509_get_subject_name(ca->x509)
                                            : name));
    X509_NAME_free(name);
    T(X509_set_pubkey(x509, out->pkey));
    T(ext = X509V3_EXT_conf_nid(NULL, NULL, NID_basic_constraints,
                                ca != NULL ? "critical,CA:FALSE"
                                           : "critical,CA:TRUE"));
    T(X509_add_ext(x509, ext, -1));
    X509_EXTENSION_free(ext);

    T(mctx = EVP_MD_CTX_new());
    T(EVP_DigestSignInit(mctx, NULL, NULL, NULL,
                         ca != NULL ? ca->pkey : out->pkey) > 0);
    T(X509_sign_ctx(x509, mctx) > 0);
    EVP_MD_CTX_free(mctx);
    out->x509 = x509;
}

static void identity_new(struct identity *id)
{
    char name[80];

    certgen(id, id->sigalg, NULL, &id->ca);
    certgen(id, "Test", &id->ca, &id->cert);
    /* the parameter of the key that libssl asks for */
    T(EVP_PKEY_get_utf8_string_param(id->cert.pkey, "tls-sigalg", name,
                                     sizeof(name), NULL));
    T(strcmp(name, id->sigalg) == 0);
}

/* A key of GOST R 34.10-2001 has no scheme of TLS 1.3 */
static void test_gost2001(void)
{
    EVP_PKEY_CTX *pctx;
    EVP_PKEY *pkey = NULL;
    char name[80];

    T(pctx = EVP_PKEY_CTX_new_from_name(NULL, "gost2001", NULL));
    T(EVP_PKEY_keygen_init(pctx) > 0);
    T(EVP_PKEY_CTX_ctrl_str(pctx, "paramset", "A") > 0);
    T(EVP_PKEY_keygen(pctx, &pkey) > 0);
    T(!EVP_PKEY_get_utf8_string_param(pkey, "tls-sigalg", name, sizeof(name),
                                      NULL));
    ERR_clear_error();
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(pctx);
}

static void identity_free(struct identity *id)
{
    EVP_PKEY_free(id->ca.pkey);
    X509_free(id->ca.x509);
    EVP_PKEY_free(id->cert.pkey);
    X509_free(id->cert.x509);
}

/* A party with the certificate of "id" that trusts the CA of "peer" */
static SSL_CTX *ctx_new(int server, const struct identity *id,
                        const struct identity *peer)
{
    SSL_CTX *ctx;

    T(ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method()));
    T(SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    T(SSL_CTX_set_ciphersuites(ctx, suite));
    T(SSL_CTX_set1_groups_list(ctx, group));
    T(SSL_CTX_use_certificate(ctx, id->cert.x509) == 1);
    T(SSL_CTX_use_PrivateKey(ctx, id->cert.pkey) == 1);
    T(SSL_CTX_check_private_key(ctx) == 1);
    T(X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), peer->ca.x509));
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                       NULL);
    /* Offer all: the peer has to take the one for the curve of its key */
    T(SSL_CTX_set1_sigalgs_list(ctx, all_sigalgs));
    T(SSL_CTX_set1_client_sigalgs_list(ctx, all_sigalgs));
    return ctx;
}

static void pair_new(SSL_CTX *sctx, SSL_CTX *cctx, SSL **server, SSL **client)
{
    BIO *to_client, *to_server;

    T(*server = SSL_new(sctx));
    T(*client = SSL_new(cctx));
    T(to_client = BIO_new(BIO_s_mem()));
    T(to_server = BIO_new(BIO_s_mem()));
    BIO_set_mem_eof_return(to_client, -1);
    BIO_set_mem_eof_return(to_server, -1);
    T(BIO_up_ref(to_client));
    T(BIO_up_ref(to_server));
    SSL_set_bio(*server, to_server, to_client);
    SSL_set_bio(*client, to_client, to_server);
    SSL_set_accept_state(*server);
    SSL_set_connect_state(*client);
}

static int handshake(SSL *server, SSL *client)
{
    int i, s = 0, c = 0;

    for (i = 0; i < 10 && (s <= 0 || c <= 0); i++) {
        if (c <= 0 && (c = SSL_do_handshake(client)) <= 0
            && SSL_get_error(client, c) != SSL_ERROR_WANT_READ)
            return 0;
        if (s <= 0 && (s = SSL_do_handshake(server)) <= 0
            && SSL_get_error(server, s) != SSL_ERROR_WANT_READ)
            return 0;
    }
    return s > 0 && c > 0;
}

/* The scheme of the signature of the peer, and its certificate */
static void check_peer(SSL *ssl, const struct identity *peer)
{
    const char *name = NULL;

    T(SSL_get0_peer_signature_name(ssl, &name));
    if (strcmp(name, peer->sigalg) != 0) {
        fprintf(stderr, "key %s:%s signed with %s, expected %s\n",
                peer->algname, peer->paramset, name, peer->sigalg);
        T(strcmp(name, peer->sigalg) == 0);
    }
    T(SSL_get_verify_result(ssl) == X509_V_OK);
    T(X509_cmp(SSL_get0_peer_certificate(ssl), peer->cert.x509) == 0);
}

static void test_handshake(const struct identity *sid,
                           const struct identity *cid)
{
    SSL_CTX *sctx = ctx_new(1, sid, cid);
    SSL_CTX *cctx = ctx_new(0, cid, sid);
    SSL *server, *client;

    pair_new(sctx, cctx, &server, &client);
    T(handshake(server, client));
    T(strcmp(SSL_get_cipher_name(client), suite) == 0);
    check_peer(client, sid);
    check_peer(server, cid);

    SSL_shutdown(client);
    SSL_shutdown(server);
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
}

/* The handshake fails with the reason given on the side of the server */
static void test_refused(const char *what, SSL_CTX *sctx, SSL_CTX *cctx,
                         int reason)
{
    SSL *server, *client;
    unsigned long err;

    pair_new(sctx, cctx, &server, &client);
    ERR_clear_error();
    T(!handshake(server, client));
    while ((err = ERR_get_error()) != 0 && ERR_GET_REASON(err) != reason)
        ;
    if (err == 0) {
        fprintf(stderr, "%s: no error %d\n", what, reason);
        T(err != 0);
    }
    ERR_clear_error();

    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    printf("%s: refused\n", what);
}

/* The keys of a and b have the same type, but other curves */
static void test_failures(void)
{
    const struct identity *a = &ids[0], *b = &ids[1];
    SSL_CTX *sctx, *cctx;

    sctx = ctx_new(1, b, a);
    cctx = ctx_new(0, a, b);
    T(SSL_CTX_set1_sigalgs_list(cctx, a->sigalg));
    test_refused("No signature algorithm for the key of the server", sctx,
                 cctx, SSL_R_NO_SUITABLE_SIGNATURE_ALGORITHM);
    sctx = ctx_new(1, a, b);
    cctx = ctx_new(0, b, a);
    T(SSL_CTX_set1_client_sigalgs_list(sctx, a->sigalg));
    test_refused("No signature algorithm for the key of the client", sctx,
                 cctx, SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE);
}

int main(void)
{
    size_t i;

    /* The provider is activated by OPENSSL_CONF */
    T(OPENSSL_init_ssl(OPENSSL_INIT_LOAD_CONFIG, NULL));

    for (i = 0; i < COUNT(ids); i++)
        identity_new(&ids[i]);
    for (i = 0; i < COUNT(aliases); i++)
        identity_new(&aliases[i]);

    test_gost2001();
    printf("Parameter tls-sigalg of the keys passed\n");

    /* the client has a certificate of another curve */
    for (i = 0; i < COUNT(ids); i++)
        test_handshake(&ids[i], &ids[(i + 1) % COUNT(ids)]);
    printf("Schemes of the curves passed\n");
    for (i = 0; i < COUNT(aliases); i++)
        test_handshake(&aliases[i], &aliases[(i + 1) % COUNT(aliases)]);
    printf("Other identifiers of the curves passed\n");
    test_failures();

    for (i = 0; i < COUNT(ids); i++)
        identity_free(&ids[i]);
    for (i = 0; i < COUNT(aliases); i++)
        identity_free(&aliases[i]);
    printf("All tests passed!\n");
    return 0;
}
