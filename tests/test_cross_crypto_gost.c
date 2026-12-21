/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Cross-implementation test: gost-provider (OpenSSL EVP/provider API) vs
 * red-stars-systems/crypto-gost (crypto-gost-core, pure Java 21).
 *
 * Launches tests/cross_crypto_gost/CrossCryptoGost via JAVA_PROGRAM and
 * CRYPTO_GOST_CLASSES environment variables and communicates over a simple
 * line-oriented hex protocol on stdin/stdout.
 *
 * Covered algorithms:
 *   - GOST R 34.11-2012 (Streebog-256, Streebog-512)
 *   - HMAC-Streebog-256 / HMAC-Streebog-512 (RFC 7836)
 *   - CMAC-Kuznyechik / OMAC (GOST R 34.13-2015)
 *   - Kuznyechik ECB, CBC (no padding), CFB, CTR, OFB (GOST R 34.12/34.13-2015)
 *   - Kuznyechik MGM AEAD (RFC 9058 / R 1323565.1.026-2019), incl. tag tamper
 *   - Kuznyechik CTR-ACPKM (key meshing) and CTR-ACPKM-OMAC (RFC 9337)
 *   - GOST R 34.10-2012 keys (SPKI/PKCS#8 DER), sign/verify & tamper rejection
 *     across all 7 curves (incl. cofactor h=4: tc26a256/TCA, tc26c512/C)
 *   - Raw ECDH and VKO-256 (8-byte LE UKM) across all 7 curves
 *   - KExp15 / KImp15 (RFC 9189 section 8.2.1), incl. tamper rejection
 *   - KDF_TREE_GOSTR3411_2012_256 (RFC 7836 section 4.5, R=1)
 *   - PBKDF2-HMAC-Streebog-256 / -512 (RFC 9337 section 4)
 */

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/pkcs12.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#else
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#define MAX_LINE_LEN 65536

static int g_checks = 0;
static int g_failures = 0;

/* =========================================================================
 * Subprocess management (Java harness)
 * ========================================================================= */

typedef struct {
    FILE *to_child;
    FILE *from_child;
#ifdef _WIN32
    HANDLE proc;
#else
    pid_t pid;
#endif
} java_proc_t;

static java_proc_t g_java;

static void die(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    fprintf(stderr, "FATAL: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static int java_start(const char *java_bin, const char *classpath)
{
    memset(&g_java, 0, sizeof(g_java));

#ifdef _WIN32
    SECURITY_ATTRIBUTES sa;
    HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    char cmdline[4096];
    int in_fd, out_fd;

    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;

    if (!CreatePipe(&in_r, &in_w, &sa, 0) || !CreatePipe(&out_r, &out_w, &sa, 0))
        return 0;
    SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);

    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_r;
    si.hStdOutput = out_w;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    ZeroMemory(&pi, sizeof(pi));

    if (snprintf(cmdline, sizeof(cmdline), "\"%s\" -cp \"%s\" CrossCryptoGost",
                 java_bin, classpath) >= (int)sizeof(cmdline)) {
        CloseHandle(in_r);
        CloseHandle(in_w);
        CloseHandle(out_r);
        CloseHandle(out_w);
        return 0;
    }

    if (!CreateProcessA(NULL, cmdline, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        CloseHandle(in_r);
        CloseHandle(in_w);
        CloseHandle(out_r);
        CloseHandle(out_w);
        return 0;
    }
    CloseHandle(in_r);
    CloseHandle(out_w);
    CloseHandle(pi.hThread);

    in_fd = _open_osfhandle((intptr_t)in_w, _O_WRONLY | _O_TEXT);
    out_fd = _open_osfhandle((intptr_t)out_r, _O_RDONLY | _O_TEXT);
    if (in_fd < 0 || out_fd < 0) {
        CloseHandle(pi.hProcess);
        return 0;
    }
    g_java.to_child = _fdopen(in_fd, "w");
    g_java.from_child = _fdopen(out_fd, "r");
    g_java.proc = pi.hProcess;
    return g_java.to_child != NULL && g_java.from_child != NULL;
#else
    int to_pipe[2];
    int from_pipe[2];
    pid_t pid;

    if (pipe(to_pipe) != 0)
        return 0;
    if (pipe(from_pipe) != 0) {
        close(to_pipe[0]);
        close(to_pipe[1]);
        return 0;
    }

    pid = fork();
    if (pid < 0) {
        close(to_pipe[0]);
        close(to_pipe[1]);
        close(from_pipe[0]);
        close(from_pipe[1]);
        return 0;
    }
    if (pid == 0) {
        dup2(to_pipe[0], STDIN_FILENO);
        dup2(from_pipe[1], STDOUT_FILENO);
        close(to_pipe[0]);
        close(to_pipe[1]);
        close(from_pipe[0]);
        close(from_pipe[1]);
        execlp(java_bin, java_bin, "-cp", classpath, "CrossCryptoGost",
               (char *)NULL);
        _exit(127);
    }

    close(to_pipe[0]);
    close(from_pipe[1]);
    g_java.to_child = fdopen(to_pipe[1], "w");
    g_java.from_child = fdopen(from_pipe[0], "r");
    g_java.pid = pid;
    return g_java.to_child != NULL && g_java.from_child != NULL;
#endif
}

static void java_stop(void)
{
    char line[256];

    if (g_java.to_child != NULL) {
        if (fprintf(g_java.to_child, "QUIT\n") < 0
            || fflush(g_java.to_child) != 0)
            die("failed to send QUIT to CrossCryptoGost");
        if (g_java.from_child == NULL
            || fgets(line, sizeof(line), g_java.from_child) == NULL)
            die("failed to read QUIT response from CrossCryptoGost");
        line[strcspn(line, "\r\n")] = '\0';
        if (strcmp(line, "OK") != 0)
            die("unexpected QUIT response from CrossCryptoGost: %s", line);
        fclose(g_java.to_child);
        g_java.to_child = NULL;
    }
    if (g_java.from_child != NULL) {
        fclose(g_java.from_child);
        g_java.from_child = NULL;
    }
#ifdef _WIN32
    if (g_java.proc != NULL) {
        WaitForSingleObject(g_java.proc, 5000);
        CloseHandle(g_java.proc);
        g_java.proc = NULL;
    }
#else
    if (g_java.pid > 0) {
        int status = 0;
        waitpid(g_java.pid, &status, 0);
        g_java.pid = 0;
    }
#endif
}

/* =========================================================================
 * Hex & protocol helpers
 * ========================================================================= */

static void hex_encode(const unsigned char *in, size_t len, char *out)
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    if (len == 0) {
        out[0] = '-';
        out[1] = '\0';
        return;
    }
    for (i = 0; i < len; i++) {
        out[2 * i] = hex[in[i] >> 4];
        out[2 * i + 1] = hex[in[i] & 0x0f];
    }
    out[2 * len] = '\0';
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int hex_decode(const char *s, unsigned char *out, size_t out_cap,
                      size_t *out_len)
{
    size_t len = strlen(s);
    size_t i;

    if (len == 1 && s[0] == '-') {
        *out_len = 0;
        return 1;
    }
    if ((len & 1) != 0 || len / 2 > out_cap)
        return 0;
    for (i = 0; i < len / 2; i++) {
        int hi = hex_val(s[2 * i]);
        int lo = hex_val(s[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return 0;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    *out_len = len / 2;
    return 1;
}

static char *hex_alloc(const unsigned char *in, size_t len)
{
    char *s = malloc(len == 0 ? 2 : len * 2 + 1);

    if (s == NULL)
        die("out of memory");
    hex_encode(in, len, s);
    return s;
}

static char *java_call(char *resp, size_t resp_cap, const char *fmt, ...)
{
    va_list ap;
    size_t n;

    va_start(ap, fmt);
    vfprintf(g_java.to_child, fmt, ap);
    va_end(ap);
    fputc('\n', g_java.to_child);
    if (fflush(g_java.to_child) != 0)
        die("failed writing to CrossCryptoGost");

    if (fgets(resp, (int)resp_cap, g_java.from_child) == NULL)
        die("EOF reading response from CrossCryptoGost");

    n = strlen(resp);
    while (n > 0 && (resp[n - 1] == '\n' || resp[n - 1] == '\r'))
        resp[--n] = '\0';
    return resp;
}

static int java_expect_bytes(unsigned char *out, size_t out_cap,
                             size_t *out_len, const char *label,
                             const char *resp)
{
    if (strncmp(resp, "OK ", 3) != 0) {
        fprintf(stderr, "FAIL [%s]: Java returned: %s\n", label, resp);
        g_failures++;
        return 0;
    }
    if (!hex_decode(resp + 3, out, out_cap, out_len)) {
        fprintf(stderr, "FAIL [%s]: invalid hex from Java\n", label);
        g_failures++;
        return 0;
    }
    return 1;
}

static void check_eq(const char *label, const unsigned char *a, size_t alen,
                     const unsigned char *b, size_t blen)
{
    g_checks++;
    if (alen == blen && (alen == 0 || memcmp(a, b, alen) == 0))
        return;
    fprintf(stderr, "FAIL [%s]: mismatch (openssl len=%zu, java len=%zu)\n",
            label, alen, blen);
    g_failures++;
}

static void check_cond(const char *label, int ok)
{
    g_checks++;
    if (!ok) {
        fprintf(stderr, "FAIL [%s]\n", label);
        g_failures++;
    }
}

static void fill_pattern(unsigned char *buf, size_t len, unsigned char seed)
{
    size_t i;

    for (i = 0; i < len; i++)
        buf[i] = (unsigned char)((seed * 31u + i * 17u + (i >> 3)) & 0xffu);
}

/* =========================================================================
 * OpenSSL helper wrappers
 * ========================================================================= */

static int ossl_digest(const char *mdname, const unsigned char *in, size_t inlen,
                       unsigned char *out, size_t *outlen)
{
    EVP_MD *md = EVP_MD_fetch(NULL, mdname, "provider=gost");
    unsigned int dlen = 0;
    int ok = 0;

    if (md == NULL)
        return 0;
    ok = EVP_Digest(in, inlen, out, &dlen, md, NULL);
    *outlen = dlen;
    EVP_MD_free(md);
    return ok;
}

static int ossl_hmac(const char *mdname, const unsigned char *key, size_t keylen,
                     const unsigned char *in, size_t inlen,
                     unsigned char *out, size_t outcap, size_t *outlen)
{
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    EVP_MAC_CTX *ctx = NULL;
    OSSL_PARAM params[2];
    const unsigned char empty = 0;
    int ok = 0;

    if (mac == NULL)
        return 0;
    ctx = EVP_MAC_CTX_new(mac);
    EVP_MAC_free(mac);
    if (ctx == NULL)
        return 0;
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
                                                 (char *)mdname, 0);
    params[1] = OSSL_PARAM_construct_end();
    ok = EVP_MAC_init(ctx, keylen > 0 ? key : &empty, keylen, params)
         && (inlen == 0 || EVP_MAC_update(ctx, in, inlen))
         && EVP_MAC_final(ctx, out, outlen, outcap);
    EVP_MAC_CTX_free(ctx);
    return ok;
}

static int ossl_cmac(const unsigned char *key, size_t keylen,
                     const unsigned char *in, size_t inlen,
                     unsigned char *out, size_t outcap, size_t *outlen)
{
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "grasshopper-mac", "provider=gost");
    EVP_MAC_CTX *ctx = NULL;
    int ok = 0;

    if (mac == NULL)
        return 0;
    ctx = EVP_MAC_CTX_new(mac);
    EVP_MAC_free(mac);
    if (ctx == NULL)
        return 0;
    ok = EVP_MAC_init(ctx, key, keylen, NULL)
         && (inlen == 0 || EVP_MAC_update(ctx, in, inlen))
         && EVP_MAC_final(ctx, out, outlen, outcap);
    EVP_MAC_CTX_free(ctx);
    return ok;
}

static int ossl_cipher(const char *name, int enc,
                       const unsigned char *key, const unsigned char *iv,
                       const unsigned char *in, size_t inlen,
                       unsigned char *out, size_t *outlen,
                       size_t key_mesh)
{
    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, name, "provider=gost");
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len1 = 0, len2 = 0, ok = 0;

    if (c == NULL || ctx == NULL)
        goto end;
    if (!EVP_CipherInit_ex(ctx, c, NULL, key, iv, enc))
        goto end;
    if (!EVP_CIPHER_CTX_set_padding(ctx, 0))
        goto end;
    if (key_mesh > 0) {
        size_t v = key_mesh;
        OSSL_PARAM params[2] = {
            OSSL_PARAM_construct_size_t("key-mesh", &v),
            OSSL_PARAM_construct_end()
        };
        if (!EVP_CIPHER_CTX_set_params(ctx, params))
            goto end;
    }
    if (inlen > 0 && !EVP_CipherUpdate(ctx, out, &len1, in, (int)inlen))
        goto end;
    if (!EVP_CipherFinal_ex(ctx, out + len1, &len2))
        goto end;
    *outlen = (size_t)(len1 + len2);
    ok = 1;
end:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(c);
    return ok;
}

static int ossl_mgm_enc(const unsigned char *key, const unsigned char *icn,
                        const unsigned char *aad, size_t aadlen,
                        const unsigned char *pt, size_t ptlen,
                        unsigned char *out, size_t *outlen)
{
    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, "kuznyechik-mgm", "provider=gost");
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, flen = 0, ok = 0;

    if (c == NULL || ctx == NULL)
        goto end;
    if (!EVP_EncryptInit_ex(ctx, c, NULL, NULL, NULL))
        goto end;
    if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 16, NULL))
        goto end;
    if (!EVP_EncryptInit_ex(ctx, NULL, NULL, key, icn))
        goto end;
    if (aadlen > 0 && !EVP_EncryptUpdate(ctx, NULL, &len, aad, (int)aadlen))
        goto end;
    len = 0;
    if (ptlen > 0 && !EVP_EncryptUpdate(ctx, out, &len, pt, (int)ptlen))
        goto end;
    if (!EVP_EncryptFinal_ex(ctx, out + len, &flen))
        goto end;
    if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, out + len + flen))
        goto end;
    *outlen = (size_t)(len + flen + 16);
    ok = 1;
end:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(c);
    return ok;
}

static int ossl_mgm_dec(const unsigned char *key, const unsigned char *icn,
                        const unsigned char *aad, size_t aadlen,
                        const unsigned char *ct_tag, size_t ct_tag_len,
                        unsigned char *out, size_t *outlen)
{
    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, "kuznyechik-mgm", "provider=gost");
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, flen = 0, ok = 0;
    size_t ctlen;

    if (c == NULL || ctx == NULL || ct_tag_len < 16)
        goto end;
    ctlen = ct_tag_len - 16;
    if (!EVP_DecryptInit_ex(ctx, c, NULL, NULL, NULL))
        goto end;
    if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 16, NULL))
        goto end;
    if (!EVP_DecryptInit_ex(ctx, NULL, NULL, key, icn))
        goto end;
    if (aadlen > 0 && !EVP_DecryptUpdate(ctx, NULL, &len, aad, (int)aadlen))
        goto end;
    len = 0;
    if (ctlen > 0 && !EVP_DecryptUpdate(ctx, out, &len, ct_tag, (int)ctlen))
        goto end;
    if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16,
                             (void *)(ct_tag + ctlen)))
        goto end;
    if (EVP_DecryptFinal_ex(ctx, out + len, &flen) <= 0)
        goto end;
    *outlen = (size_t)(len + flen);
    ok = 1;
end:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(c);
    return ok;
}

static int ossl_acpkm_omac_enc(const unsigned char *key, const unsigned char *ukm16,
                               const unsigned char *pt, size_t ptlen,
                               unsigned char *out, size_t *outlen)
{
    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, "kuznyechik-ctr-acpkm-omac",
                                     "provider=gost");
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    OSSL_PARAM set_p[2], get_p[2];
    int len = 0, flen = 0, ok = 0;

    if (c == NULL || ctx == NULL)
        goto end;
    if (!EVP_EncryptInit_ex(ctx, c, NULL, key, ukm16))
        goto end;
    set_p[0] = OSSL_PARAM_construct_octet_string("kdf-seed",
                                                 (void *)(ukm16 + 8), 8);
    set_p[1] = OSSL_PARAM_construct_end();
    if (!EVP_CIPHER_CTX_set_params(ctx, set_p))
        goto end;
    if (ptlen > 0 && !EVP_EncryptUpdate(ctx, out, &len, pt, (int)ptlen))
        goto end;
    if (!EVP_EncryptFinal_ex(ctx, out + len, &flen))
        goto end;
    get_p[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
                                                 out + len + flen, 16);
    get_p[1] = OSSL_PARAM_construct_end();
    if (!EVP_CIPHER_CTX_get_params(ctx, get_p))
        goto end;
    *outlen = (size_t)(len + flen + 16);
    ok = 1;
end:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(c);
    return ok;
}

static int ossl_acpkm_omac_dec(const unsigned char *key, const unsigned char *ukm16,
                               const unsigned char *ct_tag, size_t ct_tag_len,
                               unsigned char *out, size_t *outlen)
{
    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, "kuznyechik-ctr-acpkm-omac",
                                     "provider=gost");
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    OSSL_PARAM set_p[3];
    int len = 0, flen = 0, ok = 0;
    size_t ctlen;

    if (c == NULL || ctx == NULL || ct_tag_len < 16)
        goto end;
    ctlen = ct_tag_len - 16;
    if (!EVP_DecryptInit_ex(ctx, c, NULL, key, ukm16))
        goto end;
    set_p[0] = OSSL_PARAM_construct_octet_string("kdf-seed",
                                                 (void *)(ukm16 + 8), 8);
    set_p[1] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
                                                 (void *)(ct_tag + ctlen), 16);
    set_p[2] = OSSL_PARAM_construct_end();
    if (!EVP_CIPHER_CTX_set_params(ctx, set_p))
        goto end;
    if (ctlen > 0 && !EVP_DecryptUpdate(ctx, out, &len, ct_tag, (int)ctlen))
        goto end;
    if (EVP_DecryptFinal_ex(ctx, out + len, &flen) <= 0)
        goto end;
    *outlen = (size_t)(len + flen);
    ok = 1;
end:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(c);
    return ok;
}

/* =========================================================================
 * Test sections
 * ========================================================================= */

static void test_digests_and_macs(void)
{
    static const size_t digest_sizes[] = { 0, 1, 15, 16, 63, 64, 65, 128, 1024 };
    static const size_t hmac_key_sizes[] = { 0, 1, 32, 64, 100 };
    static const size_t hmac_msg_sizes[] = { 0, 1, 63, 64, 65, 200 };
    static const size_t cmac_sizes[] = { 0, 1, 15, 16, 17, 32, 33, 100, 1024 };
    unsigned char buf[1024], key[100], ossl_out[64], java_out[64];
    size_t i, j, olen = 0, jlen = 0;
    char resp[MAX_LINE_LEN], label[128];

    printf("Testing Streebog-256 / Streebog-512...\n");
    for (i = 0; i < sizeof(digest_sizes) / sizeof(digest_sizes[0]); i++) {
        size_t sz = digest_sizes[i];
        char *h;

        fill_pattern(buf, sz, (unsigned char)(0x10 + i));
        h = hex_alloc(buf, sz);

        snprintf(label, sizeof(label), "streebog256 len=%zu", sz);
        check_cond(label, ossl_digest("md_gost12_256", buf, sz, ossl_out, &olen));
        java_call(resp, sizeof(resp), "STREEBOG256 %s", h);
        if (java_expect_bytes(java_out, sizeof(java_out), &jlen, label, resp))
            check_eq(label, ossl_out, olen, java_out, jlen);

        snprintf(label, sizeof(label), "streebog512 len=%zu", sz);
        check_cond(label, ossl_digest("md_gost12_512", buf, sz, ossl_out, &olen));
        java_call(resp, sizeof(resp), "STREEBOG512 %s", h);
        if (java_expect_bytes(java_out, sizeof(java_out), &jlen, label, resp))
            check_eq(label, ossl_out, olen, java_out, jlen);

        free(h);
    }

    printf("Testing HMAC-Streebog-256 / HMAC-Streebog-512...\n");
    for (i = 0; i < sizeof(hmac_key_sizes) / sizeof(hmac_key_sizes[0]); i++) {
        size_t ksz = hmac_key_sizes[i];
        char *hk;

        fill_pattern(key, ksz, (unsigned char)(0x33 + i));
        hk = hex_alloc(key, ksz);
        for (j = 0; j < sizeof(hmac_msg_sizes) / sizeof(hmac_msg_sizes[0]); j++) {
            size_t msz = hmac_msg_sizes[j];
            char *hm;

            fill_pattern(buf, msz, (unsigned char)(0x55 + j));
            hm = hex_alloc(buf, msz);

            snprintf(label, sizeof(label), "hmac256 k=%zu m=%zu", ksz, msz);
            check_cond(label, ossl_hmac("md_gost12_256", key, ksz, buf, msz,
                                        ossl_out, sizeof(ossl_out), &olen));
            java_call(resp, sizeof(resp), "HMAC256 %s %s", hk, hm);
            if (java_expect_bytes(java_out, sizeof(java_out), &jlen, label, resp))
                check_eq(label, ossl_out, olen, java_out, jlen);

            snprintf(label, sizeof(label), "hmac512 k=%zu m=%zu", ksz, msz);
            check_cond(label, ossl_hmac("md_gost12_512", key, ksz, buf, msz,
                                        ossl_out, sizeof(ossl_out), &olen));
            java_call(resp, sizeof(resp), "HMAC512 %s %s", hk, hm);
            if (java_expect_bytes(java_out, sizeof(java_out), &jlen, label, resp))
                check_eq(label, ossl_out, olen, java_out, jlen);

            free(hm);
        }
        free(hk);
    }

    printf("Testing CMAC-Kuznyechik (grasshopper-mac)...\n");
    fill_pattern(key, 32, 0x7a);
    {
        char *hk = hex_alloc(key, 32);

        for (i = 0; i < sizeof(cmac_sizes) / sizeof(cmac_sizes[0]); i++) {
            size_t sz = cmac_sizes[i];
            char *hm;

            fill_pattern(buf, sz, (unsigned char)(0x21 + i));
            hm = hex_alloc(buf, sz);
            snprintf(label, sizeof(label), "cmac len=%zu", sz);
            check_cond(label, ossl_cmac(key, 32, buf, sz, ossl_out,
                                        sizeof(ossl_out), &olen));
            java_call(resp, sizeof(resp), "CMAC %s %s", hk, hm);
            if (java_expect_bytes(java_out, sizeof(java_out), &jlen, label, resp))
                check_eq(label, ossl_out, olen, java_out, jlen);
            free(hm);
        }
        free(hk);
    }
}

static void test_kuznyechik_modes(void)
{
    static const size_t blk_sizes[] = { 16, 32, 64, 256 };
    static const size_t str_sizes[] = { 1, 15, 16, 17, 67, 257 };
    unsigned char key[32], iv16[16], iv8[8];
    unsigned char pt[512], ossl_ct[512], java_ct[512], dec[512];
    size_t i, olen = 0, jlen = 0, dlen = 0;
    char resp[MAX_LINE_LEN], label[128];
    char *hk, *hiv16, *hiv8;

    fill_pattern(key, sizeof(key), 0x42);
    fill_pattern(iv16, sizeof(iv16), 0x99);
    fill_pattern(iv8, sizeof(iv8), 0x61);
    hk = hex_alloc(key, sizeof(key));
    hiv16 = hex_alloc(iv16, sizeof(iv16));
    hiv8 = hex_alloc(iv8, sizeof(iv8));

    printf("Testing Kuznyechik ECB / CBC / CFB / CTR / OFB...\n");
    for (i = 0; i < sizeof(blk_sizes) / sizeof(blk_sizes[0]); i++) {
        size_t sz = blk_sizes[i];
        char *hpt, *hct;

        fill_pattern(pt, sz, (unsigned char)(0x11 + i));
        hpt = hex_alloc(pt, sz);

        /* ECB */
        snprintf(label, sizeof(label), "kuz-ecb enc len=%zu", sz);
        check_cond(label, ossl_cipher("grasshopper-ecb", 1, key, NULL, pt, sz,
                                      ossl_ct, &olen, 0));
        java_call(resp, sizeof(resp), "KUZ_ECB_ENC %s %s", hk, hpt);
        if (java_expect_bytes(java_ct, sizeof(java_ct), &jlen, label, resp))
            check_eq(label, ossl_ct, olen, java_ct, jlen);
        hct = hex_alloc(ossl_ct, olen);
        snprintf(label, sizeof(label), "kuz-ecb dec(java) len=%zu", sz);
        java_call(resp, sizeof(resp), "KUZ_ECB_DEC %s %s", hk, hct);
        if (java_expect_bytes(dec, sizeof(dec), &dlen, label, resp))
            check_eq(label, pt, sz, dec, dlen);
        snprintf(label, sizeof(label), "kuz-ecb dec(ossl) len=%zu", sz);
        check_cond(label, ossl_cipher("grasshopper-ecb", 0, key, NULL,
                                      java_ct, jlen, dec, &dlen, 0));
        check_eq(label, dec, dlen, pt, sz);
        free(hct);

        /* CBC (no padding) */
        snprintf(label, sizeof(label), "kuz-cbc enc len=%zu", sz);
        check_cond(label, ossl_cipher("grasshopper-cbc", 1, key, iv16, pt, sz,
                                      ossl_ct, &olen, 0));
        java_call(resp, sizeof(resp), "KUZ_CBC_ENC %s %s %s", hk, hiv16, hpt);
        if (java_expect_bytes(java_ct, sizeof(java_ct), &jlen, label, resp))
            check_eq(label, ossl_ct, olen, java_ct, jlen);
        hct = hex_alloc(ossl_ct, olen);
        snprintf(label, sizeof(label), "kuz-cbc dec(java) len=%zu", sz);
        java_call(resp, sizeof(resp), "KUZ_CBC_DEC %s %s %s", hk, hiv16, hct);
        if (java_expect_bytes(dec, sizeof(dec), &dlen, label, resp))
            check_eq(label, pt, sz, dec, dlen);
        snprintf(label, sizeof(label), "kuz-cbc dec(ossl) len=%zu", sz);
        check_cond(label, ossl_cipher("grasshopper-cbc", 0, key, iv16,
                                      java_ct, jlen, dec, &dlen, 0));
        check_eq(label, dec, dlen, pt, sz);
        free(hct);

        free(hpt);
    }

    for (i = 0; i < sizeof(str_sizes) / sizeof(str_sizes[0]); i++) {
        size_t sz = str_sizes[i];
        char *hpt, *hct;

        fill_pattern(pt, sz, (unsigned char)(0x81 + i));
        hpt = hex_alloc(pt, sz);

        /* CFB */
        snprintf(label, sizeof(label), "kuz-cfb enc len=%zu", sz);
        check_cond(label, ossl_cipher("grasshopper-cfb", 1, key, iv16, pt, sz,
                                      ossl_ct, &olen, 0));
        java_call(resp, sizeof(resp), "KUZ_CFB_ENC %s %s %s", hk, hiv16, hpt);
        if (java_expect_bytes(java_ct, sizeof(java_ct), &jlen, label, resp))
            check_eq(label, ossl_ct, olen, java_ct, jlen);
        hct = hex_alloc(ossl_ct, olen);
        snprintf(label, sizeof(label), "kuz-cfb dec(java) len=%zu", sz);
        java_call(resp, sizeof(resp), "KUZ_CFB_DEC %s %s %s", hk, hiv16, hct);
        if (java_expect_bytes(dec, sizeof(dec), &dlen, label, resp))
            check_eq(label, pt, sz, dec, dlen);
        snprintf(label, sizeof(label), "kuz-cfb dec(ossl) len=%zu", sz);
        check_cond(label, ossl_cipher("grasshopper-cfb", 0, key, iv16,
                                      java_ct, jlen, dec, &dlen, 0));
        check_eq(label, dec, dlen, pt, sz);
        free(hct);

        /* CTR */
        snprintf(label, sizeof(label), "kuz-ctr len=%zu", sz);
        check_cond(label, ossl_cipher("grasshopper-ctr", 1, key, iv8, pt, sz,
                                      ossl_ct, &olen, 0));
        java_call(resp, sizeof(resp), "KUZ_CTR %s %s %s", hk, hiv8, hpt);
        if (java_expect_bytes(java_ct, sizeof(java_ct), &jlen, label, resp))
            check_eq(label, ossl_ct, olen, java_ct, jlen);
        snprintf(label, sizeof(label), "kuz-ctr dec(ossl) len=%zu", sz);
        check_cond(label, ossl_cipher("grasshopper-ctr", 0, key, iv8,
                                      java_ct, jlen, dec, &dlen, 0));
        check_eq(label, dec, dlen, pt, sz);

        /* OFB */
        snprintf(label, sizeof(label), "kuz-ofb len=%zu", sz);
        check_cond(label, ossl_cipher("grasshopper-ofb", 1, key, iv16, pt, sz,
                                      ossl_ct, &olen, 0));
        java_call(resp, sizeof(resp), "KUZ_OFB %s %s %s", hk, hiv16, hpt);
        if (java_expect_bytes(java_ct, sizeof(java_ct), &jlen, label, resp))
            check_eq(label, ossl_ct, olen, java_ct, jlen);
        snprintf(label, sizeof(label), "kuz-ofb dec(ossl) len=%zu", sz);
        check_cond(label, ossl_cipher("grasshopper-ofb", 0, key, iv16,
                                      java_ct, jlen, dec, &dlen, 0));
        check_eq(label, dec, dlen, pt, sz);

        free(hpt);
    }

    free(hk);
    free(hiv16);
    free(hiv8);
}

static void test_mgm(void)
{
    static const size_t aad_sizes[] = { 0, 1, 15, 16, 17, 41, 100 };
    static const size_t pt_sizes[] = { 0, 1, 16, 17, 67 };
    unsigned char key[32], icn[16], aad[128], pt[128];
    unsigned char ossl_out[256], java_out[256], dec[256], bad[256];
    size_t i, j, olen = 0, jlen = 0, dlen = 0;
    char resp[MAX_LINE_LEN], label[128];

    printf("Testing Kuznyechik MGM (RFC 9058)...\n");
    for (i = 0; i < sizeof(aad_sizes) / sizeof(aad_sizes[0]); i++) {
        for (j = 0; j < sizeof(pt_sizes) / sizeof(pt_sizes[0]); j++) {
            size_t alen = aad_sizes[i];
            size_t plen = pt_sizes[j];
            char *hk, *hicn, *haad, *hpt, *hct, *hbad;

            if (alen == 0 && plen == 0)
                continue; /* disallowed by RFC 9058 section 6 */

            fill_pattern(key, sizeof(key), (unsigned char)(0x20 + i + j));
            fill_pattern(icn, sizeof(icn), (unsigned char)(0xa0 + i * 7 + j));
            icn[0] &= 0x7f; /* RFC 9058 section 3: MSB of ICN is 0 */
            fill_pattern(aad, alen, (unsigned char)(0x30 + i));
            fill_pattern(pt, plen, (unsigned char)(0x70 + j));

            hk = hex_alloc(key, sizeof(key));
            hicn = hex_alloc(icn, sizeof(icn));
            haad = hex_alloc(aad, alen);
            hpt = hex_alloc(pt, plen);

            snprintf(label, sizeof(label), "mgm enc aad=%zu pt=%zu", alen, plen);
            check_cond(label, ossl_mgm_enc(key, icn, aad, alen, pt, plen,
                                           ossl_out, &olen));
            java_call(resp, sizeof(resp), "KUZ_MGM_ENC %s %s %s %s",
                      hk, hicn, haad, hpt);
            if (java_expect_bytes(java_out, sizeof(java_out), &jlen, label, resp))
                check_eq(label, ossl_out, olen, java_out, jlen);

            hct = hex_alloc(ossl_out, olen);
            snprintf(label, sizeof(label), "mgm dec(java) aad=%zu pt=%zu", alen, plen);
            java_call(resp, sizeof(resp), "KUZ_MGM_DEC %s %s %s %s",
                      hk, hicn, haad, hct);
            if (java_expect_bytes(dec, sizeof(dec), &dlen, label, resp))
                check_eq(label, pt, plen, dec, dlen);

            snprintf(label, sizeof(label), "mgm dec(ossl) aad=%zu pt=%zu", alen, plen);
            check_cond(label, ossl_mgm_dec(key, icn, aad, alen, java_out, jlen,
                                           dec, &dlen));
            check_eq(label, dec, dlen, pt, plen);

            /* Tampered tag rejection in both directions */
            memcpy(bad, ossl_out, olen);
            bad[olen - 1] ^= 0x01;
            snprintf(label, sizeof(label), "mgm tamper(ossl) aad=%zu pt=%zu",
                     alen, plen);
            check_cond(label, !ossl_mgm_dec(key, icn, aad, alen, bad, olen,
                                            dec, &dlen));
            hbad = hex_alloc(bad, olen);
            snprintf(label, sizeof(label), "mgm tamper(java) aad=%zu pt=%zu",
                     alen, plen);
            java_call(resp, sizeof(resp), "KUZ_MGM_DEC %s %s %s %s",
                      hk, hicn, haad, hbad);
            check_cond(label, strcmp(resp, "BADTAG") == 0);

            free(hk);
            free(hicn);
            free(haad);
            free(hpt);
            free(hct);
            free(hbad);
        }
    }
}

static void test_ctr_acpkm(void)
{
    static const struct {
        size_t section;
        size_t len;
    } acpkm_cases[] = {
        { 32, 1 },
        { 32, 31 },
        { 32, 32 },
        { 32, 33 },
        { 32, 96 },
        { 32, 100 },
        { 4096, 5000 },
    };
    static const size_t omac_sizes[] = { 1, 16, 17, 67, 1024 };
    unsigned char key[32], iv8[8], ukm16[16];
    unsigned char pt[5000], ossl_out[5024], java_out[5024], dec[5024], bad[5024];
    size_t i, olen = 0, jlen = 0, dlen = 0;
    char resp[MAX_LINE_LEN], label[128];
    char *hk, *hiv8, *hukm;

    fill_pattern(key, sizeof(key), 0xc3);
    fill_pattern(iv8, sizeof(iv8), 0x19);
    fill_pattern(ukm16, sizeof(ukm16), 0x5c);
    hk = hex_alloc(key, sizeof(key));
    hiv8 = hex_alloc(iv8, sizeof(iv8));
    hukm = hex_alloc(ukm16, sizeof(ukm16));

    printf("Testing Kuznyechik CTR-ACPKM / CTR-ACPKM-OMAC...\n");
    for (i = 0; i < sizeof(acpkm_cases) / sizeof(acpkm_cases[0]); i++) {
        size_t sec = acpkm_cases[i].section;
        size_t sz = acpkm_cases[i].len;
        char *hpt;

        fill_pattern(pt, sz, (unsigned char)(0x2a + i));
        hpt = hex_alloc(pt, sz);
        snprintf(label, sizeof(label), "ctr-acpkm sec=%zu len=%zu", sec, sz);
        check_cond(label, ossl_cipher("kuznyechik-ctr-acpkm", 1, key, iv8,
                                      pt, sz, ossl_out, &olen, sec));
        java_call(resp, sizeof(resp), "KUZ_CTR_ACPKM %s %s %zu %s",
                  hk, hiv8, sec, hpt);
        if (java_expect_bytes(java_out, sizeof(java_out), &jlen, label, resp))
            check_eq(label, ossl_out, olen, java_out, jlen);
        free(hpt);
    }

    for (i = 0; i < sizeof(omac_sizes) / sizeof(omac_sizes[0]); i++) {
        size_t sz = omac_sizes[i];
        char *hpt, *hct, *hbad;

        fill_pattern(pt, sz, (unsigned char)(0x4e + i));
        hpt = hex_alloc(pt, sz);

        snprintf(label, sizeof(label), "ctr-acpkm-omac enc len=%zu", sz);
        check_cond(label, ossl_acpkm_omac_enc(key, ukm16, pt, sz,
                                              ossl_out, &olen));
        java_call(resp, sizeof(resp), "KUZ_CTR_ACPKM_OMAC_ENC %s %s 262144 %s",
                  hk, hukm, hpt);
        if (java_expect_bytes(java_out, sizeof(java_out), &jlen, label, resp))
            check_eq(label, ossl_out, olen, java_out, jlen);

        hct = hex_alloc(ossl_out, olen);
        snprintf(label, sizeof(label), "ctr-acpkm-omac dec(java) len=%zu", sz);
        java_call(resp, sizeof(resp), "KUZ_CTR_ACPKM_OMAC_DEC %s %s 262144 %s",
                  hk, hukm, hct);
        if (java_expect_bytes(dec, sizeof(dec), &dlen, label, resp))
            check_eq(label, pt, sz, dec, dlen);

        snprintf(label, sizeof(label), "ctr-acpkm-omac dec(ossl) len=%zu", sz);
        check_cond(label, ossl_acpkm_omac_dec(key, ukm16, java_out, jlen,
                                              dec, &dlen));
        check_eq(label, dec, dlen, pt, sz);

        memcpy(bad, ossl_out, olen);
        bad[olen - 1] ^= 0x80;
        snprintf(label, sizeof(label), "ctr-acpkm-omac tamper(ossl) len=%zu", sz);
        check_cond(label, !ossl_acpkm_omac_dec(key, ukm16, bad, olen,
                                               dec, &dlen));
        hbad = hex_alloc(bad, olen);
        snprintf(label, sizeof(label), "ctr-acpkm-omac tamper(java) len=%zu", sz);
        java_call(resp, sizeof(resp), "KUZ_CTR_ACPKM_OMAC_DEC %s %s 262144 %s",
                  hk, hukm, hbad);
        check_cond(label, strcmp(resp, "BADTAG") == 0);

        free(hpt);
        free(hct);
        free(hbad);
    }

    free(hk);
    free(hiv8);
    free(hukm);
}

static EVP_PKEY *ossl_keygen(const char *alg, const char *paramset)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, "provider=gost");
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[2];

    if (ctx == NULL)
        return NULL;
    params[0] = OSSL_PARAM_construct_utf8_string("paramset",
                                                 (char *)paramset, 0);
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_keygen_init(ctx) <= 0
        || EVP_PKEY_CTX_set_params(ctx, params) <= 0
        || EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static int ossl_export_spki(EVP_PKEY *pkey, unsigned char *out,
                            size_t cap, size_t *outlen)
{
    int len = i2d_PUBKEY(pkey, NULL);
    unsigned char *p = out;

    if (len <= 0 || (size_t)len > cap)
        return 0;
    *outlen = (size_t)i2d_PUBKEY(pkey, &p);
    return *outlen == (size_t)len;
}

static int ossl_export_pkcs8(EVP_PKEY *pkey, unsigned char *out,
                             size_t cap, size_t *outlen)
{
    PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(pkey);
    unsigned char *p = out;
    int len;

    if (p8 == NULL)
        return 0;
    len = i2d_PKCS8_PRIV_KEY_INFO(p8, NULL);
    if (len <= 0 || (size_t)len > cap) {
        PKCS8_PRIV_KEY_INFO_free(p8);
        return 0;
    }
    *outlen = (size_t)i2d_PKCS8_PRIV_KEY_INFO(p8, &p);
    PKCS8_PRIV_KEY_INFO_free(p8);
    return *outlen == (size_t)len;
}

static EVP_PKEY *ossl_import_spki(const unsigned char *der, size_t len)
{
    const unsigned char *p = der;
    return d2i_PUBKEY(NULL, &p, (long)len);
}

static EVP_PKEY *ossl_import_pkcs8(const unsigned char *der, size_t len)
{
    const unsigned char *p = der;
    return d2i_AutoPrivateKey(NULL, &p, (long)len);
}

static int ossl_sign(EVP_PKEY *pkey, const char *mdname,
                     const unsigned char *msg, size_t msglen,
                     unsigned char *sig, size_t *siglen)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_MD *md = EVP_MD_fetch(NULL, mdname, "provider=gost");
    int ok = 0;

    if (ctx == NULL || md == NULL)
        goto end;
    ok = EVP_DigestSignInit_ex(ctx, NULL, EVP_MD_get0_name(md), NULL,
                               "provider=gost", pkey, NULL)
         && EVP_DigestSign(ctx, sig, siglen, msg, msglen);
end:
    EVP_MD_free(md);
    EVP_MD_CTX_free(ctx);
    return ok;
}

static int ossl_verify(EVP_PKEY *pkey, const char *mdname,
                       const unsigned char *msg, size_t msglen,
                       const unsigned char *sig, size_t siglen)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_MD *md = EVP_MD_fetch(NULL, mdname, "provider=gost");
    int ok = 0;

    if (ctx == NULL || md == NULL)
        goto end;
    ok = EVP_DigestVerifyInit_ex(ctx, NULL, EVP_MD_get0_name(md), NULL,
                                 "provider=gost", pkey, NULL)
         && EVP_DigestVerify(ctx, sig, siglen, msg, msglen) == 1;
end:
    EVP_MD_free(md);
    EVP_MD_CTX_free(ctx);
    return ok;
}

static int ossl_derive(EVP_PKEY *own, EVP_PKEY *peer,
                       const unsigned char *ukm, size_t ukmlen,
                       unsigned char *out, size_t outcap, size_t *outlen)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(own, NULL);
    OSSL_PARAM params[2];
    int ok = 0;

    if (ctx == NULL)
        return 0;
    if (EVP_PKEY_derive_init(ctx) <= 0
        || EVP_PKEY_derive_set_peer(ctx, peer) <= 0)
        goto end;
    if (ukm != NULL && ukmlen > 0) {
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_EXCHANGE_PARAM_KDF_UKM, (void *)ukm, ukmlen);
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_CTX_set_params(ctx, params) <= 0)
            goto end;
    }
    *outlen = outcap;
    ok = EVP_PKEY_derive(ctx, out, outlen) > 0;
end:
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

static void test_sign_and_derive(void)
{
    static const struct {
        const char *java_curve;
        const char *ossl_alg;
        const char *paramset;
        const char *mdname;
        size_t siglen;
    } curves[] = {
        { "cryptoProA", "gost2012_256", "A",   "md_gost12_256", 64 },
        { "cryptoProB", "gost2012_256", "B",   "md_gost12_256", 64 },
        { "cryptoProC", "gost2012_256", "C",   "md_gost12_256", 64 },
        { "tc26a256",   "gost2012_256", "TCA", "md_gost12_256", 64 },
        { "tc26a512",   "gost2012_512", "A",   "md_gost12_512", 128 },
        { "tc26b512",   "gost2012_512", "B",   "md_gost12_512", 128 },
        { "tc26c512",   "gost2012_512", "C",   "md_gost12_512", 128 },
    };
    static const size_t msg_sizes[] = { 0, 1, 65, 300 };
    static const unsigned char ukm[8] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08
    };
    unsigned char msg[300], sig[128], bad_sig[128];
    unsigned char ossl_spki[512], ossl_p8[512], java_spki[512], java_p8[512];
    unsigned char sec_oa[64], sec_ob[64], sec_ja[64], sec_jb[64];
    size_t i, j;
    char resp[MAX_LINE_LEN], label[128];
    char *hukm = hex_alloc(ukm, sizeof(ukm));

    printf("Testing GOST R 34.10-2012 keys, sign/verify, ECDH & VKO-256...\n");
    for (i = 0; i < sizeof(curves) / sizeof(curves[0]); i++) {
        const char *cname = curves[i].java_curve;
        EVP_PKEY *okey = ossl_keygen(curves[i].ossl_alg, curves[i].paramset);
        EVP_PKEY *jpub = NULL, *jpriv = NULL;
        size_t o_spki_len = 0, o_p8_len = 0, j_spki_len = 0, j_p8_len = 0;
        size_t s_oa = 0, s_ob = 0, s_ja = 0, s_jb = 0;
        char *sp, *hok_spki, *hok_p8, *hjk_spki, *hjk_p8;

        snprintf(label, sizeof(label), "%s ossl keygen", cname);
        check_cond(label, okey != NULL);
        if (okey == NULL)
            continue;
        check_cond(label, ossl_export_spki(okey, ossl_spki, sizeof(ossl_spki), &o_spki_len));
        check_cond(label, ossl_export_pkcs8(okey, ossl_p8, sizeof(ossl_p8), &o_p8_len));

        /* Java keygen -> import into OpenSSL */
        java_call(resp, sizeof(resp), "KEYGEN %s", cname);
        snprintf(label, sizeof(label), "%s java keygen", cname);
        if (strncmp(resp, "OK ", 3) != 0) {
            fprintf(stderr, "FAIL [%s]: %s\n", label, resp);
            g_failures++;
            EVP_PKEY_free(okey);
            continue;
        }
        sp = strchr(resp + 3, ' ');
        if (sp == NULL) {
            fprintf(stderr, "FAIL [%s]: missing pkcs8 token\n", label);
            g_failures++;
            EVP_PKEY_free(okey);
            continue;
        }
        *sp = '\0';
        check_cond(label, hex_decode(resp + 3, java_spki, sizeof(java_spki), &j_spki_len));
        check_cond(label, hex_decode(sp + 1, java_p8, sizeof(java_p8), &j_p8_len));
        jpub = ossl_import_spki(java_spki, j_spki_len);
        jpriv = ossl_import_pkcs8(java_p8, j_p8_len);
        snprintf(label, sizeof(label), "%s import java spki/pkcs8", cname);
        check_cond(label, jpub != NULL && jpriv != NULL);

        hok_spki = hex_alloc(ossl_spki, o_spki_len);
        hok_p8 = hex_alloc(ossl_p8, o_p8_len);
        hjk_spki = hex_alloc(java_spki, j_spki_len);
        hjk_p8 = hex_alloc(java_p8, j_p8_len);

        for (j = 0; j < sizeof(msg_sizes) / sizeof(msg_sizes[0]); j++) {
            size_t msz = msg_sizes[j];
            size_t siglen = curves[i].siglen;
            char *hmsg, *hsig, *hbad;

            fill_pattern(msg, msz, (unsigned char)(0x60 + i * 3 + j));
            hmsg = hex_alloc(msg, msz);

            /* OpenSSL sign -> Java verify */
            snprintf(label, sizeof(label), "%s sign(ossl)->verify(java) len=%zu",
                     cname, msz);
            check_cond(label, ossl_sign(okey, curves[i].mdname, msg, msz, sig, &siglen));
            hsig = hex_alloc(sig, siglen);
            java_call(resp, sizeof(resp), "VERIFY %s %s %s", hok_spki, hmsg, hsig);
            check_cond(label, strcmp(resp, "OK VALID") == 0);

            memcpy(bad_sig, sig, siglen);
            bad_sig[siglen - 1] ^= 0x01;
            hbad = hex_alloc(bad_sig, siglen);
            snprintf(label, sizeof(label), "%s tamper(java) len=%zu", cname, msz);
            java_call(resp, sizeof(resp), "VERIFY %s %s %s", hok_spki, hmsg, hbad);
            check_cond(label, strcmp(resp, "OK INVALID") == 0);
            free(hsig);
            free(hbad);

            /* Java sign -> OpenSSL verify */
            if (jpub != NULL) {
                size_t jsiglen = 0;

                snprintf(label, sizeof(label), "%s sign(java)->verify(ossl) len=%zu",
                         cname, msz);
                java_call(resp, sizeof(resp), "SIGN %s %s", hjk_p8, hmsg);
                if (java_expect_bytes(sig, sizeof(sig), &jsiglen, label, resp)) {
                    check_cond(label, ossl_verify(jpub, curves[i].mdname,
                                                  msg, msz, sig, jsiglen));
                    memcpy(bad_sig, sig, jsiglen);
                    bad_sig[0] ^= 0x01;
                    snprintf(label, sizeof(label), "%s tamper(ossl) len=%zu",
                             cname, msz);
                    check_cond(label, !ossl_verify(jpub, curves[i].mdname,
                                                   msg, msz, bad_sig, jsiglen));
                }
            }
            free(hmsg);
        }

        if (jpub != NULL && jpriv != NULL) {
            /* Raw ECDH across all 4 combinations */
            snprintf(label, sizeof(label), "%s ecdh raw", cname);
            check_cond(label, ossl_derive(okey, jpub, NULL, 0,
                                          sec_oa, sizeof(sec_oa), &s_oa));
            check_cond(label, ossl_derive(jpriv, okey, NULL, 0,
                                          sec_ob, sizeof(sec_ob), &s_ob));
            java_call(resp, sizeof(resp), "ECDH_RAW %s %s", hok_p8, hjk_spki);
            if (java_expect_bytes(sec_ja, sizeof(sec_ja), &s_ja, label, resp))
                check_eq(label, sec_oa, s_oa, sec_ja, s_ja);
            java_call(resp, sizeof(resp), "ECDH_RAW %s %s", hjk_p8, hok_spki);
            if (java_expect_bytes(sec_jb, sizeof(sec_jb), &s_jb, label, resp))
                check_eq(label, sec_ob, s_ob, sec_jb, s_jb);
            check_eq(label, sec_oa, s_oa, sec_ob, s_ob);

            /* VKO-256 (8-byte LE UKM) across all 4 combinations */
            snprintf(label, sizeof(label), "%s vko256", cname);
            check_cond(label, ossl_derive(okey, jpub, ukm, sizeof(ukm),
                                          sec_oa, sizeof(sec_oa), &s_oa));
            check_cond(label, ossl_derive(jpriv, okey, ukm, sizeof(ukm),
                                          sec_ob, sizeof(sec_ob), &s_ob));
            java_call(resp, sizeof(resp), "VKO256 %s %s %s", hok_p8, hjk_spki, hukm);
            if (java_expect_bytes(sec_ja, sizeof(sec_ja), &s_ja, label, resp))
                check_eq(label, sec_oa, s_oa, sec_ja, s_ja);
            java_call(resp, sizeof(resp), "VKO256 %s %s %s", hjk_p8, hok_spki, hukm);
            if (java_expect_bytes(sec_jb, sizeof(sec_jb), &s_jb, label, resp))
                check_eq(label, sec_ob, s_ob, sec_jb, s_jb);
            check_eq(label, sec_oa, s_oa, sec_ob, s_ob);
        }

        free(hok_spki);
        free(hok_p8);
        free(hjk_spki);
        free(hjk_p8);
        EVP_PKEY_free(jpriv);
        EVP_PKEY_free(jpub);
        EVP_PKEY_free(okey);
    }
    free(hukm);
}

static void test_kexp15_kdf_pbkdf2(void)
{
    static const size_t secret_sizes[] = { 1, 16, 32, 65 };
    unsigned char k_mac[32], k_enc[32], iv8[8], secret[128];
    unsigned char mac_in[136], mac_out[16], ctr_in[144], ossl_sexp[144], java_sexp[144];
    unsigned char restored[144];
    size_t i, mlen = 0, clen = 0, jlen = 0, rlen = 0;
    char resp[MAX_LINE_LEN], label[128];
    char *hkm, *hke, *hiv;

    printf("Testing KExp15 / KImp15 (RFC 9189)...\n");
    fill_pattern(k_mac, sizeof(k_mac), 0x11);
    fill_pattern(k_enc, sizeof(k_enc), 0x22);
    fill_pattern(iv8, sizeof(iv8), 0x55);
    hkm = hex_alloc(k_mac, sizeof(k_mac));
    hke = hex_alloc(k_enc, sizeof(k_enc));
    hiv = hex_alloc(iv8, sizeof(iv8));

    for (i = 0; i < sizeof(secret_sizes) / sizeof(secret_sizes[0]); i++) {
        size_t sz = secret_sizes[i];
        char *hs, *hsexp;

        fill_pattern(secret, sz, (unsigned char)(0xab + i));
        memcpy(mac_in, iv8, 8);
        memcpy(mac_in + 8, secret, sz);
        snprintf(label, sizeof(label), "kexp15 len=%zu", sz);
        check_cond(label, ossl_cmac(k_mac, 32, mac_in, 8 + sz,
                                    mac_out, sizeof(mac_out), &mlen)
                          && mlen == 16);
        memcpy(ctr_in, secret, sz);
        memcpy(ctr_in + sz, mac_out, 16);
        check_cond(label, ossl_cipher("grasshopper-ctr", 1, k_enc, iv8,
                                      ctr_in, sz + 16, ossl_sexp, &clen, 0));

        hs = hex_alloc(secret, sz);
        java_call(resp, sizeof(resp), "KEXP15 %s %s %s %s", hkm, hke, hiv, hs);
        if (java_expect_bytes(java_sexp, sizeof(java_sexp), &jlen, label, resp))
            check_eq(label, ossl_sexp, clen, java_sexp, jlen);

        hsexp = hex_alloc(ossl_sexp, clen);
        snprintf(label, sizeof(label), "kimp15 len=%zu", sz);
        java_call(resp, sizeof(resp), "KIMP15 %s %s %s %s", hkm, hke, hiv, hsexp);
        if (java_expect_bytes(restored, sizeof(restored), &rlen, label, resp))
            check_eq(label, secret, sz, restored, rlen);

        ossl_sexp[clen - 1] ^= 0x01;
        free(hsexp);
        hsexp = hex_alloc(ossl_sexp, clen);
        snprintf(label, sizeof(label), "kimp15 tamper len=%zu", sz);
        java_call(resp, sizeof(resp), "KIMP15 %s %s %s %s", hkm, hke, hiv, hsexp);
        check_cond(label, strcmp(resp, "BADTAG") == 0);

        free(hs);
        free(hsexp);
    }
    free(hkm);
    free(hke);
    free(hiv);

    printf("Testing KDF_TREE_GOSTR3411_2012_256...\n");
    {
        static const struct {
            const char *lbl;
            size_t lbl_len;
            const char *seed;
            size_t seed_len;
            int count;
            int keylen;
        } kdf_cases[] = {
            { "\x26\xbd\xb8\x78", 4, "\xaf\x21\x43\x41\x45\x65\x63\x78", 8, 2, 32 },
            { "kdf tree", 8, "seed1234", 8, 2, 32 },
            { "test", 4, "", 0, 1, 32 },
            { "multi", 5, "\x01\x02\x03", 3, 3, 16 },
        };
        unsigned char kin[32], oout[128], jout[128];
        char *hkin;

        fill_pattern(kin, sizeof(kin), 0x07);
        hkin = hex_alloc(kin, sizeof(kin));
        for (i = 0; i < sizeof(kdf_cases) / sizeof(kdf_cases[0]); i++) {
            size_t outlen = (size_t)(kdf_cases[i].count * kdf_cases[i].keylen);
            EVP_KDF *kdf;
            EVP_KDF_CTX *kctx;
            int derived;
            OSSL_PARAM params[4];
            char *hlbl = hex_alloc((const unsigned char *)kdf_cases[i].lbl,
                                   kdf_cases[i].lbl_len);
            char *hseed = hex_alloc((const unsigned char *)kdf_cases[i].seed,
                                    kdf_cases[i].seed_len);

            ERR_clear_error();
            kdf = EVP_KDF_fetch(NULL, "kdf-tree-gostr3411-2012-256",
                                "provider=gost");
            kctx = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
            EVP_KDF_free(kdf);
            snprintf(label, sizeof(label),
                     "kdf_tree case=%zu (seed=%zu bytes, output=%zu bytes)",
                     i, kdf_cases[i].seed_len, outlen);
            params[0] = OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_KEY, kin, sizeof(kin));
            params[1] = OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_LABEL, (void *)kdf_cases[i].lbl,
                kdf_cases[i].lbl_len);
            params[2] = OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_SEED, (void *)kdf_cases[i].seed,
                kdf_cases[i].seed_len);
            params[3] = OSSL_PARAM_construct_end();
            derived = kctx != NULL
                      && EVP_KDF_derive(kctx, oout, outlen, params) > 0;
            check_cond(label, derived);
            if (!derived) {
                fprintf(stderr, "  OpenSSL %s failed\n", kctx != NULL
                        ? "EVP_KDF_derive" : "KDF fetch or context creation");
                if (ERR_peek_error() != 0)
                    ERR_print_errors_fp(stderr);
                else
                    fprintf(stderr, "  OpenSSL error queue is empty\n");
            }
            EVP_KDF_CTX_free(kctx);

            java_call(resp, sizeof(resp), "KDF_TREE %s %s %s %d %d",
                      hkin, hlbl, hseed, kdf_cases[i].count,
                      kdf_cases[i].keylen);
            if (java_expect_bytes(jout, sizeof(jout), &jlen, label, resp)
                && derived)
                check_eq(label, oout, outlen, jout, jlen);
            free(hlbl);
            free(hseed);
        }
        free(hkin);
    }

    printf("Testing PBKDF2-HMAC-Streebog-256 / -512...\n");
    {
        static const struct {
            const char *pass;
            const char *salt;
            int iter;
            int dklen;
        } pbkdf2_cases[] = {
            { "", "", 1, 32 },
            { "password", "salt", 1, 64 },
            { "password", "salt", 2, 64 },
            { "p@ssw0rd-1234567890-long-passphrase", "0123456789abcdef", 100, 80 },
            { "gost", "pepper", 10, 16 },
        };
        unsigned char odk[128], jdk[128];
        EVP_MD *md256 = EVP_MD_fetch(NULL, "md_gost12_256", "provider=gost");
        EVP_MD *md512 = EVP_MD_fetch(NULL, "md_gost12_512", "provider=gost");

        check_cond("fetch md_gost12_256/512 for PBKDF2",
                   md256 != NULL && md512 != NULL);
        for (i = 0; i < sizeof(pbkdf2_cases) / sizeof(pbkdf2_cases[0]); i++) {
            const char *pass = pbkdf2_cases[i].pass;
            const char *salt = pbkdf2_cases[i].salt;
            size_t plen = strlen(pass);
            size_t slen = strlen(salt);
            int iter = pbkdf2_cases[i].iter;
            int dklen = pbkdf2_cases[i].dklen;
            char *hp = hex_alloc((const unsigned char *)pass, plen);
            char *hs = hex_alloc((const unsigned char *)salt, slen);

            snprintf(label, sizeof(label), "pbkdf2-256 case=%zu", i);
            check_cond(label, md256 != NULL
                              && PKCS5_PBKDF2_HMAC(pass, (int)plen,
                                                   (const unsigned char *)salt,
                                                   (int)slen, iter, md256,
                                                   dklen, odk) == 1);
            java_call(resp, sizeof(resp), "PBKDF2_256 %s %s %d %d",
                      hp, hs, iter, dklen);
            if (java_expect_bytes(jdk, sizeof(jdk), &jlen, label, resp))
                check_eq(label, odk, (size_t)dklen, jdk, jlen);

            snprintf(label, sizeof(label), "pbkdf2-512 case=%zu", i);
            check_cond(label, md512 != NULL
                              && PKCS5_PBKDF2_HMAC(pass, (int)plen,
                                                   (const unsigned char *)salt,
                                                   (int)slen, iter, md512,
                                                   dklen, odk) == 1);
            java_call(resp, sizeof(resp), "PBKDF2_512 %s %s %d %d",
                      hp, hs, iter, dklen);
            if (java_expect_bytes(jdk, sizeof(jdk), &jlen, label, resp))
                check_eq(label, odk, (size_t)dklen, jdk, jlen);

            free(hp);
            free(hs);
        }
        EVP_MD_free(md256);
        EVP_MD_free(md512);
    }
}

int main(void)
{
    const char *java_bin = getenv("JAVA_PROGRAM");
    const char *classpath = getenv("CRYPTO_GOST_CLASSES");

    if (java_bin == NULL || java_bin[0] == '\0')
        java_bin = "java";
    if (classpath == NULL || classpath[0] == '\0')
        die("CRYPTO_GOST_CLASSES environment variable is not set");

    if (!java_start(java_bin, classpath))
        die("failed to start %s -cp %s CrossCryptoGost", java_bin, classpath);

    test_digests_and_macs();
    test_kuznyechik_modes();
    test_mgm();
    test_ctr_acpkm();
    test_sign_and_derive();
    test_kexp15_kdf_pbkdf2();

    java_stop();

    printf("\ncross-crypto-gost: %d checks, %d failed\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
