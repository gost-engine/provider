# Specification of implemented cryptographic algorithms and functions

[Русская версия](FEATURES.ru.md)

`gost-provider` is a loadable provider module for OpenSSL (the
`OSSL_PROVIDER` API) that implements the cryptographic algorithms defined
by the Russian national GOST R standards, the TC 26 standardization
recommendations and the corresponding RFCs. It is loaded under the name
`gost` (`-provider gost` or a provider section in `openssl.cnf`).

Russian normative documents are referred to by their Russian
designations: GOST R is a national standard, R 1323565.1.xxx and
R 50.1.xxx are standardization recommendations, MR is a TC 26
methodological recommendation.

---

## 1. Runtime requirements

Part of the functionality (the TLS protocol: cipher suite registration
and TLSTREE in the record layer; CMS: `KeyTransRecipientInfo`,
`KeyAgreeRecipientInfo`, signature algorithm identifiers; PKCS#7 signing
and time stamps) touches parts of libssl/libcrypto that cannot be
extended through the provider API, and needs a patch to OpenSSL itself.
The patches ship with the provider in `patches/`, one per supported
OpenSSL version; the list of versions is in `patches/README.md`. The
provider is built against the headers of a patched OpenSSL and works only
in a patched OpenSSL: it refuses to load into an OpenSSL without the patch
(`openssl not patched for gost-provider`; see "Признак патча" in
`patches/README.md`).

The provider build option `GOST_LEGACY_TLS` (on by default) enables the
legacy TLS 1.2 suite `GOST2001-GOST89-GOST89` for compatibility with old
systems (sections 7.1, 11); `-DGOST_LEGACY_TLS=OFF` builds the provider
without it.

Provider parameters are set in its section of `openssl.cnf` or with
environment variables; an environment variable, when set, takes
precedence:

| `openssl.cnf` parameter | Environment variable | Meaning |
|---|---|---|
| `crypt_params` | `CRYPT_PARAMS` | GOST 28147-89 parameter set (S-box) used when none is given explicitly: a name or OID; default `id-tc26-gost-28147-param-Z` (section 4.1) |
| `pbe_hmac` | `GOST_PBE_HMAC` | HMAC hash function for PBKDF2 in PKCS#12 with Magma/Kuznyechik encryption: `md_gost12_512` (default), `md_gost12_256` or `md_gost94` (section 9.1) |
| `pk_format` | `GOST_PK_FORMAT` | Private key format on PKCS#8 export: by default the key is neither wrapped nor masked; `MASK` gives a masked key (section 3.2); `LEGACY_PK_WRAP` gives the key wrapped in an `OCTET STRING` |

---

## 2. Hash functions

| Algorithm | OID | Source |
|---|---|---|
| GOST R 34.11-2012 Streebog, 256-bit hash (`id-tc26-gost3411-12-256`) | `1.2.643.7.1.1.2.2` | GOST R 34.11-2012; RFC 6986 |
| GOST R 34.11-2012 Streebog, 512-bit hash (`id-tc26-gost3411-12-512`) | `1.2.643.7.1.1.2.3` | GOST R 34.11-2012; RFC 6986 |
| GOST R 34.11-94 (`id-GostR3411-94`) | `1.2.643.2.2.9` | GOST R 34.11-94; RFC 5831; for compatibility with legacy schemes (sections 3.1, 9.1) |

## 3. Digital signature and GOST R 34.10 key pairs

### 3.1 Signature algorithms

| Algorithm | OID | Hash | Source |
|---|---|---|---|
| GOST R 34.10-2012, 256-bit modulus (`id-tc26-signwithdigest-gost3410-12-256`) | `1.2.643.7.1.1.3.2` | Streebog-256 | GOST R 34.10-2012; RFC 7091 |
| GOST R 34.10-2012, 512-bit modulus (`id-tc26-signwithdigest-gost3410-12-512`) | `1.2.643.7.1.1.3.3` | Streebog-512 | GOST R 34.10-2012; RFC 7091 |
| GOST R 34.10-2001 (`id-GostR3411-94-with-GostR3410-2001`) | `1.2.643.2.2.3` | GOST R 34.11-94 | GOST R 34.10-2001; RFC 4491 |

Elliptic curve parameter sets:

- GOST R 34.10-2012, 256 bits: `tc26-gost-3410-2012-256-paramSetA/B/C/D`
  (OIDs `1.2.643.7.1.2.1.1.1`–`.4`);
- GOST R 34.10-2012, 512 bits: `paramSetTest/A/B/C`
  (OIDs `1.2.643.7.1.2.1.2.0`–`.3`);
- GOST R 34.10-2001: `id-GostR3410-2001-TestParamSet`,
  `CryptoPro-A/B/C-ParamSet` (OIDs `1.2.643.2.2.35.0`–`.3`) and
  `CryptoPro-XchA/XchB-ParamSet` (OIDs `1.2.643.2.2.36.0`, `.1`), RFC 4357.

**Creating GOST R 34.10-2001 signatures is not allowed after 31.12.2019**
(letter of the FSB of Russia of 07.09.2018 No. 149/7/6-363; the text of
the letter is not published, the wording comes from accounts by the
Ministry of Digital Development and the Federal Treasury: "the possibility
of using the GOST R 34.10-2001 signature scheme for creating signatures is
extended until 31.12.2019"). The restriction applies to creating
signatures; the available accounts say nothing about encryption,
signature verification or TLS. The provider keeps the implementation for
verifying and reading existing signatures and keys, and for
compatibility.

### 3.2 Key pairs, encoding and representation

- Key pair management (`OSSL_OP_KEYMGMT`) and key agreement
  (`OSSL_OP_KEYEXCH`, Diffie-Hellman on a GOST R 34.10-2012 elliptic
  curve) for GOST R 34.10-2001 (including its DH variant,
  `id-GostR3410-2001DH`, OID `1.2.643.2.2.98`) and GOST R 34.10-2012
  (256/512 bits).
- Encoding and decoding of key pairs as PKCS#8 `PrivateKeyInfo` and X.509
  `SubjectPublicKeyInfo` (PEM/DER), and of key parameters; text output of
  keys (`openssl pkey -text`).
- Optional masking of the private key on export (provider parameter
  `pk_format` = `MASK`, section 1): a `CHOICE` between the unmasked and the
  masked (`K_M = K·M⁻¹ mod Q`, `I = K_M‖M`) private key representation, as
  defined in R 50.1.112-2016 §4 and RFC 9548 §5.1 (a recommended, not
  mandatory, protection against side-channel leaks).

## 4. Symmetric encryption (block ciphers and modes)

### 4.1 GOST 28147-89 (`id-Gost28147-89`, OID `1.2.643.2.2.21`)

A block cipher with a 64-bit block. Modes (RFC 5830):

- cipher feedback (CFB): `gost89`, under the OID above; the mode and the
  IV are passed in the `AlgorithmIdentifier` parameters, following the
  CryptoPro convention (one OID per algorithm);
- counter (CNT): `gost89-cnt` and `gost89-cnt-12` (parameters
  `id-tc26-gost-28147-param-Z`), with CryptoPro key meshing; used by the
  TLS 1.2 suites (section 7.1);
- cipher block chaining (CBC): `gost89-cbc`.

Parameter sets (S-boxes): `id-Gost28147-89-CryptoPro-A/B/C/D-ParamSet`,
`id-tc26-gost-28147-param-Z`, `id-Gost28147-89-TestParamSet`. When no set
is given in the message or in the cipher parameters,
`id-tc26-gost-28147-param-Z` is used, or the set from the provider
parameter `crypt_params` (section 1). Algorithmically, GOST 28147-89 with
the Z set is the same as Magma (section 4.2), but the byte order differs.

The standard was withdrawn on 01.06.2019; new cryptographic products are
not developed on it except for compatibility (FSB of Russia notice,
section 11). The provider supports the algorithm for compatibility.

### 4.2 GOST R 34.12-2015 Magma (64-bit block)

GOST R 34.13-2015 modes: electronic codebook (ECB, `magma-ecb`), counter
(CTR, `magma-ctr`), cipher block chaining (CBC, `magma-cbc`). These modes
have no OID of their own for PKCS#12/CMS (see section 9.4). Separately,
with OIDs under the TC 26 arc (`id-tc26-cipher-gostr3412-2015-magma`,
`1.2.643.7.1.1.5.1`):

| Mode | OID | Source |
|---|---|---|
| CTR-ACPKM | `1.2.643.7.1.1.5.1.1` | R 1323565.1.017-2018; RFC 8645 |
| CTR-ACPKM-OMAC (encryption and MAC in one pass) | `1.2.643.7.1.1.5.1.2` | RFC 9337 §7.3 |
| MGM (authenticated AEAD mode) | — (no OID assigned by TC 26; TLS 1.3 only) | R 1323565.1.026-2019; RFC 9058 |

Block cipher source: GOST R 34.12-2015; RFC 8891.

### 4.3 GOST R 34.12-2015 Kuznyechik (128-bit block)

GOST R 34.13-2015 modes without an OID of their own: electronic codebook
(ECB), cipher block chaining (CBC), counter (CTR), output feedback (OFB)
and cipher feedback (CFB): `kuznyechik-ecb`, `-cbc`, `-ctr`, `-ofb`,
`-cfb`; and, under the arc `id-tc26-cipher-gostr3412-2015-kuznyechik`
(`1.2.643.7.1.1.5.2`):

| Mode | OID | Source |
|---|---|---|
| CTR-ACPKM | `1.2.643.7.1.1.5.2.1` | R 1323565.1.017-2018; RFC 8645 |
| CTR-ACPKM-OMAC | `1.2.643.7.1.1.5.2.2` | RFC 9337 §7.3 |
| MGM | — (no OID assigned by TC 26; TLS 1.3 only) | R 1323565.1.026-2019; RFC 9058 |

Block cipher source: GOST R 34.12-2015; RFC 7801.

## 5. Message authentication (MAC functions)

| Algorithm | OID | Source |
|---|---|---|
| GOST 28147-89 MAC (`id-Gost28147-89-MAC`), including the variant with 2012 parameters (`gost-mac-12`; for TLS also in the "MAC as signature" form, section 7.1) | `1.2.643.2.2.22` | GOST 28147-89; RFC 4357; RFC 9189 §8.4 |
| GOST R 34.13-2015 MAC on Magma / Kuznyechik | not defined (see section 9.4) | GOST R 34.13-2015 |
| CTR-ACPKM-OMAC on Magma / Kuznyechik (combined cipher and MAC) | see the tables in sections 4.2/4.3 | RFC 9337 §7.3 |
| HMAC based on Streebog-256 (`id-tc26-hmac-gost-3411-12-256`) | `1.2.643.7.1.1.4.1` | RFC 7836 §4.4 |
| HMAC based on Streebog-512 (`id-tc26-hmac-gost-3411-12-512`) | `1.2.643.7.1.1.4.2` | RFC 7836 §4.4 |

HMAC-Streebog is used on its own and as the PRF of PBKDF2 in PKCS#12
(section 9.1). The HMAC construction itself (`EVP_MAC` `HMAC`) comes from
OpenSSL's default provider and the Streebog hash function from this
provider; the provider uses the HMAC-Streebog OIDs in the PBKDF2
parameters.

## 6. Key derivation, agreement and transport

| Function | OID | Source |
|---|---|---|
| VKO_GOSTR3410_2001: key agreement for GOST R 34.10-2001 keys (key transport, legacy TLS suites; not KARI, see section 8.3) | — | RFC 4357 §5.2 |
| VKO_GOSTR3410_2012_256 (`id-tc26-agreement-gost-3410-2012-256`): elliptic curve Diffie-Hellman key agreement | `1.2.643.7.1.1.6.1` | R 50.1.113-2016; RFC 7836 §4.3 |
| VKO_GOSTR3410_2012_512 (`id-tc26-agreement-gost-3410-2012-512`): elliptic curve Diffie-Hellman key agreement | `1.2.643.7.1.1.6.2` | R 50.1.113-2016; RFC 7836 §4.3 |
| KEG: derivation of an ephemeral transport key for TLS 1.2 | — | R 1323565.1.020-2020 §6.4.5 |
| TLSTREE: re-keying of the record key by record number | — | R 1323565.1.020-2020 §10.1.2.3 (TLS 1.2); R 1323565.1.030-2020 §10.1.2.1 (TLS 1.3) |
| KDF_TREE based on HMAC-Streebog-256, used by TLSTREE, CTR-ACPKM-OMAC and the PKCS#12 schemes (section 9.1) | — | RFC 7836 §4.5; R 50.1.113-2016 |
| CryptoPro Key Wrap (`id-Gost28147-89-CryptoPro-KeyWrap`): wrapping of the content encryption key | `1.2.643.2.2.13.1` | RFC 4357 §11.2 |
| CryptoPro Key Meshing (`id-Gost28147-89-CryptoPro-KeyMeshing`): re-keying of the content encryption key | `1.2.643.2.2.14.1` | RFC 4357 §6 |
| KExp15 for Magma (`id-tc26-wrap-gostr3412-2015-magma`): key export/encapsulation for GOST R 34.10-2012 | `1.2.643.7.1.1.7.1.1` | R 1323565.1.020-2018 §6.4.5 |
| KExp15 for Kuznyechik (`id-tc26-wrap-gostr3412-2015-kuznyechik`): key export/encapsulation for GOST R 34.10-2012 | `1.2.643.7.1.1.7.2.1` | R 1323565.1.020-2018 §6.4.5 |
| GOST R 34.10-2001/2012 key transport (`GostR3410-KeyTransport`): asymmetric encryption of a key for a recipient | — | RFC 4490 §10.1 (2001), TK26CMS §6.2.1 (2012) |

KExp15 is implemented as a key encapsulation primitive (`OSSL_OP_KEM`),
as a content encryption key wrap for CMS/PKCS#12 (sections 8.2, 8.3, 9.2),
and as the `EVP_CIPHER` wrap ciphers `magma-kexp15` / `kuznyechik-kexp15`
(by the OIDs above; WRAP mode, a 64-byte key that is the KEG output
`mac_key || cipher_key`, an IV of n/2 bytes or the tail of a 32-byte `ukm`
passed in the `ukm` parameter; the key and IV layout is that of the
gost-engine ciphers of the same name, which, unlike these, have no
export).

## 7. The TLS protocol

The provider supplies the cryptographic primitives and the capability
tables of supported groups and signature schemes; cipher suite
registration and the record protocol glue (TLSTREE, the MGM nonce) are in
the libssl patch (section 1).

### 7.1 TLS 1.2 (R 1323565.1.020-2020; RFC 9189)

Two MAC-then-encrypt cipher suites (section 10.1.2 of the document): a
GOST R 34.13-2015 MAC (OMAC) over CTR-ACPKM encryption, on Kuznyechik and
on Magma. The certificate and key exchange signature algorithm is
GOST R 34.10-2012 (256 bits), the key exchange is ephemeral (KEG,
section 6), and forward secrecy comes from the KEG mechanism itself.

libssl protects the records of these suites with the stock record layer,
as for gost-engine: MAC and encryption separately, with the keys of both
re-keyed by TLSTREE per record number:
- libssl computes the record MAC in the "MAC as signature" form: keymgmt,
  signature and keyed digest `magma-mac`/`kuznyechik-mac`
  (`macs/mac_legacy.c`, on top of the `EVP_MAC` of the same name); each
  record in a copy of the context, with the key TLSTREE(K_MAC, record
  number) (`EVP_MD_CTRL_TLSTREE`, parameter `tlstree`);
- encryption is done by `magma-ctr-acpkm`/`kuznyechik-ctr-acpkm`: before
  each record libssl passes its number (`EVP_CTRL_TLSTREE`), the cipher
  takes the key TLSTREE(K_ENC, number) and IV = IV + number, and the ACPKM
  sections are counted from the start of the record; on decryption the
  cipher itself strips the MAC (parameters
  `tls-version`/`tls-mac-size`/`tls-mac`).
Tested with the official examples of RFC 9189 A.1.2
(`tests/test_tls12additional.c`) and with a live handshake in which the
client's first record is decrypted independently of libssl, with the keys
from the key block, as record number 1 (`tests/test_tls.c`).

The third suite of RFC 9189 is `TLS_GOSTR341112_256_WITH_28147_CNT_IMIT`
(`0xC1,0x02`, in OpenSSL `IANA-GOST2012-GOST8912-GOST8912`; older
implementations use `0xFF,0x85`, `LEGACY-GOST2012-GOST8912-GOST8912`, which
is supported too; defined in MR 26.2.001-2013, not part of
R 1323565.1.020). It is supported for compatibility with older
implementations: it is built on GOST 28147-89, and new cryptographic
products are not developed on that algorithm (section 11); by default the
CTR_OMAC suites are preferred. Construction: GOST 28147-89 in CNT mode
(TC26 Z parameters, CryptoPro key meshing) plus the GOST 28147-89 MAC
(4 bytes), GOST R 34.10-2012 256/512-bit keys, key exchange KEG_28147 +
KExp28147 (RFC 9189 §4.2.4.2, §8.2.2, §8.3.2). libssl handles this suite
the old way, and the provider supports that:
- libssl computes the record MAC in the "MAC as signature" form:
  keymgmt, signature and keyed digest `gost-mac-12`
  (`macs/mac_legacy.c`, on top of the `EVP_MAC` `gost-mac-12`), with the
  state carried over from record to record;
- on record decryption the cipher itself strips the MAC
  (`gost89-cnt-12`: parameters `tls-version`/`tls-mac-size`/`tls-mac`,
  `ciphers/cipher.c`), like the stream ciphers of the default provider.
Tested with the official examples of RFC 9189 A.2.1 (records) and A.2.2
(ClientKeyExchange, 512-bit server key), `tests/test_tls12cntimit.c`, and
with a live handshake with 256/512-bit keys (`tests/test_tls.c`). Needs
the libssl patch (`patches/openssl-<version>.patch`,
`tls_construct_cke_gost()`).

Legacy suites with GOST R 34.10-2001 keys are part of neither the current
edition of R 1323565.1.020-2020 nor RFC 9189; GOST R 34.10-2001 signatures
are not created after 31.12.2019 (section 3.1).

This also applies to the suite `GOST2001-GOST89-GOST89`
(`TLS_GOSTR341001_WITH_28147_CNT_IMIT`, code `0x00,0x81`: GOST R 34.10-2001
keys, GOST R 34.11-94 hash, GOST 28147-89 CNT + IMIT cipher with
CryptoPro-A parameters). It is described only in the CryptoPro draft
draft-chudov-cryptopro-cptls (an expired Internet-Draft that never became
an RFC) and was included in neither R 1323565.1.020-2020 nor RFC 9189.
There is no document that directly prohibits or deprecates the suite
itself: there is a restriction on creating GOST R 34.10-2001 signatures
(section 3.1) and on developing cryptographic products on GOST 28147-89
(section 11), and the suite is absent from the current documents. New
systems should use the CTR_OMAC suites.

For compatibility with old systems the suite is available by default
(build option `GOST_LEGACY_TLS`, on by default, as in gost-engine);
`-DGOST_LEGACY_TLS=OFF` builds the provider without it. With the option,
the provider also offers `gost-mac` (GOST 28147-89 IMIT, CryptoPro-A) in
the "MAC as signature" form (`macs/mac_legacy.c`), without which libssl
disables the suite at load time; everything else it shares with CNT_IMIT
and the NULL suites (RFC 4490 key transport, `gost89-cnt` with MAC
stripping, PRF on GOST R 34.11-94). There are no official reference
vectors for the suite; it is tested with a live handshake with a 2001 key
(`tests/test_tls.c`; in a build without the option the same test checks
that the suite is unavailable). The suite is in the `DEFAULT` list and is
negotiated with a server that has a GOST R 34.10-2001 certificate; servers
with 2012 certificates are not affected. The ASN.1 structure
`GOST_CLIENT_KEY_EXCHANGE_PARAMS` (`<gost/asn1.h>`) is not used in this
mode either: libssl itself builds and parses the outer `SEQUENCE` of
ClientKeyExchange.

The suites without encryption (MAC only) `GOST2012-NULL-GOST12` and
`GOST2001-NULL-GOST94` come from stock OpenSSL; they are absent from the
TC 26 documents and RFC 9189 and are not a target. Like the stock OpenSSL
NULL suites, they are not in the `DEFAULT`/`ALL` lists and are negotiated
only when chosen explicitly with `@SECLEVEL=0`; to exclude them entirely,
build OpenSSL with `no-integrity-only-ciphers`.

### 7.2 TLS 1.3 (R 1323565.1.030-2020; RFC 9367)

Four AEAD cipher suites based on MGM (section 10.1.2 of the document), on
Kuznyechik and Magma, in two variants of how the nonce depends on the
record number (short/long, table 11 of the document):
`TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L`, `..._MAGMA_MGM_L`,
`..._KUZNYECHIK_MGM_S`, `..._MAGMA_MGM_S`. Key agreement groups:
GOST R 34.10-2012 elliptic curves GC256A/B/C/D and GC512A/B/C (table 17,
RFC 9367); signature schemes: `gostr34102012_256a/b/c/d` and
`gostr34102012_512a/b/c` (the document, p. 59; RFC 9367). Each scheme is
for one curve (RFC 9367, 5.2): a GOST R 34.10-2012 key signs only under
the scheme of its curve; a key on a CryptoPro curve of RFC 4357, which is
the same curve as one of GOST R 34.10-2012, signs under the scheme of
that curve (the key parameter `tls-sigalg` and the OpenSSL patch,
`patches/README.md`, group 4). Keys of GOST R 34.10-2001 are not used in
TLS 1.3.

### 7.3 General protocol requirements

`extended_master_secret` (RFC 7627), mandatory under §6.4.7/§6.3.4.2 of
R 1323565.1.020-2020, is provided by the standard OpenSSL protocol code
and is outside the provider's responsibility.

## 8. Cryptographic Message Syntax (CMS, RFC 5652)

### 8.1 SignedData

Signing a message with a GOST R 34.10-2001/2012 key, with a
GOST R 34.11-94 or Streebog digest (section 3.1).

Algorithm identifiers in `SignerInfo` follow TK26CMS §4, §5 (examples
B.3/B.4), as in gost-engine: `digestAlgorithm` =
`{id-tc26-gost3411-2012-256/512, NULL}`, `signatureAlgorithm` is the
public key algorithm `{id-tc26-gost3410-2012-256/512, NULL}` (X.509
certificates keep `id-tc26-signwithdigest-gost3410-2012-*`, section 3.1).
The same applies to PKCS#7 (`openssl smime -sign`, `PKCS7_sign()`) and to
time stamps (section 8.5). The provider returns `signatureAlgorithm` as the
key parameter `cms-signature-algorithm-id` (`keymgmt/keymgmt.c`); stock
CMS/PKCS#7 would put the `signwithdigest` OID there, and stock PKCS#7 does
not sign with provider keys at all. Needs the patch
`patches/openssl-<version>.patch`. Both forms of `signatureAlgorithm` are
accepted on verification.

### 8.2 EnvelopedData: KeyTransRecipientInfo (KTRI)

Asymmetric encryption of the content encryption key (CEK) for the
recipient: an ephemeral sender key, VKO (section 6), CryptoPro Key Wrap,
packed into a `GostR3410-KeyTransport` structure.
`keyEncryptionAlgorithm` is identical to the algorithm and parameters of
the recipient's public key. For GOST R 34.10-2001 this rule is set by
RFC 4490 §10.1; for GOST R 34.10-2012 (256 and 512 bits), by TK26CMS
§6.2.1 "Key transport algorithms based on GOST R 34.10 public keys"
("keyEncryptionAlgorithm and its parameters MUST be the same as the
algorithm and parameters of the recipient's public key"). There is no
separate RFC extending RFC 4490 to GOST 2012: RFC 9215 updates only the
X.509 profile (RFC 4491), and RFC 9548 does not define
`keyEncryptionAlgorithm`.

That is the scheme for content encrypted with GOST 28147-89 (and with
non-GOST ciphers). For content encrypted with Magma/Kuznyechik
(`*-ctracpkm[-omac]`) and a GOST R 34.10-2012 key, R 1323565.1.025-2019
§8.2.1, §8.4.1 applies: the KEK/KIM keys are derived by KEG (ephemeral
sender key, 32-byte `ukm`), the CEK is exported by KExp15 together with
its MAC, and `keyEncryptionAlgorithm` =
`id-gostr3412-2015-{magma,kuznyechik}-wrap-kexp15` (`1.2.643.7.1.1.7.{1,2}.1`)
with the parameters `GostR3410-12-KEG-Parameters ::= SEQUENCE { algorithm }`,
`id-tc26-agreement-gost-3410-12-256` or `-512` by the size of the
recipient's key. The scheme is chosen by the content cipher on encryption
and by `keyEncryptionAlgorithm` on decryption. The choice and the
`keyEncryptionAlgorithm` itself are up to the provider
(`asymciphers/a_cipher.c`): libcrypto passes it the content cipher
(parameter `cipher`) and takes `keyEncryptionAlgorithm` from
`algorithm-id`, and on decryption passes the received
`keyEncryptionAlgorithm` back in `algorithm-id`. If the provider has not
set `algorithm-id` (the RFC 4490 scheme), libcrypto copies the public key
algorithm from the recipient's certificate. This libcrypto mechanism is
generic and knows nothing about GOST, but needs the patch
(`patches/openssl-<version>.patch`, `crypto/cms/cms_prov.c`). Tested with
the official examples of R 1323565.1.025-2019 A.7.3 and A.7.4
(`tests/test_cms_r025.c`) and with a round trip in `tests/test_cms.c`.

### 8.3 EnvelopedData: KeyAgreeRecipientInfo (KARI)

Agreement of the CEK protection key by VKO (section 6) and CEK wrapping
with CryptoPro Key Wrap. Source: the TC 26 methodology "Using GOST
28147-89, GOST R 34.11 and GOST R 34.10 in CMS cryptographic messages"
(TK26CMS) §6.1 "Key agreement algorithms"; R 50.1.112-2016 §6.

For content encrypted with Magma/Kuznyechik (`*-ctracpkm[-omac]`) and a
GOST R 34.10-2012 key, R 1323565.1.025-2019 §8.4.1 applies, as for KTRI
(section 8.2): the KEK/KIM keys are derived by KEG (32-byte `ukm`), the
CEK is exported by KExp15, `keyEncryptionAlgorithm` =
`id-gostr3412-2015-{magma,kuznyechik}-wrap-kexp15` with the parameters
`GostR3410-12-KEG-Parameters` (`id-tc26-agreement-gost-3410-12-256/512`
by the size of the recipient's key; checked on decryption). The scheme is
chosen by the content cipher on encryption and by
`keyEncryptionAlgorithm` on decryption. The sender key can be ephemeral
(`originatorKey`) or static (`originatorKey` or a reference to a
certificate, which is then passed explicitly on decryption:
`openssl cms -decrypt -originator`, `CMS_decrypt_set1_pkey_and_peer()`).

For GOST keys `ossl_cms_pkey_get_ri_type()` chooses KTRI, so KARI has to
be requested explicitly on encryption: `CMS_add1_recipient(cms,
recip_cert, originator_key, NULL, CMS_KEY_AGREE)`; a sender private key
without a certificate means a static key whose public key is sent in
`originatorKey`. `keyEncryptionAlgorithm`
(`id-tc26-agreement-gost-3410-12-256/512` with a `KeyWrapAlgorithm`
inside, or `*-wrap-kexp15`) and `ukm` (8 or 32 bytes) come from the
provider (`exchange/keyexch.c`, parameters `algorithm-id` and `kdf-ukm`;
it gets the content cipher in the `cipher` parameter); libcrypto takes the
wrap cipher by the OID of `keyEncryptionAlgorithm` itself if that is a
wrap cipher, otherwise by the OID from `KeyWrapAlgorithm`, and passes it
the `ukm` (`ciphers/keywrap.c`, `ciphers/kexp15.c`). On decryption
(`CMS_decrypt()`, `openssl cms -decrypt`) the KARI recipient is chosen
automatically: a provider key whose derive context has `algorithm-id`
also fits KARI, even though its default type is KTRI. Needs the libcrypto
patch (`patches/openssl-<version>.patch`, the generic mechanism
`crypto/cms/cms_prov.c` with no knowledge of GOST). Tested with the
official examples of R 1323565.1.025-2019 A.7.1 (ephemeral key, 512 bits,
Kuznyechik-OMAC) and A.7.2 (static key, 256 bits, Magma)
(`tests/test_cms_r025.c`) and with a round trip of both schemes
(`tests/test_cms_kari.c`).

KARI is for GOST R 34.10-2012 keys only. The scheme of RFC 4490 §4.1.1
for GOST R 34.10-2001 keys (`id-GostR3410-2001-CryptoPro-ESDH`,
`id-Gost28147-89-None-KeyWrap`, example §9.2) is not supported, neither
for encryption nor for decryption: such recipients take KTRI
(section 8.2).

### 8.4 Content encryption (`contentEncryptionAlgorithm`)

GOST 28147-89 (`id-Gost28147-89`, `-gost89`): the algorithm parameters
are `Gost28147-89-Parameters ::= SEQUENCE { iv OCTET STRING (SIZE (8)),
encryptionParamSet OBJECT IDENTIFIER }` (RFC 4490 §5.1, TK26CMS §7.1): on
encryption the IV and the S-box set OID are written, on decryption both
are taken from the message. The same structure is used in the PBES2
`encryptionScheme` (section 9.1). Tested by `tests/test_gost89_algid.c`
and `tests/test_cms.c`. CMS decryption with a cipher that only the
provider has needs the libcrypto patch
(`patches/openssl-<version>.patch`, `cms_enc.c`).

This is a legacy scheme: the current recommendations R 1323565.1.025-2019
("Formats of messages protected by cryptographic methods") allow only
`id-gostr3412-2015-{magma,kuznyechik}-ctracpkm[-omac]` for content
encryption, and developing new cryptographic products on GOST 28147-89
has not been allowed since 01.06.2019 (FSB of Russia notice, section 11).
Support is needed for compatibility and for decrypting existing messages.

Magma/Kuznyechik (R 1323565.1.025-2019 §8.3): `*-ctracpkm` and
`*-ctracpkm-omac`; the parameter is `ukm` (the IV and, for `-omac`, the
KDF_TREE seed). For `-omac` the encrypted MAC is sent in the
`content-mac` attribute (`id-cms-mac-attr`, `1.2.643.7.1.0.6.1.1`, §13.4)
in `unprotectedAttrs`, and the message is EnvelopedData or EncryptedData,
not AuthEnvelopedData. Tested with the official examples A.7.4, A.9.1,
A.9.2 (`tests/test_cms_r025.c`). One difference from example A.9.1: there
an EncryptedData with `unprotectedAttrs` has `version 0`, while the
provider (libcrypto) writes `2`, as RFC 5652 §8 requires; both are
accepted on decryption.

### 8.5 Time stamps (TSP, RFC 3161)

`openssl ts` and `TS_RESP_*` with a GOST R 34.10-2012 TSA key and
Streebog digests: in the TSA configuration (`digests`, `signer_digest`,
`ess_cert_id_alg`) the provider's digest names (`md_gost12_256`,
`md_gost12_512`) are allowed. `openssl ts -reply` without a `-<digest>`
option signs the response with the `signer_digest` from the configuration
(stock OpenSSL always uses SHA-256). The response is a PKCS#7 SignedData
with algorithm identifiers as in section 8.1. Needs the patch
`patches/openssl-<version>.patch`.

---

## 9. PKCS#12 / PFX (transport key container)

### 9.1 Password-based protection (R 50.1.111-2016; R 50.1.112-2016 §5; RFC 7292, 9337, 9548)

- The legacy scheme on GOST 28147-89 in CFB mode: PBES2 + PBKDF2,
  GOST R 34.11-94 or Streebog digest.
- The modern CTR-ACPKM scheme on Kuznyechik/Magma (RFC 9337 §5.1.1).
- The combined CTR-ACPKM-OMAC scheme: cipher and MAC in one pass
  (RFC 9337 §7.3).
- The PBKDF2 PRF is HMAC based on Streebog (section 5, RFC 9337 §7.1),
  Streebog-512 by default; for compatibility the HMAC can be switched to
  Streebog-256 or GOST R 34.11-94 with the provider parameter `pbe_hmac`
  (section 1). The outer integrity of the container is `MacData` on
  HMAC-Streebog with the key derivation of RFC 9548 §7.

### 9.2 Diffie-Hellman / VKO protection (R 50.1.112-2016 §6-7)

A second, password-independent way to protect the container: the CEK
protection key is agreed by VKO between the static key pairs of the sender
and the recipient (KARI, section 8.3); the integrity of the whole
container (`authSafe`) is provided by the sender's signature
(`SignedData`) instead of `MacData`. Needs the libcrypto patch
(section 1).

### 9.3 Reading the proprietary CryptoPro format

Decryption (decode only, no creation) of a key container with the
proprietary CryptoPro PBE OID `1.2.840.113549.1.12.1.80`; this is not part
of RFC 7292/9337/9548 but a proprietary extension of CryptoPro CSP.

### 9.4 Which ciphers are used in PBE

Password-based protection (section 9.1) uses only the constructions
prescribed by the documents: GOST 28147-89 in CFB mode and
`CTR-ACPKM`/`CTR-ACPKM-OMAC` on Kuznyechik/Magma. The "bare"
ECB/CBC/CTR/CFB/OFB modes of the block ciphers without ACPKM re-keying
(sections 4.2, 4.3) are not used for PBE: neither R 50.1.111-2016 nor
RFC 9337/9548 includes them in the scheme, and no OID is assigned to them
in OpenSSL or in the TC 26 OID registry (the ciphers themselves are
implemented and work outside PBE/CMS/X.509, where the algorithm does not
have to be encoded as an `AlgorithmIdentifier`).

---

## 10. Normative documents

| Document | Defines |
|---|---|
| GOST R 34.11-2012, RFC 6986 | Streebog hash function (section 2) |
| GOST R 34.11-94, RFC 5831 | Legacy hash function (section 2) |
| GOST R 34.10-2012, RFC 7091 | Digital signature (section 3.1) |
| GOST R 34.10-2001, RFC 4491 | Legacy digital signature (section 3.1) |
| Letter of the FSB of Russia of 07.09.2018 No. 149/7/6-363 | End of GOST R 34.10-2001 use for creating signatures (section 3.1) |
| GOST 28147-89, RFC 5830 | The 28147-89 block cipher and its modes (section 4.1); withdrawn on 01.06.2019 (section 11) |
| FSB of Russia notice on the use of the GOST 28147-89 block cipher (01.07.2019) | Ban on developing new cryptographic products on GOST 28147-89 except for compatibility (section 11) |
| GOST R 34.12-2015 (GOST 34.12-2018), RFC 8891 (Magma), RFC 7801 (Kuznyechik) | Magma/Kuznyechik block ciphers (sections 4.2, 4.3) |
| GOST R 34.13-2015 (GOST 34.13-2018) | Block cipher modes of operation (sections 4.2, 4.3) |
| R 1323565.1.017-2018, RFC 8645 | CTR-ACPKM mode (sections 4.2, 4.3) |
| R 1323565.1.026-2019 | MGM mode (sections 4.2, 4.3, 7.2) |
| RFC 9337 | CTR-ACPKM-OMAC, PBES2/PBKDF2 with GOST algorithms (sections 4, 5, 9.1) |
| RFC 4357 | VKO for GOST 2001, CryptoPro Key Wrap/Key Meshing, the `id-Gost28147-89` OID, GOST R 34.10-2001 parameter sets (sections 3.1, 4.1, 6) |
| RFC 7836 | HMAC-Streebog, VKO_GOSTR3410_2012, KDF_TREE (sections 5, 6) |
| R 50.1.113-2016 | The KEG/VKO/KDF_TREE formulas used by R 1323565.1.020 (section 6) |
| R 1323565.1.020-2020 | TLS 1.2 with Russian algorithms: CTR_OMAC suites (section 7.1) |
| MR 26.2.001-2013 (TC 26 methodological recommendations) | TLS suite `TLS_GOSTR341112_256_WITH_28147_CNT_IMIT` (sections 7.1, 11) |
| R 1323565.1.030-2020; RFC 9367 (an independent IETF publication of the same suites) | TLS 1.3 with Russian algorithms (section 7.2) |
| RFC 9189 | GOST cipher suites for TLS 1.2: the IETF publication of R 1323565.1.020 and the suite `TLS_GOSTR341112_256_WITH_28147_CNT_IMIT` (section 7.1); Appendix A.1.2 has the reference CTR_OMAC records that `tests/test_tls12additional.c` checks against; Appendix A.2 has the CNT_IMIT examples (records, ClientKeyExchange), `tests/test_tls12cntimit.c` |
| draft-chudov-cryptopro-cptls (CryptoPro Internet-Draft, expired) | Legacy TLS suite `GOST2001-GOST89-GOST89` (`0x00,0x81`): build option `GOST_LEGACY_TLS`, on by default (section 7.1) |
| RFC 7627 | `extended_master_secret` (section 7.3) |
| RFC 4490 | GOST CMS `KeyTransRecipientInfo` (section 8.2) |
| R 50.1.112-2016 | Transport key container: password (§5) and Diffie-Hellman/VKO (§6-7) protection (sections 8.3, 9.1, 9.2) |
| TK26CMS (TC 26 methodology for CMS with GOST algorithms) | ASN.1 requirements for `KeyAgreeRecipientInfo`/`KeyTransRecipientInfo` (sections 8.2, 8.3); Appendix B has example messages, B.1–B.4 are checked by `tests/test_cms_examples.c` |
| TK26IOK (TC 26 technical specification for GOST R 34.10/34.11 in certificates and CRLs) | Appendix B has example GOST R 34.10-2012 256/512 certificates, the signers of the TK26CMS examples (`tests/test_cms_examples.c`) |
| RFC 7292, RFC 8018 | Basic PKCS#12 and PBES2/PBKDF2 (section 9.1) |
| RFC 9548 | PFX/PKCS#12 profile with GOST algorithms, including key masking (sections 3.2, 9.1) |
| R 50.1.111-2016 | Password-based protection of key information: the source of the PBE scheme for RFC 9337/9548 (sections 9.1, 9.4) |

## 11. Reference: status of GOST 28147-89 and the TLS suites built on it

Collected to answer the question "may it be used" (September 2026).
There is no document that directly prohibits any specific TLS suite; the
restriction applies to the GOST 28147-89 algorithm.

**GOST 28147-89.**
- Withdrawn on 01.06.2019 with the introduction of the interstate
  standards GOST 34.12-2018 (Magma, Kuznyechik) and GOST 34.13-2018
  (modes); Rosstandart order of 04.12.2018 No. 1062-st.
- FSB of Russia notice on the use of the GOST 28147-89 block cipher
  (published 01.07.2019):
  1. cryptographic products for protecting information that is not a
     state secret and that implement GOST 28147-89 must not be developed
     after 1 June 2019, except when the algorithm is intended for
     compatibility with existing products;
  2. use of GOST 28147-89 for compatibility must be justified by the
     customer and agreed with the Center for Information Protection and
     Special Communications of the FSB of Russia;
  3. technical specifications approved after 1 June 2019 must provide for
     GOST 34.12-2018 and GOST 34.13-2018.
- Magma is GOST 28147-89 with the fixed S-box
  `id-tc26-gost-28147-param-Z` and a different byte order
  (GOST R 34.12-2015, RFC 8891); the notice's restriction does not apply
  to it.

**`TLS_GOSTR341112_256_WITH_28147_CNT_IMIT` (`0xC1,0x02`).**
- Defined in MR 26.2.001-2013 (TC 26); R 1323565.1.020-2018/2020
  standardized only the CTR_OMAC suites. When registering it with IANA
  (2019), TC 26 wrote that it is "widely used in the Russian segment of
  the Internet", with no notes on its status.
- RFC 9189 includes it on a par with CTR_OMAC, with no deprecation note.
  In the IANA registry all three RFC 9189 suites have "Recommended: N";
  this is not a ban, it is how the IETF marks suites it has not evaluated
  itself.
- Third-party catalogues (for example ciphersuite.info) mark it
  "Insecure"; that is their own assessment, not a normative document.
- Conclusion: use it only for compatibility with older implementations;
  for a cryptographic product undergoing certification, with
  justification and agreement under item 2 of the notice. New systems
  should use the CTR_OMAC suites (section 7.1).

**`GOST2001-GOST89-GOST89` (`TLS_GOSTR341001_WITH_28147_CNT_IMIT`, `0x00,0x81`).**
- On top of the GOST 28147-89 restriction come GOST R 34.10-2001 keys
  (creating signatures is not allowed after 31.12.2019, letter of the FSB
  of Russia of 07.09.2018 No. 149/7/6-363, section 3.1) and the
  GOST R 34.11-94 hash; the suite is described only in the expired
  CryptoPro draft draft-chudov-cryptopro-cptls and was included in no
  standard. There is no direct ban on the suite. It is supported by
  default for compatibility (option `GOST_LEGACY_TLS`, as in gost-engine);
  `-DGOST_LEGACY_TLS=OFF` builds the provider without it (section 7.1).

**Sources.**
- TC 26: "Российские криптонаборы TLS 1.2 внесены в реестр
  идентификаторов IANA" (Russian TLS 1.2 cipher suites added to the IANA
  registry, 08.02.2019) —
  https://tc26.ru/news/novosti-tk26/rossiyskie-kriptonabory-tls-1-2-vneseny-v-reestr-identifikatorov-iana.html
- RFC 9189, GOST Cipher Suites for TLS 1.2 —
  https://www.rfc-editor.org/rfc/rfc9189.html (§4, §8, §10, Appendix A.2)
- Rosstandart order of 04.12.2018 No. 1062-st — https://base.garant.ru/72130996/
- Text of the FSB of Russia notice on the use of GOST 28147-89
  (reproduced; the original source is the FSB of Russia website) —
  https://aveselov.ru/gost-3412/ ; summary —
  https://ru.wikipedia.org/wiki/ГОСТ_28147-89
- draft-chudov-cryptopro-cptls —
  https://datatracker.ietf.org/doc/html/draft-chudov-cryptopro-cptls-04
- S. Smyshlyaev, "Криптографические протоколы нового десятилетия"
  (Cryptographic protocols of the new decade), RusCrypto 2021 (list of
  TLS 1.2/1.3 suites) —
  https://ruscrypto.ru/resource/archive/rc2021/files/01_smyshlyaev.pdf
- ciphersuite.info —
  https://ciphersuite.info/cs/TLS_GOSTR341112_256_WITH_28147_CNT_IMIT/
