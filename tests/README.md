# gost-provider test suite

This directory holds `ctest`-driven test programs for gost-provider,
ported and adapted from
[gost-engine](https://github.com/gost-engine/engine)'s own test suite.

## Why porting, not copying

gost-provider and gost-engine are **independent implementations** of
the same GOST algorithms. gost-engine is a classic OpenSSL `ENGINE`
(plus its own, separately maintained provider) with an `EC_KEY`-based
internal key representation reachable from application code via
`EVP_PKEY_get0()`; gost-provider is a **pure** OpenSSL 4.x
provider with an opaque, provider-internal `GOST_KEY` representation
and *no* engine code at all. A number of gost-engine's tests reach
into engine-only internals (`ENGINE_by_id()`, legacy
`EVP_PKEY_CTX_ctrl()` GOST ctrl codes, `internal_compute_ecdh()`,
direct `EC_KEY_set_private_key()` manipulation, etc.) that simply do
not exist on gost-provider's side. Every file here was rewritten
against gost-provider's actual public EVP/provider API (or, where the
original test needs to pin something not reachable through the public
API — e.g. an explicit legacy S-box parameter set — against
gost-provider's own internal API, linked directly via the `gost_core`/
`gost_err` static libraries built from its `source/`).

Known-answer test vectors were kept from the originals wherever
possible (they're valuable regardless of implementation); the
surrounding harness code was rewritten.

## Two test styles

- **`*-with-provider`** (`ctest` names ending that way): the test
  binary links only `OpenSSL::Crypto`/`OpenSSL::SSL` and talks to
  gost-provider exclusively through the public EVP/provider API,
  exactly as a real application would. Run with
  `OPENSSL_CONF=tests/provider.cnf` (activates the `gost` provider
  alongside `default`) and `OPENSSL_MODULES` pointing at the build's
  `bin/` directory — see `TEST_ENVIRONMENT_PROVIDER` in
  `../CMakeLists.txt`.
- **internals** (plain `ctest` names, e.g. `gost89`, `curves`,
  `keyexpimp`, `tlstree`): the test binary links `gost_core`/
  `gost_err` (static libraries built directly from gost-provider's own
  `source/*.c`) and calls gost-provider's internal C functions directly.
  Used only where the public API genuinely can't reach what's being
  tested (e.g. `tests/test_gosthash.c` needs
  `GostR3411_94_TestParamSet`, but the public `md_gost94` EVP digest
  hardcodes `GostR3411_94_CryptoProParamSet` — see the comment at the
  top of that file).

## RFC / ГОСТ citations

Every ported file carries a header comment naming the RFC and/or
Р 1323565.x / ГОСТ Р document its test vectors come from. Where the
original gost-engine file already had a citation it was verified and
kept; where it didn't, one was added (or, if provenance genuinely
couldn't be determined, that is stated explicitly rather than guessed).

## Status

All files are now ported (no `PLACEHOLDER -- not yet ported` stubs
remain). Most recently completed: `test_digest.c` (GOST digest/MAC
KATs), `test_tls.c` (live TLS 1.2 handshake), `test_tls12additional.c`
(TLS 1.2 CTR_OMAC records, EVP-level, the stock libssl way: separate
MAC and cipher, TLSTREE in both) and
`test_tls13handshake.c` (live TLS 1.3 handshake + 0-RTT). See each
file's own header comment for what it tests, its RFC/ГОСТ citations,
and (where applicable) why it deviates from a straight port of the
corresponding gost-engine file.

All three tests that used to fail here (`digest-with-provider`,
`ecdhe`, `context-with-provider`) are now fixed -- every fix was a
genuine, independently-confirmed provider bug, not a bad test vector;
each is left documented at its point of use rather than silently
worked around:

- `digest-with-provider`: two OMAC-ACPKM MAC vectors (Р
  1323565.1.017-2018 A.3.2/A.4.2, both failing whenever the message
  spans more than one ACPKM section) are now fixed. `gost_omac_acpkm_init()`
  in `source/macs/omac_acpkm.c` bakes `cmac.acpkm_t` ("cipher-key-mesh"/T*)
  into the inner ACPKM-CTR cipher's own key-meshing param, but ran
  *eagerly* inside the `EVP_MAC_init()` callback -- before a caller's
  legitimate, separate `EVP_MAC_CTX_set_params()` call (exactly what
  `test_digest.c`'s `do_mac()` does) had a chance to actually set
  `acpkm_t`. The inner cipher silently kept its own unrelated default
  key-meshing period (1024 bytes) instead, changing every MAC section's
  key material from the second `gost_omac_mesh()` call onward --
  `section-size` was unaffected, since it's re-read fresh on every
  `gost_omac_mesh()` call, which is why only vectors needing >=2 mesh()
  calls (A.3.2, A.4.2) were ever affected. Confirmed by instrumenting
  the code to dump the key material derived at each mesh() call and
  independently re-deriving the same ACPKM-CTR keystream (with the
  *intended* T*) through the public EVP API: sections 1-2 matched
  exactly, section 3 didn't -- but did match a keystream continued with
  the *default* 1024-byte period instead, pinpointing the exact
  mechanism. Fixed by deferring the actual key derivation
  (`gost_omac_acpkm_init()`/`gost_omac_cbc_init()`) to the first real
  `gost_omac_update()`/`gost_omac_final()` call (new
  `gost_omac_ctx::started` flag), mirroring how `ciphers/cipher_omac.c`'s
  TLS-mode combined cipher already defers its own binding for the same
  reason. See the comment on the A.3.2 vector in `test_digest.c`.
- `ecdhe`: now fixed -- was a real, serious correctness bug, not a bad
  test vector. gost-provider was computing EC2F26A1... for
  d_client*Q_server against gost-engine's expected D556B0BC..., and
  several rounds of investigation (independent from-scratch Python
  re-derivation, function-by-function comparison of
  internal_compute_ecdh()/gost_ec_point_mul() between the two
  codebases, even running gost-engine's own internal_compute_ecdh()
  verbatim) all pointed at "gost-provider's math looks right" -- until
  gost-engine's own, byte-for-byte unmodified
  `ecp_id_tc26_gost_3410_2012_256_paramSetA.c` (the fiat-crypto-
  generated field-arithmetic source, from the sibling gost-engine repo)
  was linked into a fully standalone diagnostic binary with no
  gost-provider code at all, and *that* produced D556B0BC.... A
  function-by-function diff (an earlier surface-level diff had wrongly
  written off the two files' differences as harmless fiat-crypto
  regeneration noise) then found it: `var_smul_rwnaf()` -- the regular
  wNAF variable-point scalar multiply that real ECDH/VKO on this curve
  goes through -- was missing two `point_double(&Q, &Q);` calls that
  gost-engine's version has right before the Edwards-to-legacy
  coordinate conversion. Regular wNAF's accumulator ends up holding 4x
  the intended scalar multiple by construction; those two doublings
  are the x4 correction the algorithm relies on. Without them,
  gost-provider was silently computing (d/4)*P instead of d*P for
  *every* variable-point multiply on GOST2012-256 paramSetA -- i.e.
  every real ECDH/VKO shared secret on this curve was wrong.

  Once this pattern was known, a scripted function-by-function diff of
  gost-provider's remaining 7 `source/ec/ecckiila/ecp_id_*.c` files (one per GOST
  curve/paramset) against gost-engine's own copies found the *same*
  missing-two-doublings bug in one more: GOST2012-512 tc26 paramSetC
  (`ecp_id_tc26_gost_3410_2012_512_paramSetC.c`). The other 5 curves
  (GOST R 34.10-2001 CryptoPro A/B/C/TestParamSet, GOST2012-512
  paramSetA/B) didn't have the missing-doublings bug, but every one of
  the 8 files' `var_smul_rwnaf()`/`fixed_smul_cmb()`/
  `var_smul_wnaf_two()` did share the same uninitialized-accumulator
  issue (`pt_prj_t Q, lut;` where gost-engine zero-initializes).

  Real-world impact: raw ECDH/VKO was silently wrong on the two curves
  with the missing doublings -- GOST2012-256 paramSetA and GOST2012-512
  paramSetC. It stayed hidden this long because `test_derive.c`'s only
  VKO coverage for every curve other than 256-paramSetA
  (`test_derive_alg()`) is a self-consistency check -- both sides
  derive and compare to each other, no external reference vector --
  which a systematic (d/4)*P bug affecting both directions identically
  passes trivially. Only `test_ecdhe.c`, with its one *external* fixed
  vector for GOST2012-256 paramSetA, was ever capable of catching a bug
  like this at all -- and that is what actually caught it.

  Fixed in all 8 `source/ec/ecckiila/ecp_id_*.c` files (both the `__SIZEOF_INT128__`
  fast path and the portable fallback in each) -- the two affected
  files got the missing `point_double()` calls back, and all 8 got
  their accumulators zero-initialized to match gost-engine's originals
  (undefined behavior otherwise). Signing (generator-multiply,
  `fixed_smul_cmb()`) and verification (two-point multiply,
  `var_smul_wnaf_two()` -- never missing any doublings on any curve)
  were not affected -- confirmed by the full suite (including
  `sign/verify-with-provider` and live TLS 1.2/1.3 handshakes on
  GOST2012-256) staying green after the fix. `test_ecdhe.c` itself was
  cleaned up afterwards (diagnostic scaffolding used only to track this
  down removed, its 256-paramSetA test extracted into
  `test_ecdhe_gost2012_256_paramSetA()`) -- this section is the
  investigation's permanent record. A second function,
  `test_ecdhe_gost2012_512_paramSetA()`, was added alongside it: RFC
  7836 Appendix B Examples 7/8 (== Р 50.1.113-2016 Annex A.9/A.10) are
  the only published VKO vectors for 512-bit keys, so it drives the
  full VKO path (`pkey_gost_ec_derive()`, not `gost_ec_derive_raw()` --
  the published values are post-hash KEKs) with the same keys/UKM
  `test_derive.c` already checks; the 256-bit-output KEK matches, the
  512-bit-output one hits the same known digest-downgrade limitation
  documented in `test_derive.c`'s header (reported, not a failure).
- `context-with-provider`: two real, independent provider bugs, both
  fixed in `source/ciphers/cipher.c` / `source/ciphers/grasshopper/grasshopper_cipher.c` /
  `source/ciphers/magma/magma_cipher.c`:
  1. `gost89_cbc_decrypt()`/`magma_cbc_decrypt()`/`magma_ecb_decrypt()`/
     `grasshopper_cbc_decrypt()`/`grasshopper_ecb_decrypt()` all
     unconditionally held back the trailing ciphertext block "for
     final() to handle", regardless of whether padding was even
     enabled -- with `EVP_CIPHER_CTX_set_padding(ctx, 0)`, nothing
     needs to be held back (there's no padding to strip), so this
     desynchronized the byte count `EVP_CipherUpdate()` reported from
     what a caller streaming fixed-size chunks (as this test, and as
     TLS record processing, both do) would expect, and could write a
     stray block one past a correctly-sized output buffer at
     `EVP_CipherFinal_ex()` (the ASAN-confirmed stack-buffer-overflow
     behind the original `kuznyechik-ecb`/gost89-cbc crash). Fixed by
     only deferring the trailing block when `ctx->padding !=
     EVP_NO_PADDING`, matching how the encrypt-side functions (and
     each mode's own `..._final_decrypt()` early-return) already
     treated `EVP_NO_PADDING`.
  2. `gost89_cnt_update()` (gost89-cnt / gost89-cnt-12) reused
     `ctx->count` for two conflicting purposes: its own "bytes
     consumed from the current keystream block" bookkeeping, and (via
     `gost_cnt_next()`) "has any keystream been generated yet for this
     IV, and how far into the 1024-byte CryptoPro key-meshing cycle
     are we". Since update()'s own bookkeeping legitimately resets to
     0 both when a stream is genuinely fresh *and* whenever a call
     happens to end exactly on an 8-byte boundary, it kept fooling
     `gost_cnt_next()` into re-deriving the keystream counter from the
     (by then already-advanced) IV instead of continuing it --
     silently restarting the gamma sequence mid-stream on every
     multiple-of-8-byte `EVP_CipherUpdate()` call. Fixed by giving
     `gost_cnt_next()` its own dedicated `GOST_CIPHER_CTX::gamma_pos`
     field instead of sharing `count`.

`ctest` itself is 18/18 green in a normal (non-ASAN) build, and also
18/18 green under `-DASAN=ON` after the fix below.

(History: the test below then drove the combined `*-ctr-acpkm-omac`
cipher, whose TLS 1.2 mode is now disabled.)
An `-DASAN=ON` build had caught a stack-buffer-overflow at
`magma_ctr_update()` (`source/ciphers/magma/magma_cipher.c:587`) via
`tls12additional-with-provider`'s decrypt path
(`gost_cipher_omac_tls_update()` in `source/ciphers/cipher_omac.c` ->
`EVP_DecryptUpdate()` -> `magma_ctr_update()`), a **write** one byte
(magma's 8-byte MAC minus what fit) past `test_tls12additional.c`'s own
`pt` plaintext buffer -- confirmed a **test bug, not a provider bug**:
`gost_cipher_omac_tls_update()`'s decrypt branch runs a single
`EVP_CipherUpdate()` over the *whole* `ptlen + mac_len`-byte record
(encrypted fragment || encrypted MAC) and only afterwards verifies the
MAC and reports back `*outl = ptlen` -- but per the standard EVP
stream-cipher contract (CTR has block size 1, so output length always
equals input length) it still physically writes all `ptlen + mac_len`
bytes to the caller's `out` buffer, exactly as `outsize < inl` at
`ciphers/cipher_omac.c:758` requires the caller to have provided. `pt` in
`test_tls12additional.c`'s `test_roundtrip()` was sized to `ptlen`
only, unlike `ct0`/`ct1` (correctly sized `ptlen + 16` right next to
it) -- an oversight, not a hidden assumption about how much of the
buffer decryption actually touches. It did not reproduce as an
observable failure in a normal (non-ASAN) build (silently touching
adjacent stack bytes without corrupting anything read back afterwards),
so `ctest` alone never showed it. Fixed by sizing `pt` the same way as
`ct0`/`ct1` (`ptlen + 16`).

## Running

The test suite is built **and run** by default: a plain
`cmake --build .` compiles the tests/*.c executables (into
`<builddir>/tests`, next to nothing that gets installed), registers them
with ctest together with the Perl/TAP suite, and once the build is done
runs the whole suite (`tests/run_tests.cmake`), in the spirit of
OpenSSL's `make test`: every test runs even if others fail, one line per
test as it finishes (plus the full output of any failed test), then an
overall verdict:

```
==================================================================
  Test suite: FAIL -- 31 of 32 tests passed, 1 failed:
      tlstree
  Details: output of the failed tests above;
  re-run one with: ctest --test-dir <builddir> -R <name> -V
==================================================================
```

If anything failed the build exits non-zero. The run is repeated only
when the provider or a test was rebuilt.

```sh
cmake -S .. -B ../build \
      -DOPENSSL_ROOT_DIR=/path/to/patched/openssl      # OpenSSL 4.0+ with patches/openssl-<version>.patch
cmake --build ../build -j                              # builds and runs the tests
ctest --test-dir ../build --output-on-failure          # re-run by hand at any time
```

Options:

- `-DRUN_TESTS=OFF` -- build the tests but do not run them as part of
  the build (run `ctest` by hand, as with gost-engine or OpenSSL's
  `make test`).
- `-DTESTS=OFF` -- do not build the tests at all (only the provider).

When cross-compiling without `CMAKE_CROSSCOMPILING_EMULATOR` the tests
are built but not run.

### Optional Java cross-test

`cross-crypto-gost-with-provider` compares gost-provider's EVP results
with the independent Java implementation in
[redstarssystems/crypto-gost](https://github.com/redstarssystems/crypto-gost)
(the upstream project is also hosted at
[GitFlic](https://gitflic.ru/project/red-stars-systems/crypto-gost)).
It covers Streebog, HMAC, Kuznyechik modes and MGM, ACPKM, GOST 34.10-2012
signatures/key exchange, KExp15, KDF_TREE, and PBKDF2. It also checks
cross-implementation key encoding and rejects tampered signatures/tags.

The test is opt-in because it needs a JDK 21 and a separately built
`crypto-gost-core` 0.8.2 JAR; no Java or network dependency is added to a
normal provider build. Check out the Java project's `v0.8.2` release and
build the JAR from its root:

```sh
git clone --branch v0.8.2 https://github.com/redstarssystems/crypto-gost.git
cd crypto-gost
mvn -pl crypto-gost-core -am -Dmaven.test.skip=true package
cd /path/to/gost-provider
cmake -S . -B build \
      -DOPENSSL_ROOT_DIR=/path/to/patched/openssl \
      -DCROSS_CRYPTO_GOST=ON \
      -DCRYPTO_GOST_CORE_JAR=/path/to/crypto-gost-core/target/crypto-gost-core-0.8.2.jar
cmake --build build
ctest --test-dir build -R cross-crypto-gost-with-provider --output-on-failure
```

The test is registered only when `CROSS_CRYPTO_GOST=ON`; its Java bridge is
compiled into the build directory against the supplied JAR. The dedicated
GitHub Actions workflow runs it against crypto-gost v0.8.2 on Linux.
