cmake_minimum_required(VERSION 3.18 FATAL_ERROR)
# The provider's own version, reported as its "version" parameter
# (openssl list -providers).
project(gost-provider VERSION 0.9.0 LANGUAGES C)

include(GNUInstallDirs)

# The test suite (tests/*.c, registered with ctest, plus the Perl/TAP
# suite and the gost_core/gost_err static libs that exist only to link the
# internals tests) is built by default; -DTESTS=OFF skips it entirely.
# Test executables go to <builddir>/tests, not next to the provider in
# <builddir>/bin, and are never installed.
option(TESTS "Build the test suite" ON)

# The cross-implementation test against redstarssystems/crypto-gost is
# opt-in because it requires a separately built Java library JAR and JDK 21.
option(CROSS_CRYPTO_GOST "Build the optional crypto-gost Java cross-test" OFF)
set(CRYPTO_GOST_CORE_JAR "" CACHE FILEPATH
    "Path to crypto-gost-core-0.8.2.jar (required with CROSS_CRYPTO_GOST=ON)")
if (CROSS_CRYPTO_GOST AND NOT TESTS)
  message(FATAL_ERROR "CROSS_CRYPTO_GOST requires TESTS=ON")
endif()

# With TESTS=ON, a plain `cmake --build .` also runs the suite once the
# build is done (ctest --output-on-failure, per-test results printed to
# the terminal) and fails the build if a test fails. It re-runs only when
# the provider or a test changed. -DRUN_TESTS=OFF builds the tests
# without running them (run `ctest` by hand), as gost-engine and OpenSSL
# (`make test`) do.
option(RUN_TESTS "Run the test suite as part of the build" ON)

# Pass -DAPPS=ON to also build the standalone gostsum/gost12sum tools
# (apps/CMakeLists.txt, installed together with their man pages).
option(APPS "Build the standalone gostsum/gost12sum tools" OFF)

# The legacy TLS 1.2 suite GOST2001-GOST89-GOST89
# (TLS_GOSTR341001_WITH_28147_CNT_IMIT: GOST R 34.10-2001 keys, GOST R
# 34.11-94, GOST 28147-89 with CryptoPro-A), for compatibility with old
# systems. On by default, as in gost-engine:
# no document rules the suite itself out. The provider then also offers
# "gost-mac" in the legacy "MAC as signature" form (macs/mac_legacy.c),
# without which libssl disables the suite at load time; OpenSSL itself is
# not affected. -DGOST_LEGACY_TLS=OFF builds the provider without it. (The
# value is kept in CMakeCache.txt: a build directory configured with OFF
# keeps it until it is set again.)
option(GOST_LEGACY_TLS "Enable the legacy TLS 1.2 suite GOST2001-GOST89-GOST89" ON)
if (GOST_LEGACY_TLS)
  message(STATUS "legacy TLS suite GOST2001-GOST89-GOST89 enabled")
  add_definitions(-DGOST_LEGACY_TLS)
endif()

if (TESTS)
  enable_testing()
endif()

find_package(OpenSSL 4.0 REQUIRED)

if (NOT DEFINED OPENSSL_ROOT_DIR)
  get_filename_component(OPENSSL_ROOT_DIR ${OPENSSL_INCLUDE_DIR} DIRECTORY)
  message(STATUS "Setting OpenSSL root: ${OPENSSL_ROOT_DIR}")
endif()
find_program(OPENSSL_PROGRAM openssl
  PATHS ${OPENSSL_ROOT_DIR} PATH_SUFFIXES apps bin NO_DEFAULT_PATH)
if(OPENSSL_PROGRAM)
  message(STATUS "Found OpenSSL application: ${OPENSSL_PROGRAM}")
else()
  # Only the Perl/TAP suite runs the openssl application.
  message(WARNING "No openssl application under ${OPENSSL_ROOT_DIR} (apps/, bin/): "
                  "the Perl tests are skipped")
  set(SKIP_PERL_TESTS 1)
endif()
include_directories(${OPENSSL_INCLUDE_DIR})

# The provider needs OpenSSL with the gost-provider patch applied
# (patches/openssl-<version>.patch, see patches/README.md). The patch
# defines OPENSSL_GOST_PATCH in <openssl/opensslv.h>; which patch it is
# follows from the OpenSSL version. No upper bound on the OpenSSL version.
file(STRINGS "${OPENSSL_INCLUDE_DIR}/openssl/opensslv.h" _gost_patch_line
     REGEX "^#[\t ]*define[\t ]+OPENSSL_GOST_PATCH([\t ]|$)")
if(NOT _gost_patch_line)
  message(FATAL_ERROR
    "OpenSSL ${OPENSSL_VERSION} at ${OPENSSL_INCLUDE_DIR} is not patched for gost-provider "
    "(no OPENSSL_GOST_PATCH in openssl/opensslv.h).\n"
    "Patch OpenSSL with patches/openssl-<version>.patch (see patches/README.md) "
    "and pass -DOPENSSL_ROOT_DIR=<path-to-patched-openssl>.")
endif()
message(STATUS "OpenSSL ${OPENSSL_VERSION} with the gost-provider patch")
# Shared cross-directory headers as source/<topic>/... is split out of the
# flat source/ layout; included as "gost/xxx.h"
# from anywhere, same as OpenSSL's include/internal/.
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include)

# Where the provider module is installed: the directory the OpenSSL found
# above loads modules from (`openssl version -m`, MODULESDIR), so that it
# finds the module without OPENSSL_MODULES. -DOPENSSL_MODULES_DIR=<dir>
# overrides it; without the openssl application (or when
# cross-compiling) it falls back to <libdir>/ossl-modules under the
# install prefix.
if(NOT OPENSSL_MODULES_DIR)
  set(_gost_modules_dir "")
  if(OPENSSL_PROGRAM AND NOT CMAKE_CROSSCOMPILING)
    execute_process(COMMAND ${OPENSSL_PROGRAM} version -m
                    OUTPUT_VARIABLE _gost_version_m
                    RESULT_VARIABLE _gost_version_m_rc
                    ERROR_QUIET OUTPUT_STRIP_TRAILING_WHITESPACE)
    if(_gost_version_m_rc EQUAL 0 AND _gost_version_m MATCHES "MODULESDIR: \"([^\"]+)\"")
      set(_gost_modules_dir "${CMAKE_MATCH_1}")
    endif()
  endif()
  if(NOT _gost_modules_dir)
    set(_gost_modules_dir ${CMAKE_INSTALL_LIBDIR}/ossl-modules)
  endif()
  set(OPENSSL_MODULES_DIR "${_gost_modules_dir}" CACHE PATH
      "Install directory of the provider module (OpenSSL MODULESDIR)")
endif()
message(STATUS "Provider module install directory: ${OPENSSL_MODULES_DIR}")

include(cmake/compiler.cmake)

option(ASAN "Build with AddressSanitizer (skips the Perl tests)" OFF)
if (ASAN)
  message(STATUS "address sanitizer enabled")
  set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=address -g3 -fno-omit-frame-pointer")
  set(SKIP_PERL_TESTS 1)
endif()

if (CMAKE_SYSTEM_NAME STREQUAL "Windows")
  set(SKIP_PERL_TESTS 1)
endif()

check_c_source_runs("
  int main(void) {
    char buf[16] = { 0, 1, 2 };
    int *p = (int *)(buf + 1);
    int *q = (int *)(buf + 2);
    return (*p == *q);
  }
  " RELAXED_ALIGNMENT)
if (NOT RELAXED_ALIGNMENT)
  add_definitions(-DSTRICT_ALIGNMENT)
endif()

if(MSVC)
  set(BIN_DIRECTORY bin/$<CONFIG>/)
else()
  set(BIN_DIRECTORY bin)
endif()

set(OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/${BIN_DIRECTORY})

#set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${OUTPUT_DIRECTORY})
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${OUTPUT_DIRECTORY})
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${OUTPUT_DIRECTORY})

set(GOST_89_SOURCE_FILES
        source/ciphers/gost89.c
        )

set(GOST_HASH_SOURCE_FILES
        source/digests/gosthash.c
        )

# Algorithm-agnostic GOST_HASH_CTX dispatch (include/gost/hash.h) shared by
# both GOST_HASH_SOURCE_FILES and GOST_HASH_2012_SOURCE_FILES -- and, via
# apps/ below, by gostsum/gost12sum directly. Deliberately has no hard
# dependency on either algorithm's headers, so it can be linked into
# gost12sum without pulling in gost89.c/gosthash.c (see apps/ comment).
set(GOST_HASH_CTX_SOURCE_FILES
        source/digests/hashctx.c
        source/digests/hashctx.h
        )

set(GOST_HASH_2012_SOURCE_FILES
        source/digests/gosthash2012.c
        source/digests/gosthash2012_const.h
        source/digests/gosthash2012_precalc.h
        source/digests/gosthash2012_ref.h
        source/digests/gosthash2012_sse2.h
        )

set(GOST_GRASSHOPPER_SOURCE_FILES
        source/ciphers/grasshopper/grasshopper.h
        source/ciphers/grasshopper/grasshopper_cipher.c
        source/ciphers/grasshopper/grasshopper_cipher.h
        source/ciphers/grasshopper/grasshopper_core.c
        source/ciphers/grasshopper/grasshopper_core.h
        source/ciphers/grasshopper/grasshopper_defines.c
        source/ciphers/grasshopper/grasshopper_defines.h
        source/ciphers/grasshopper/grasshopper_galois_precompiled.c
        source/ciphers/grasshopper/grasshopper_math.h
        source/ciphers/grasshopper/grasshopper_precompiled.c
        source/ciphers/grasshopper/grasshopper_precompiled.h
        )

set(GOST_ERR_SOURCE_FILES
        include/gost/errors.h
        source/errors.c
        )

set(GOST_CORE_SOURCE_FILES
        include/gost/asn1.h
        include/gost/crypto.h
        include/gost/kdf.h
        include/gost/keyexpimp.h
        source/asn1.c
        source/asymciphers/keyexpimp.c
        source/ciphers/padding.c
        source/kdfs/kdf_local.h
        source/kdfs/kdf_util.c
        source/kdfs/kdftree.c
        )

# CryptoPro-specific mechanisms (source/cryptopro/, <gost/cryptopro.h>):
# the RFC 4357 key wrap here; the PKCS#12 shrouded keybag is listed in
# PROVIDER_SOURCE_FILES (it registers a PBE and a provider cipher)
set(GOST_CRYPTOPRO_SOURCE_FILES
        include/gost/cryptopro.h
        source/cryptopro/cryptopro_keywrap.c
        )

# GOST R 34.10 key encoding/decoding (source/encode/), shared by the
# encoders/decoders (source/encode/encoder.c, decoder.c -- listed in
# PROVIDER_SOURCE_FILES with the other operation tables) and asym_cipher/kem
set(GOST_ENCODE_SOURCE_FILES
        include/gost/codecs.h
        source/encode/codecs.c
        source/encode/encode_local.h
        )

# GOST R 34.10-2001/2012 elliptic curves: parameters, keys, signature,
# key agreement (source/ec/) and the ECCKiila-generated point
# multiplication backends (source/ec/ecckiila/, see README.md there)
set(GOST_EC_SOURCE_FILES
        include/gost/ec.h
        source/ec/derive.c
        source/ec/ec_local.h
        source/ec/ecckiila/ecp_id_GostR3410_2001_CryptoPro_A_ParamSet.c
        source/ec/ecckiila/ecp_id_GostR3410_2001_CryptoPro_B_ParamSet.c
        source/ec/ecckiila/ecp_id_GostR3410_2001_CryptoPro_C_ParamSet.c
        source/ec/ecckiila/ecp_id_GostR3410_2001_TestParamSet.c
        source/ec/ecckiila/ecp_id_tc26_gost_3410_2012_256_paramSetA.c
        source/ec/ecckiila/ecp_id_tc26_gost_3410_2012_512_paramSetA.c
        source/ec/ecckiila/ecp_id_tc26_gost_3410_2012_512_paramSetB.c
        source/ec/ecckiila/ecp_id_tc26_gost_3410_2012_512_paramSetC.c
        source/ec/key.c
        source/ec/keygen.c
        source/ec/params.c
        source/ec/sign.c
        )

set(GOST_LIB_SOURCE_FILES
        ${GOST_CORE_SOURCE_FILES}
        ${GOST_89_SOURCE_FILES}
        ${GOST_HASH_SOURCE_FILES}
        ${GOST_HASH_2012_SOURCE_FILES}
        ${GOST_HASH_CTX_SOURCE_FILES}
        ${GOST_GRASSHOPPER_SOURCE_FILES}
        ${GOST_CRYPTOPRO_SOURCE_FILES}
        ${GOST_EC_SOURCE_FILES}
        ${GOST_ENCODE_SOURCE_FILES}
        )

set(PROVIDER_SOURCE_FILES
        include/gost/lsan.h
        include/gost/math.h
        include/gost/provider.h
        include/gost/tls.h
        source/asymciphers/a_cipher.c
        source/ciphers/cipher.c
        source/ciphers/cipher_mgm.c
        source/ciphers/cipher_omac.c
        source/ciphers/kexp15.c
        source/ciphers/keywrap.c
        source/ciphers/magma/magma_cipher.c
        source/ciphers/math.c
        source/cryptopro/keybag.c
        source/cryptopro/keybag_asn1.c
        source/cryptopro/keybag_asn1.h
        source/digests/digest.c
        source/encode/decoder.c
        source/encode/encoder.c
        source/exchange/keyexch.c
        source/kdfs/kdf.c
        source/kem/kem.c
        source/keymgmt/keymgmt.c
        source/macs/mac.c
        source/macs/mac_legacy.c
        source/macs/mac_local.h
        source/macs/omac.c
        source/macs/omac_acpkm.c
        source/provider.c
        source/signature/signature.c
        source/tls.c
        )

# Static libraries used only by the "internals" test binaries below
# (test_ecdhe, test_curves, test_keyexpimp, test_gost89, test_tlstree),
# which call GOST math/ASN.1/keyexpimp code directly instead of going
# through EVP/the provider.
if (TESTS)
add_library(gost_core STATIC ${GOST_LIB_SOURCE_FILES})
set_target_properties(gost_core PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_link_libraries(gost_core PRIVATE OpenSSL::Crypto)
# See GOST_HASH_CTX_SOURCE_FILES above -- gost_core links OpenSSL::Crypto
# anyway, so let hashctx.c/gosthash.c/gosthash2012.c use
# OPENSSL_malloc/OPENSSL_clear_free instead of plain malloc/free.
target_compile_definitions(gost_core PRIVATE OPENSSL_BUILD)
add_library(gost_err STATIC ${GOST_ERR_SOURCE_FILES})
set_target_properties(gost_err PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_link_libraries(gost_err PRIVATE OpenSSL::Crypto)
endif()

set(TEST_ENVIRONMENT_COMMON
        CMAKE_CURRENT_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
        PERL5LIB=${CMAKE_CURRENT_SOURCE_DIR}/tests
        OPENSSL_PROGRAM=${OPENSSL_PROGRAM}
        OPENSSL_MODULES=${CMAKE_RUNTIME_OUTPUT_DIRECTORY}
        OPENSSL_CRYPTO_LIBRARY=${OPENSSL_CRYPTO_LIBRARY}
        )

set(TEST_ENVIRONMENT_PROVIDER
       ${TEST_ENVIRONMENT_COMMON}
       OPENSSL_CONF=${CMAKE_CURRENT_SOURCE_DIR}/tests/provider.cnf
       )

###################################################################################################################
if (TESTS)
add_executable(test_digest tests/test_digest.c)
target_link_libraries(test_digest OpenSSL::Crypto)
add_test(NAME digest-with-provider COMMAND test_digest)
set_tests_properties(digest-with-provider
 PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# GOST R 34.11-94 known-answer test (RFC 5831): internals test, links
# gost_core directly. The public "md_gost94" EVP digest hardcodes the
# CryptoPro S-box parameter set (see digests/digest.c), but the RFC 5831
# vectors are defined against GostR3411_94_TestParamSet, so this has to
# go through GOST_HASH_CTX_init_test() (include/gost/hash.h) directly
# rather than EVP to pick that parameter set -- it doesn't need a
# provider config either way.
add_executable(test_gosthash tests/test_gosthash.c)
target_link_libraries(test_gosthash gost_core gost_err)
add_test(NAME gosthash94 COMMAND test_gosthash)

# GOST R 34.11-2012 (Streebog) known-answer test (RFC 6986). Streebog has
# no configurable S-box parameter set, so this goes through the real
# public EVP digest ("md_gost12_256"/"md_gost12_512") via the provider,
# exercising the actual code path applications use.
add_executable(test_gosthash2012 tests/test_gosthash2012.c)
target_link_libraries(test_gosthash2012 OpenSSL::Crypto)
add_test(NAME streebog-with-provider COMMAND test_gosthash2012)
set_tests_properties(streebog-with-provider
 PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

if (CROSS_CRYPTO_GOST)
  if (NOT CRYPTO_GOST_CORE_JAR OR NOT EXISTS "${CRYPTO_GOST_CORE_JAR}")
    message(FATAL_ERROR
      "CROSS_CRYPTO_GOST requires -DCRYPTO_GOST_CORE_JAR=<path-to-crypto-gost-core-0.8.2.jar>")
  endif()
  find_package(Java 21 REQUIRED COMPONENTS Runtime Development)

  set(CRYPTO_GOST_JAVA_DIR "${CMAKE_CURRENT_BINARY_DIR}/cross_crypto_gost")
  set(CRYPTO_GOST_JAVA_CLASS "${CRYPTO_GOST_JAVA_DIR}/CrossCryptoGost.class")
  add_custom_command(
    OUTPUT "${CRYPTO_GOST_JAVA_CLASS}"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${CRYPTO_GOST_JAVA_DIR}"
    COMMAND ${CMAKE_COMMAND} -E chdir "${CRYPTO_GOST_JAVA_DIR}"
            "${Java_JAR_EXECUTABLE}" xf "${CRYPTO_GOST_CORE_JAR}"
    COMMAND "${Java_JAVAC_EXECUTABLE}" -encoding UTF-8
            -classpath "${CRYPTO_GOST_JAVA_DIR}"
            -d "${CRYPTO_GOST_JAVA_DIR}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/cross_crypto_gost/CrossCryptoGost.java"
    DEPENDS
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/cross_crypto_gost/CrossCryptoGost.java"
      "${CRYPTO_GOST_CORE_JAR}"
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
    VERBATIM
    COMMENT "Compiling the crypto-gost Java test bridge")
  add_custom_target(cross_crypto_gost_java DEPENDS "${CRYPTO_GOST_JAVA_CLASS}")

  add_executable(test_cross_crypto_gost tests/test_cross_crypto_gost.c)
  target_link_libraries(test_cross_crypto_gost OpenSSL::Crypto)
  add_dependencies(test_cross_crypto_gost cross_crypto_gost_java)
  add_test(NAME cross-crypto-gost-with-provider COMMAND test_cross_crypto_gost)
  set_tests_properties(cross-crypto-gost-with-provider
    PROPERTIES ENVIRONMENT
      "${TEST_ENVIRONMENT_PROVIDER};JAVA_PROGRAM=${Java_JAVA_EXECUTABLE};CRYPTO_GOST_CLASSES=${CRYPTO_GOST_JAVA_DIR}")
endif()

add_executable(test_ciphers tests/test_ciphers.c)
target_link_libraries(test_ciphers OpenSSL::Crypto)
add_test(NAME ciphers-with-provider COMMAND test_ciphers)
set_tests_properties(ciphers-with-provider
 PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# GOST 28147-89 (Magma predecessor) cipher/OMAC known-answer tests.
# This is an internals testing program (see test_gost89 below): it calls
# gost89.c's low-level primitives directly with an explicit S-box per
# vector, since the vectors span multiple S-box parameter sets and one
# of the modes tested (ECB) has no registered EVP cipher in this
# provider. It doesn't need a provider config.
add_executable(test_gost2814789 tests/test_gost2814789.c)
target_link_libraries(test_gost2814789 gost_core gost_err)
add_test(NAME gost2814789 COMMAND test_gost2814789)

# test_curves/test_ecdhe/test_keyexpimp/test_gost89 are internals testing
# programs: they link the GOST math/ASN.1/keyexpimp code directly
# (gost_core/gost_err) instead of going through EVP. Those that derive
# keys (VKO in test_ecdhe/test_derive, KDF in test_keyexpimp/test_tlstree)
# still fetch Streebog (md_gost12_256) through EVP, so they run with the
# provider config.
add_executable(test_ecdhe tests/test_ecdhe.c)
target_link_libraries(test_ecdhe gost_core gost_err)
add_test(NAME ecdhe COMMAND test_ecdhe)
set_tests_properties(ecdhe
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

add_executable(test_curves tests/test_curves.c)
target_link_libraries(test_curves gost_core gost_err)
add_test(NAME curves COMMAND test_curves)

add_executable(test_params tests/test_params.c)
target_link_libraries(test_params OpenSSL::Crypto)
add_test(NAME parameters-with-provider COMMAND test_params)
set_tests_properties(parameters-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# test_derive is an internals testing program: fixed-vector VKO/KEG
# known-answer tests need to plug in an exact private key, but
# keymgmt/keymgmt.c does not implement OSSL_FUNC_KEYMGMT_IMPORT (see the
# comment there), so there is no public EVP_PKEY_fromdata() path to do
# that -- it links the GOST EC/keyx code directly (gost_core/gost_err)
# instead. VKO fetches Streebog through EVP, hence the provider config;
# the same config serves its last section, VKO through EVP_PKEY_derive*()
# with the provider, for every GOST key type.
add_executable(test_derive tests/test_derive.c)
target_link_libraries(test_derive gost_core gost_err)
add_test(NAME derive COMMAND test_derive)
set_tests_properties(derive
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

add_executable(test_sign tests/test_sign.c)
target_link_libraries(test_sign OpenSSL::Crypto)
add_test(NAME sign/verify-with-provider COMMAND test_sign)
set_tests_properties(sign/verify-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# Public keys outside the prime-order subgroup (cofactor h = 4 parameter
# sets) are rejected on every import path (GHSA-c92j-m65q-j326 of
# gost-engine).
add_executable(test_subgroup tests/test_subgroup.c)
target_link_libraries(test_subgroup OpenSSL::Crypto)
add_test(NAME subgroup-with-provider COMMAND test_subgroup)
set_tests_properties(subgroup-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# OSSL_OP_KEM (source/kem/kem.c): encapsulate/decapsulate round-trip, the
# "auth" variant, non-determinism, and tamper rejection. Previously read
# but never exercised end to end.
add_executable(test_kem tests/test_kem.c)
target_link_libraries(test_kem OpenSSL::Crypto)
add_test(NAME kem-with-provider COMMAND test_kem)
set_tests_properties(kem-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# OSSL_OP_ASYM_CIPHER (source/asymciphers/a_cipher.c): GOST
# key-transport encrypt/decrypt round-trip for both the legacy CryptoPro (GOST2001) and
# 2018 KExp15-based (GOST2012-256/512) schemes, plus tamper rejection for
# the latter. Previously read but never exercised end to end.
add_executable(test_asym_cipher tests/test_asym_cipher.c)
target_link_libraries(test_asym_cipher OpenSSL::Crypto)
add_test(NAME asym-cipher-with-provider COMMAND test_asym_cipher)
set_tests_properties(asym-cipher-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

add_executable(test_tls tests/test_tls.c)
target_link_libraries(test_tls OpenSSL::SSL)
add_test(NAME TLS-with-provider COMMAND test_tls)
set_tests_properties(TLS-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# TLS 1.2 TLS_GOSTR341112_256_WITH_{MAGMA,KUZNYECHIK}_CTR_OMAC (RFC 9189,
# Р 1323565.1.020-2018): records protected the way the stock libssl record
# layer does it (magma/kuznyechik-mac in the legacy "MAC as signature"
# form, macs/mac_legacy.c; magma/kuznyechik-ctr-acpkm; TLSTREE in both),
# official examples of Appendix A.1.2. Live handshake: test_tls.
add_executable(test_tls12additional tests/test_tls12additional.c)
target_link_libraries(test_tls12additional OpenSSL::Crypto)
add_test(NAME tls12additional-with-provider COMMAND test_tls12additional)
set_tests_properties(tls12additional-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# TLS 1.2 TLS_GOSTR341112_256_WITH_28147_CNT_IMIT (RFC 9189): official
# examples of Appendix A.2 -- records (legacy "MAC as signature" form of
# gost-mac-12, macs/mac_legacy.c; gost89-cnt-12 with TLS MAC removal) and
# ClientKeyExchange (KEG_28147 + KExp28147). Live handshake: test_tls.
add_executable(test_tls12cntimit tests/test_tls12cntimit.c)
target_link_libraries(test_tls12cntimit OpenSSL::Crypto)
add_test(NAME tls12cntimit-with-provider COMMAND test_tls12cntimit)
set_tests_properties(tls12cntimit-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# TLSTREE (Р 50.1.113-2016 KDF-based per-record key diversification) is an
# internals test: it calls gost_tlstree_*() directly against fixed vectors.
add_executable(test_tlstree tests/test_tlstree.c)
target_link_libraries(test_tlstree gost_core gost_err)
add_test(NAME tlstree COMMAND test_tlstree)
set_tests_properties(tlstree
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# OSSL_OP_KDF (source/kdfs/kdf.c) through EVP_KDF: the provider wrapper
# around KDF_TREE (names, key/label/seed/representation, default label,
# dupctx, reset, invalid input). The algorithm itself is covered by the
# KAT in test_keyexpimp.
add_executable(test_kdf tests/test_kdf.c)
target_link_libraries(test_kdf OpenSSL::Crypto)
add_test(NAME kdf-with-provider COMMAND test_kdf)
set_tests_properties(kdf-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# Error reporting through the core (source/errors.c, provider-base(7)):
# library/reason text, function and file of provider errors, all reason
# codes, and several provider instances loaded and unloaded.
add_executable(test_errors tests/test_errors.c)
target_link_libraries(test_errors OpenSSL::Crypto)
add_test(NAME errors-with-provider COMMAND test_errors)
set_tests_properties(errors-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")
# The module unloaded and loaded again (no provider in the default
# context); under ASan, LeakSanitizer checks the unload.
add_test(NAME errors-unload COMMAND test_errors unload)
set_tests_properties(errors-unload
  PROPERTIES ENVIRONMENT
  "${TEST_ENVIRONMENT_COMMON};OPENSSL_CONF=${CMAKE_CURRENT_SOURCE_DIR}/tests/no-provider.cnf")

add_executable(test_context tests/test_context.c)
target_link_libraries(test_context OpenSSL::Crypto)
add_test(NAME context-with-provider COMMAND test_context)
set_tests_properties(context-with-provider
 PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# test_keyexpimp is an internals testing program; its KDF fetches
# Streebog through EVP, hence the provider config.
add_executable(test_keyexpimp tests/test_keyexpimp.c)
target_link_libraries(test_keyexpimp gost_core gost_err)
add_test(NAME keyexpimp COMMAND test_keyexpimp)
set_tests_properties(keyexpimp
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# test_gost89 is an internals testing program, it doesn't need a test env
add_executable(test_gost89 tests/test_gost89.c)
target_link_libraries(test_gost89 gost_core gost_err)
add_test(NAME gost89 COMMAND test_gost89)

# Without random numbers for the secrets (RAND_priv_bytes): keys, ciphers,
# MAC and key transport through the provider, gost_key()/magma_key() and
# the RFC 4357 key wrap directly (gost_core)
add_executable(test_rand_failure tests/test_rand_failure.c)
target_link_libraries(test_rand_failure gost_core gost_err OpenSSL::Crypto)
add_test(NAME rand-failure-with-provider COMMAND test_rand_failure)
set_tests_properties(rand-failure-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# MGM (Multilinear Galois Mode, Р 1323565.1.026-2019) AEAD known-answer
# tests through the standard EVP AEAD interface of the provider. Live
# TLS 1.3 handshakes with MGM suites: test_tls13handshake.
add_executable(test_mgm tests/test_mgm.c)
target_link_libraries(test_mgm OpenSSL::Crypto)
add_test(NAME mgm-with-provider COMMAND test_mgm)
set_tests_properties(mgm-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# PKCS#12 (PFX): RFC 9337 Appendix A PBKDF2/HMAC_GOSTR3411 known-answer
# test, plus an end-to-end PKCS12_create/set_mac/parse round-trip matrix
# (legacy gost89 PBE, RFC 9337 CTR-ACPKM, RFC 9337 CTR-ACPKM-OMAC) that
# asserts both RFC 9337 section 7.3's cipher-parameters ASN.1 shape and
# byte-identical key/cert recovery. See tests/test_pkcs12.c for references.
add_executable(test_pkcs12 tests/test_pkcs12.c)
target_link_libraries(test_pkcs12 OpenSSL::Crypto)
add_test(NAME pkcs12-with-provider COMMAND test_pkcs12)
set_tests_properties(pkcs12-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# CryptoPro proprietary keybag decode (OID 1.2.840.113549.1.12.1.80, see
# source/cryptopro/keybag.c). No RFC/public KAT exists for this format,
# so the test acts as an independent encoder (own KDF/CFB/ECB primitives,
# shared ASN.1 schema only) and drives the real registered EVP_PBE entry
# point end to end. See tests/test_cryptopro_keybag.c for details.
add_executable(test_cryptopro_keybag
  tests/test_cryptopro_keybag.c
  source/ciphers/gost89.c
  source/cryptopro/keybag_asn1.c
  )
target_link_libraries(test_cryptopro_keybag OpenSSL::Crypto)
# gost89.c is compiled here directly; without OPENSSL_BUILD it would
# contain only the GOST R 34.11-94 part
target_compile_definitions(test_cryptopro_keybag PRIVATE OPENSSL_BUILD)
# Internals test: reads the private cryptopro/keybag_asn1.h directly, so it
# gets that one directory on its include path (like OpenSSL's
# ec_internal_test), instead of a global -I source.
target_include_directories(test_cryptopro_keybag PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/source/cryptopro)
add_test(NAME cryptopro-keybag-with-provider COMMAND test_cryptopro_keybag)
set_tests_properties(cryptopro-keybag-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# Official CMS examples (TK26CMS Appendix В.1-В.4: DigestedData and
# SignedData with GOST R 34.11/34.10-2012) verified with the provider,
# signer certificates from TK26IOK Appendix Б. Stock libcrypto CMS code,
# no patch needed.
add_executable(test_cms_examples tests/test_cms_examples.c)
target_link_libraries(test_cms_examples OpenSSL::Crypto)
add_test(NAME cms-examples-with-provider COMMAND test_cms_examples)
set_tests_properties(cms-examples-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# Gost28147-89-Parameters (RFC 4357 section 10.1) as the gost89 cipher's
# AlgorithmIdentifier parameters: EVP param_to_asn1/asn1_to_param and PBES2.
# Stock libcrypto code paths, no patch needed. Links
# source/asn1.c to decode the parameters structurally, same convention as
# test_cms_kari.
add_executable(test_gost89_algid tests/test_gost89_algid.c source/asn1.c)
target_link_libraries(test_gost89_algid OpenSSL::Crypto)
add_test(NAME gost89-algid-with-provider COMMAND test_gost89_algid)
set_tests_properties(gost89-algid-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# CMS EnvelopedData (RFC 4490 section 10.1 KeyTransRecipientInfo):
# crypto/cms/cms_prov.c of the patched OpenSSL takes keyEncryptionAlgorithm
# from the provider's "algorithm-id" (source/asymciphers/a_cipher.c) or, if
# unset, from the recipient certificate. The gost89 content-encryption case
# relies on the provider-only content cipher lookup on decrypt (cms_enc.c).
# Links source/asn1.c to check contentEncryptionAlgorithm.
add_executable(test_cms tests/test_cms.c source/asn1.c)
target_link_libraries(test_cms OpenSSL::Crypto)
add_test(NAME cms-with-provider COMMAND test_cms)
set_tests_properties(cms-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# Official CMS examples of Р 1323565.1.025-2019 Appendix A (A.7.3/A.7.4
# EnvelopedData with KExp15 key transport, A.9.1/A.9.2 EncryptedData,
# content-mac).
add_executable(test_cms_r025 tests/test_cms_r025.c)
target_link_libraries(test_cms_r025 OpenSSL::Crypto)
add_test(NAME cms-r025-with-provider COMMAND test_cms_r025)
set_tests_properties(cms-r025-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# CMS KeyAgreeRecipientInfo (KARI) for GOST keys (Р 50.1.112-2016 section 6 /
# TK26CMS section 6.1 DH/VKO-based transport key container protection),
# through CMS_KEY_AGREE and crypto/cms/cms_prov.c of the patched OpenSSL.
# Links source/asn1.c directly to inspect the
# Gost28147-89-KeyWrapParameters ASN.1 structurally, same convention as
# test_cryptopro_keybag linking source/cryptopro/keybag_asn1.c.
add_executable(test_cms_kari tests/test_cms_kari.c source/asn1.c)
target_link_libraries(test_cms_kari OpenSSL::Crypto)
add_test(NAME cms-kari-with-provider COMMAND test_cms_kari)
set_tests_properties(cms-kari-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# PFX (PKCS#12) with DH/VKO protection (Р 50.1.112-2016 sections 6-7).
# Builds authSafe = signedData wrapping an AuthenticatedSafe whose one element is the GOST KARI
# EnvelopedData test_cms_kari.c already validates, assembled directly at the
# DER level (no macData, no PKCS7-based PKCS12_pack_authsafes()).
add_executable(test_pkcs12_dh tests/test_pkcs12_dh.c)
target_link_libraries(test_pkcs12_dh OpenSSL::Crypto)
add_test(NAME pkcs12-dh-with-provider COMMAND test_pkcs12_dh)
set_tests_properties(pkcs12-dh-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# X.509 certificate / CRL / PKCS#10 request round-trip for GOST R 34.10-2012
# keys -- RFC 9215 and its national counterpart Р 1323565.1.023.
# Generic ASN.1/EVP code path (no dedicated provider work needed),
# previously untested end to end ("openssl ca/CRL/OCSP scenarios with
# GOST keys").
add_executable(test_x509_pkcs10 tests/test_x509_pkcs10.c)
target_link_libraries(test_x509_pkcs10 OpenSSL::Crypto)
add_test(NAME x509-pkcs10-with-provider COMMAND test_x509_pkcs10)
set_tests_properties(x509-pkcs10-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# Encrypted PKCS#8 (PEM, PBES2) of GOST keys with GOST ciphers and
# aes-256-cbc: the encoder fetches the cipher in the provider's child
# library context (source/provider.c).
add_executable(test_pem_encrypt tests/test_pem_encrypt.c)
target_link_libraries(test_pem_encrypt OpenSSL::Crypto)
add_test(NAME pem-encrypt-with-provider COMMAND test_pem_encrypt)
set_tests_properties(pem-encrypt-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# Live TLS 1.3 handshakes with the GOST MGM suites (Р 1323565.1.030).
add_executable(test_tls13handshake tests/test_tls13handshake.c)
target_link_libraries(test_tls13handshake OpenSSL::Crypto OpenSSL::SSL)
add_test(NAME tls13handshake-with-provider COMMAND test_tls13handshake)
set_tests_properties(tls13handshake-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

# TLS 1.3: the signature scheme is the one for the curve of the key
# (RFC 9367, 5.2), the "tls-sigalg" parameter of the key and the patch
add_executable(test_tls13_sigalg tests/test_tls13_sigalg.c)
target_link_libraries(test_tls13_sigalg OpenSSL::Crypto OpenSSL::SSL)
add_test(NAME tls13-sigalg-with-provider COMMAND test_tls13_sigalg)
set_tests_properties(tls13-sigalg-with-provider
  PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")

if(NOT SKIP_PERL_TESTS)
    execute_process(COMMAND perl -MTest2::V0 -e ""
       ERROR_QUIET RESULT_VARIABLE MISSING_TEST2_V0)
    find_program(HAVE_PROVE NAMES prove)
    if(NOT MISSING_TEST2_V0 AND HAVE_PROVE)
      add_test(NAME provider
          COMMAND prove --merge -PWrapOpenSSL ${CMAKE_CURRENT_SOURCE_DIR}/tests :: provider)
      set_tests_properties(provider PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")
    else()
      message(STATUS "No Test2::V0 perl module or prove: Perl tests skipped")
    endif()
endif()

# All test executables (every test_* target above) are built into
# <builddir>/tests rather than <builddir>/bin, which holds only what gets
# installed (the provider module/library, and the tools with -DAPPS=ON).
# The tests still load the provider from <builddir>/bin (OPENSSL_MODULES
# in TEST_ENVIRONMENT_COMMON above).
set(TEST_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
get_property(_gost_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
set(GOST_TEST_TARGETS)
foreach(_t IN LISTS _gost_targets)
  if(_t MATCHES "^test_")
    list(APPEND GOST_TEST_TARGETS ${_t})
  endif()
endforeach()
set_target_properties(${GOST_TEST_TARGETS} PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${TEST_OUTPUT_DIRECTORY})

# Run the suite as part of the default build (see RUN_TESTS above), via
# tests/run_tests.cmake: all tests run even if some fail, then an overall
# PASS/FAIL verdict with the pass count and the failed tests is printed.
# The stamp file makes it re-run only when the provider or a test
# executable was rebuilt. Not possible when cross-compiling without an
# emulator.
if(RUN_TESTS)
  if(CMAKE_CROSSCOMPILING AND NOT CMAKE_CROSSCOMPILING_EMULATOR)
    message(STATUS "Cross-compiling: tests are built but not run (RUN_TESTS ignored)")
  else()
    include(ProcessorCount)
    ProcessorCount(_gost_nproc)
    if(_gost_nproc EQUAL 0)
      set(_gost_nproc 1)
    endif()
    add_custom_command(
      OUTPUT ${TEST_OUTPUT_DIRECTORY}/ctest.stamp
      COMMAND ${CMAKE_COMMAND}
              -DCTEST=${CMAKE_CTEST_COMMAND} -DJOBS=${_gost_nproc}
              -DCONFIG=$<CONFIG> -DBUILD_DIR=${CMAKE_BINARY_DIR}
              -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_tests.cmake
      COMMAND ${CMAKE_COMMAND} -E touch ${TEST_OUTPUT_DIRECTORY}/ctest.stamp
      DEPENDS gost_prov ${GOST_TEST_TARGETS}
              ${CMAKE_CURRENT_SOURCE_DIR}/tests/provider.cnf
              ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_tests.cmake
      WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
      COMMENT "Running the test suite (ctest); -DRUN_TESTS=OFF to skip"
      VERBATIM)
    add_custom_target(run_tests ALL DEPENDS ${TEST_OUTPUT_DIRECTORY}/ctest.stamp)
  endif()
endif()

endif()
###################################################################################################################

# The GOST provider in module form
add_library(gost_prov MODULE 
  ${PROVIDER_SOURCE_FILES}
  ${GOST_LIB_SOURCE_FILES}
  ${GOST_ERR_SOURCE_FILES}
)
set_target_properties(gost_prov PROPERTIES
  PREFIX "" OUTPUT_NAME "gost" SUFFIX ${CMAKE_SHARED_LIBRARY_SUFFIX}
  COMPILE_DEFINITIONS "BUILDING_GOST_PROVIDER"
)
target_link_libraries(gost_prov PRIVATE OpenSSL::Crypto)
target_compile_definitions(gost_prov PRIVATE OPENSSL_BUILD
  GOST_PROVIDER_VERSION_STR="${PROJECT_VERSION}")

if (NOT MSVC)
# The GOST provider in library form
add_library(lib_gost_prov SHARED
  ${PROVIDER_SOURCE_FILES}
  ${GOST_LIB_SOURCE_FILES}
  ${GOST_ERR_SOURCE_FILES}
)
set_target_properties(lib_gost_prov PROPERTIES
  OUTPUT_NAME "gost"
  COMPILE_DEFINITIONS "BUILDING_GOST_PROVIDER;BUILDING_PROVIDER_AS_LIBRARY"
)
target_link_libraries(lib_gost_prov PRIVATE OpenSSL::Crypto)
target_compile_definitions(lib_gost_prov PRIVATE OPENSSL_BUILD
  GOST_PROVIDER_VERSION_STR="${PROJECT_VERSION}")
endif()

# Standalone GOST hash-sum CLI tools gostsum/gost12sum (apps/CMakeLists.txt),
# md5sum/sha1sum-alike, opt-in with -DAPPS=ON. Self-contained: they compile
# the primitive .c files directly rather than any provider/test library and
# need no OpenSSL; apps/CMakeLists.txt can also be used on its own
# (cmake -S apps -B <builddir>).
if (APPS)
  add_subdirectory(apps)
endif()

# tcl_tests/tls13.try runs only with TLS13_PATCHED_OPENSSL=1. The provider
# builds only against a patched OpenSSL (see above), so it is on by default;
# passed to the tcl tests as 1/0 (tls13.try, is_openssl_bug.tcl compare
# with 1).
option(TLS13_PATCHED_OPENSSL "Run the TLS 1.3 tcl tests (patched OpenSSL)" ON)
if (TLS13_PATCHED_OPENSSL)
  set(_tls13_patched 1)
else()
  set(_tls13_patched 0)
endif()

add_custom_target(tcl_tests_provider
    COMMAND sh -c "OPENSSL_APP='${OPENSSL_PROGRAM}' OPENSSL_CONF='${CMAKE_CURRENT_SOURCE_DIR}/tcl_tests/openssl-gost-provider.cnf' OPENSSL_MODULES='${CMAKE_RUNTIME_OUTPUT_DIRECTORY}' OPENSSL_MODULES_DIR='${CMAKE_RUNTIME_OUTPUT_DIRECTORY}' TLS13_PATCHED_OPENSSL='${_tls13_patched}' OPENSSL_LIBCRYPTO='${OPENSSL_CRYPTO_LIBRARY}' TESTSRC='${CMAKE_CURRENT_SOURCE_DIR}/tcl_tests' TESTDIR='${CMAKE_CURRENT_BINARY_DIR}/tcl_tests_provider' sh run_tcl_tests.sh"
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/tcl_tests)
add_dependencies(tcl_tests_provider gost_prov)

add_custom_target(tcl_tests)
add_dependencies(tcl_tests tcl_tests_provider)

# install provider in module form
install(TARGETS gost_prov
        LIBRARY  DESTINATION ${OPENSSL_MODULES_DIR}
        RUNTIME  DESTINATION ${OPENSSL_MODULES_DIR})
if (NOT MSVC)
# install provider in library form
install(TARGETS lib_gost_prov
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
endif()

if (MSVC)
  install(FILES $<TARGET_PDB_FILE:gost_prov>
    DESTINATION ${OPENSSL_MODULES_DIR} OPTIONAL)
endif()
