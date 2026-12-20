/*
 * Maxim Tishkov 2016
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on gost_grasshopper_core.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

#if defined(__cplusplus)
extern "C" {
#endif

#include "grasshopper_core.h"
#include "grasshopper_math.h"
#include "grasshopper_precompiled.h"
#include "grasshopper_defines.h"

/*
 * Key schedule (GOST R 34.12-2015 4.4.3) through the same precomputed
 * tables as the block operations: grasshopper_pil_enc128 is L(S(x)),
 * grasshopper_l_dec128 is L^-1(x). Evaluating L byte by byte with
 * GF(2^8) multiplications instead made a key schedule cost as much as
 * ~150 block encryptions.
 */

/* L(x) = LS(S^-1(x)) */
static GRASSHOPPER_INLINE void grasshopper_l(grasshopper_w128_t* x, grasshopper_w128_t* buffer) {
    grasshopper_convert128(x, grasshopper_pi_inv);
    grasshopper_append128multi(buffer, x, grasshopper_pil_enc128);
}

// key setup

void grasshopper_set_encrypt_key(grasshopper_round_keys_t* subkeys, const grasshopper_key_t* key) {
    grasshopper_w128_t c, x, y, z, buffer;
    int i;

    for (i = 0; i < 16; i++) {
        // this will be have to changed for little-endian systems
        x.b[i] = key->k.b[i];
        y.b[i] = key->k.b[i + 16];
    }

    grasshopper_copy128(&subkeys->k[0], &x);
    grasshopper_copy128(&subkeys->k[1], &y);

    for (i = 1; i <= 32; i++) {

        // C_i = L(Vec(i))
        grasshopper_zero128(&c);
        c.b[15] = (uint8_t) i;        // load round in lsb
        grasshopper_l(&c, &buffer);

        // F[C_i](x, y) = (LS(x + C_i) + y, x)
        grasshopper_plus128(&z, &x, &c);
        grasshopper_append128multi(&buffer, &z, grasshopper_pil_enc128);
        grasshopper_append128(&z, &y);

        grasshopper_copy128(&y, &x);
        grasshopper_copy128(&x, &z);

        if ((i & 7) == 0) {
            int k = i >> 2;
            grasshopper_copy128(&subkeys->k[k], &x);
            grasshopper_copy128(&subkeys->k[k + 1], &y);
        }
    }

    // security++
    grasshopper_zero128(&c);
    grasshopper_zero128(&x);
    grasshopper_zero128(&y);
    grasshopper_zero128(&z);
    grasshopper_zero128(&buffer);
}

void grasshopper_set_decrypt_key(grasshopper_round_keys_t* subkeys, const grasshopper_key_t* key) {
    grasshopper_w128_t buffer;
    int i;

    grasshopper_set_encrypt_key(subkeys, key);

    for (i = 1; i < 10; i++) {
        grasshopper_append128multi(&buffer, &subkeys->k[i], grasshopper_l_dec128);
    }
    grasshopper_zero128(&buffer);
}

void grasshopper_encrypt_block(grasshopper_round_keys_t* subkeys, grasshopper_w128_t* source,
                               grasshopper_w128_t* target, grasshopper_w128_t* buffer) {
	int i;
    grasshopper_copy128(target, source);

    for (i = 0; i < 9; i++) {
        grasshopper_append128(target, &subkeys->k[i]);
        grasshopper_append128multi(buffer, target, grasshopper_pil_enc128);
    }

    grasshopper_append128(target, &subkeys->k[9]);
}

void grasshopper_decrypt_block(grasshopper_round_keys_t* subkeys, grasshopper_w128_t* source,
                               grasshopper_w128_t* target, grasshopper_w128_t* buffer) {
	int i;
    grasshopper_copy128(target, source);

    grasshopper_append128multi(buffer, target, grasshopper_l_dec128);

    for (i = 9; i > 1; i--) {
        grasshopper_append128(target, &subkeys->k[i]);
        grasshopper_append128multi(buffer, target, grasshopper_pil_dec128);
    }

    grasshopper_append128(target, &subkeys->k[1]);
    grasshopper_convert128(target, grasshopper_pi_inv);
    grasshopper_append128(target, &subkeys->k[0]);
}

#if defined(__cplusplus)
}
#endif
