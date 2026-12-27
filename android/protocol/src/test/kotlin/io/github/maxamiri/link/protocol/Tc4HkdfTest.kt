// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TC-4 (T2): the HKDF-SHA-256 known answer of RFC 5869 Appendix A Test Case 1:
 * `IKM = 0x0b × 22`, `salt = 000102…0c`, `info = f0…f9`, `L = 42`.
 *
 * `L = 42` is longer than HashLen, so the case also checks the two-block expansion of
 * RFC 5869 §2.3 (`T(1) ‖ T(2)`); REQ-C-3 uses one block (`L = 16`).
 */
class Tc4HkdfTest {
    private val ikm = ByteArray(22) { 0x0b }
    private val salt = hex("000102030405060708090a0b0c")
    private val info = hex("f0f1f2f3f4f5f6f7f8f9")
    private val prk = hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    private val okm = hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")

    @Test
    fun tc4_extract_isThePrk() {
        assertArrayEquals(prk, KeyDerivation.hkdfExtract(salt, ikm))
        assertEquals(32, prk.size)
    }

    @Test
    fun tc4_expand_isTheOkmOf42Octets() {
        assertArrayEquals(okm, KeyDerivation.hkdfExpand(prk, info, 42))
        assertEquals(42, okm.size)
    }

    @Test
    fun tc4_hkdf_isExtractThenExpand() {
        assertArrayEquals(okm, KeyDerivation.hkdf(salt, ikm, info, 42))
    }

    @Test
    fun tc4_theFirstBlockIsThePrefixOfTheOkm() {
        assertArrayEquals(okm.copyOfRange(0, 32), KeyDerivation.hkdfExpand(prk, info, 32))
        assertArrayEquals(okm.copyOfRange(0, 16), KeyDerivation.hkdfExpand(prk, info, 16))
    }

    @Test
    fun tc4_anEmptySaltIsTheDefaultSaltOf32ZeroOctets() {
        assertArrayEquals(
            KeyDerivation.hkdfExtract(ByteArray(32), ikm),
            KeyDerivation.hkdfExtract(ByteArray(0), ikm),
        )
    }
}
