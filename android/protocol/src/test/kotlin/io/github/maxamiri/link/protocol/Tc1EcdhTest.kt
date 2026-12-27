// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-1 (T1a): the ECDH P-256 known answer of RFC 5903 §8.1 and `Z` from both directions.
 *
 * The scalars `i` and `r` are those of RFC 5903 §8.1 (the table of `conformance.md` prints `i`
 * and `g^r`; the private scalar `r` is the one of the RFC). `x(d·G)` is the shared secret of `d`
 * with the generator `G`, so the public keys `g^i` and `g^r` of the row are also checked against
 * the scalars.
 */
class Tc1EcdhTest {
    private val i = hex("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433")
    private val r = hex("C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53")
    private val gix = hex("DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180")
    private val giy = hex("5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3")
    private val grx = hex("D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63")
    private val gry = hex("56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB")
    private val z = hex("D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE")

    @Test
    fun tc1_sharedSecret_isZFromTheInitiatorToTheResponder() {
        val shared = KeyDerivation.agree(privateKeyOf(i), publicKeyAt(grx, gry)).ok()
        assertArrayEquals(z, shared)
        assertEquals(KeyDerivation.SECRET_LENGTH, shared.size)
    }

    @Test
    fun tc1_sharedSecret_isTheSameWithTheRolesSwapped() {
        assertArrayEquals(z, KeyDerivation.agree(privateKeyOf(r), publicKeyAt(gix, giy)).ok())
    }

    @Test
    fun tc1_publicKeyOfTheInitiator_isGToTheI() {
        assertArrayEquals(gix, KeyDerivation.agree(privateKeyOf(i), generatorPoint()).ok())
        assertTrue(KeyDerivation.isValidPublicKey(publicKeyAt(gix, giy)))
    }

    @Test
    fun tc1_publicKeyOfTheResponder_isGToTheR() {
        assertArrayEquals(grx, KeyDerivation.agree(privateKeyOf(r), generatorPoint()).ok())
        assertTrue(KeyDerivation.isValidPublicKey(publicKeyAt(grx, gry)))
    }

    @Test
    fun tc1_theCompressedPublicKeys_roundTrip() {
        // 0x02 / 0x03 by the parity of y, then back to the point (REQ-C-1, §4.2).
        for ((x, y) in listOf(gix to giy, grx to gry)) {
            val key = publicKeyAt(x, y)
            val compressed = KeyDerivation.compressedPublicKey(key).ok()
            assertEquals(KeyDerivation.COMPRESSED_KEY_LENGTH, compressed.size)
            val back = KeyDerivation.publicKeyFromCompressed(compressed).ok()
            assertEquals(key.w, back.w)
            assertArrayEquals(compressed, KeyDerivation.compressedPublicKey(back).ok())
        }
    }
}
