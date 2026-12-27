// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

/**
 * TC-2 at spec 1.0.0: the key schedule (REQ-C-3) on the `Z` of TC-1. The two info strings are `"NTL-v1 B-to-W"` and `"NTL-v1 W-to-B"`;
 * the code of the nonce message is a CMAC under `K_bc`.
 *
 * `K_BW` and `K_WB` are the two keys of `KeyDerivation.directionalKeys`. The expected values come from a Python
 * HMAC-SHA-256 script (HKDF, RFC 5869) that also reproduces the keys of `ntl-vectors.json`.
 */
class Tc2KeyScheduleTest {
    private val z = hex("D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE")

    @Test
    fun tc2_theKeyScheduleGivesKbwAndKwb() {
        val keys = KeyDerivation.directionalKeys(z).ok()
        assertArrayEquals(hex("b53090f2161e6ec7971eb766f6fb7bc5"), keys.kBW)
        assertArrayEquals(hex("b33cc1892a748088d0378378336d0435"), keys.kWB)
    }

    @Test
    fun tc2_theKeysAre16OctetsAndDifferentFromTheSecretAndFromEachOther() {
        val keys = KeyDerivation.directionalKeys(z).ok()
        assertEquals(KeyDerivation.KEY_LENGTH, keys.kBW.size)
        assertEquals(KeyDerivation.KEY_LENGTH, keys.kWB.size)
        assertFalse(keys.kBW.contentEquals(keys.kWB))
        assertFalse(keys.kBW.contentEquals(hex("d6840f6b42f6edafd13116e0e1256520")))
        assertFalse(keys.kWB.contentEquals(hex("d6840f6b42f6edafd13116e0e1256520")))
    }

    @Test
    fun tc2_theScheduleIsDeterministic() {
        val first = KeyDerivation.directionalKeys(z).ok()
        val second = KeyDerivation.directionalKeys(z).ok()
        assertArrayEquals(first.kBW, second.kBW)
        assertArrayEquals(first.kWB, second.kWB)
    }
}
