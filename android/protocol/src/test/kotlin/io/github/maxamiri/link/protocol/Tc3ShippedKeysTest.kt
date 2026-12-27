// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import java.math.BigInteger

/**
 * TC-3 (T1c): the shipped (demo) key pair of the repository, as private scalars and
 * compressed public keys, and the keys of the vectors, at spec 1.0.0 (vectors file: `d_wired`,
 * `d_battery`, the two public keys, `Z` and the two directional keys).
 *
 * The scalars are the inputs of the row; the compressed public keys are decompressed here
 * (REQ-C-1) and must belong to the scalars. The demo keys are test credentials (SEC-14).
 */
class Tc3ShippedKeysTest {
    private val batteryScalar = Vectors.batteryPrivate
    private val wiredScalar = Vectors.wiredPrivate
    private val batteryPublicCompressed = Vectors.batteryPublicKey
    private val wiredPublicCompressed = Vectors.wiredPublicKey
    private val z = Vectors.z

    @Test
    fun tc3_theCompressedPublicKeysDecompressAndRecompress() {
        val batteryPublic = KeyDerivation.publicKeyFromCompressed(batteryPublicCompressed).ok()
        val wiredPublic = KeyDerivation.publicKeyFromCompressed(wiredPublicCompressed).ok()
        assertArrayEquals(batteryPublicCompressed, KeyDerivation.compressedPublicKey(batteryPublic).ok())
        assertArrayEquals(wiredPublicCompressed, KeyDerivation.compressedPublicKey(wiredPublic).ok())
    }

    @Test
    fun tc3_theCompressedPublicKeysBelongToThePrivateScalars() {
        // x(d·G) = x(Q): the agreement of the scalar with the generator G is the x of the key.
        val batteryPublic = KeyDerivation.publicKeyFromCompressed(batteryPublicCompressed).ok()
        val wiredPublic = KeyDerivation.publicKeyFromCompressed(wiredPublicCompressed).ok()
        val batteryX = KeyDerivation.agree(privateKeyOf(batteryScalar), generatorPoint()).ok()
        val wiredX = KeyDerivation.agree(privateKeyOf(wiredScalar), generatorPoint()).ok()
        assertEquals(batteryPublic.w.affineX, BigInteger(1, batteryX))
        assertEquals(wiredPublic.w.affineX, BigInteger(1, wiredX))
    }

    @Test
    fun tc3_sharedSecretIsZFromBothSides() {
        val batteryPublic = KeyDerivation.publicKeyFromCompressed(batteryPublicCompressed).ok()
        val wiredPublic = KeyDerivation.publicKeyFromCompressed(wiredPublicCompressed).ok()
        assertArrayEquals(z, KeyDerivation.agree(privateKeyOf(batteryScalar), wiredPublic).ok())
        assertArrayEquals(z, KeyDerivation.agree(privateKeyOf(wiredScalar), batteryPublic).ok())
        assertEquals(KeyDerivation.SECRET_LENGTH, z.size)
    }

    @Test
    fun tc3_theKeyScheduleGivesKbwAndKwb() {
        val keys = KeyDerivation.directionalKeys(z).ok()
        assertArrayEquals(Vectors.kBw, keys.kBW)
        assertArrayEquals(Vectors.kWb, keys.kWB)
    }

    @Test
    fun tc3_theSameKeysComeFromTheAgreementOfTheTwoDevices() {
        val wiredPublic = KeyDerivation.publicKeyFromCompressed(wiredPublicCompressed).ok()
        val shared = KeyDerivation.agree(privateKeyOf(batteryScalar), wiredPublic).ok()
        val keys = KeyDerivation.directionalKeys(shared).ok()
        assertArrayEquals(Vectors.kBw, keys.kBW)
        assertArrayEquals(Vectors.kWb, keys.kWB)
        assertArrayEquals(Vectors.z, shared)
    }

    @Test
    fun tc3_theDemoKeysOfTheRepositoryAreTheseVectors() {
        // The demo registry of spec 1.0.0 (version 5) holds the two compressed public keys of the
        // vectors.
        val registry = demoRegistry()
        assertArrayEquals(wiredPublicCompressed, registry.lookup(101u, Role.WIRED)?.publicKey)
        assertArrayEquals(batteryPublicCompressed, registry.lookup(202u, Role.BATTERY)?.publicKey)
    }
}
