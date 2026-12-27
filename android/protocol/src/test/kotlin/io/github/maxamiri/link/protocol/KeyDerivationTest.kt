// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyFactory
import java.security.interfaces.ECPublicKey
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec

/**
 * REQ-C-1 (the curve check) and the refusals of `KeyDerivation`: a key of another curve, a point
 * that is not on the curve, the point at infinity, parameters with another order or cofactor, a
 * compressed key with a bad prefix or length, an `x` with no point (TC-1, TC-3 are the positive
 * cases). Not a numbered TC of `conformance.md`: the row for the curve check is TC-1/TC-3.
 */
class KeyDerivationTest {
    private val p256 = KeyDerivation.parameterSpec()
    private val scalar = hex("ddb4f52958de814a0dbbff2587f7cfe21c1d489d9e320c591ae309e42c37dec5")
    private val wiredPublicCompressed =
        hex("038da8d9eeb139596eed5b626ac5866912ed7088007c3aafa5905d8536b5c1e76c")

    /** A public key of arbitrary parameters and point: what a malformed registry entry could hold. */
    private class TestKey(
        private val params: ECParameterSpec,
        private val point: ECPoint,
    ) : ECPublicKey {
        override fun getAlgorithm(): String = "EC"

        override fun getFormat(): String? = null

        override fun getEncoded(): ByteArray? = null

        override fun getParams(): ECParameterSpec = params

        override fun getW(): ECPoint = point
    }

    @Test
    fun aKeyOfP256_isValid() {
        assertTrue(KeyDerivation.isValidPublicKey(generatorPoint()))
        assertTrue(KeyDerivation.isValidPublicKey(KeyDerivation.publicKeyFromCompressed(wiredPublicCompressed).ok()))
    }

    @Test
    fun aKeyOfAnotherCurve_isRefused() {
        val p384 = parametersOf("secp384r1")
        val key = TestKey(p384, p384.generator)
        assertFalse(KeyDerivation.isValidPublicKey(key))
        assertEquals(DecodeError.BAD_VALUE, KeyDerivation.agree(privateKeyOf(scalar), key).err())
    }

    @Test
    fun aPointNotOnTheCurve_isRefused() {
        val key = TestKey(p256, ECPoint(BigInteger.ONE, BigInteger.ONE))
        assertFalse(KeyDerivation.isValidPublicKey(key))
        assertEquals(DecodeError.BAD_VALUE, KeyDerivation.agree(privateKeyOf(scalar), key).err())
    }

    @Test
    fun thePointAtInfinity_isRefused() {
        assertFalse(KeyDerivation.isValidPublicKey(TestKey(p256, ECPoint.POINT_INFINITY)))
        assertEquals(
            DecodeError.BAD_VALUE,
            KeyDerivation.agree(privateKeyOf(scalar), TestKey(p256, ECPoint.POINT_INFINITY)).err(),
        )
    }

    @Test
    fun parametersWithAnotherOrderOrCofactor_areRefused() {
        val anotherOrder =
            TestKey(ECParameterSpec(p256.curve, p256.generator, p256.order.subtract(BigInteger.ONE), p256.cofactor), p256.generator)
        assertFalse(KeyDerivation.isValidPublicKey(anotherOrder))
        val anotherCofactor =
            TestKey(ECParameterSpec(p256.curve, p256.generator, p256.order, p256.cofactor + 1), p256.generator)
        assertFalse(KeyDerivation.isValidPublicKey(anotherCofactor))
    }

    @Test
    fun aP256KeyFromAPlainKeyFactory_isValid() {
        // The JCA builds a key from the coordinates of TC-3; it is the same curve and point.
        val point = KeyDerivation.publicKeyFromCompressed(wiredPublicCompressed).ok().w
        val rebuilt =
            KeyFactory
                .getInstance("EC")
                .generatePublic(ECPublicKeySpec(point, p256)) as ECPublicKey
        assertTrue(KeyDerivation.isValidPublicKey(rebuilt))
        assertEquals(rebuilt.w, point)
    }

    @Test
    fun theCompressedKeyCodecRefusesAnotherLength() {
        for (length in intArrayOf(0, 1, 32, 34)) {
            assertEquals(
                "length $length",
                DecodeError.BAD_LENGTH,
                KeyDerivation.publicKeyFromCompressed(ByteArray(length)).err(),
            )
        }
    }

    @Test
    fun theCompressedKeyCodecRefusesAnotherPrefix() {
        for (prefix in intArrayOf(0x00, 0x01, 0x04, 0x05, 0x07)) {
            val bad = byteArrayOf(prefix.toByte()) + wiredPublicCompressed.copyOfRange(1, 33)
            assertEquals(
                "prefix $prefix",
                DecodeError.BAD_VALUE,
                KeyDerivation.publicKeyFromCompressed(bad).err(),
            )
        }
    }

    @Test
    fun theCompressedKeyCodecRefusesAnXThatIsNotAFieldElement() {
        // x = p itself: the field element x must be 0 ≤ x < p (the P-256 prime, 32 octets).
        val x = hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")
        assertEquals(32, x.size)
        assertEquals(DecodeError.BAD_VALUE, KeyDerivation.publicKeyFromCompressed(byteArrayOf(0x02) + x).err())
    }

    @Test
    fun theCompressedKeyCodecRefusesAnXWithNoPoint() {
        // x = 1: x³ + ax + b is not a square modulo p, so no point of P-256 has this x.
        val bad = hex("02" + "00".repeat(31) + "01")
        assertEquals(DecodeError.BAD_VALUE, KeyDerivation.publicKeyFromCompressed(bad).err())
    }

    @Test
    fun aKeyThatIsNotAP256KeyIsNotCompressed() {
        val p384 = parametersOf("secp384r1")
        assertEquals(
            DecodeError.BAD_VALUE,
            KeyDerivation.compressedPublicKey(TestKey(p384, p384.generator)).err(),
        )
    }

    @Test
    fun directionalKeysRefusesAnotherSecretLengthAndAnAllZeroSecret() {
        assertEquals(DecodeError.BAD_LENGTH, KeyDerivation.directionalKeys(ByteArray(31)).err())
        assertEquals(DecodeError.BAD_LENGTH, KeyDerivation.directionalKeys(ByteArray(33)).err())
        assertEquals(DecodeError.BAD_VALUE, KeyDerivation.directionalKeys(ByteArray(32)).err())
    }

    @Test
    fun hkdfExpandRefusesALengthOver255Blocks() {
        val prk = KeyDerivation.hkdfExtract(ByteArray(32), ByteArray(22))
        assertThrows(IllegalArgumentException::class.java) {
            KeyDerivation.hkdfExpand(prk, ByteArray(0), 255 * KeyDerivation.HASH_LENGTH + 1)
        }
    }

    @Test
    fun theDerivedKeysAre16Octets() {
        val keys = KeyDerivation.directionalKeys(hex("D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE")).ok()
        assertEquals(KeyDerivation.KEY_LENGTH, keys.kBW.size)
        assertEquals(KeyDerivation.KEY_LENGTH, keys.kWB.size)
    }

    @Test
    fun theInfoStringsAre13Octets() {
        // REQ-C-3: the two info strings of 1.0.0 are ASCII, 13 octets each, with no terminator; the
        // salt is 32 zero octets. There is no nonce-frame label in 1.0.0.
        assertEquals(13, KeyDerivation.INFO_BW_TEXT.toByteArray(Charsets.US_ASCII).size)
        assertEquals(13, KeyDerivation.INFO_WB_TEXT.toByteArray(Charsets.US_ASCII).size)
        assertEquals("NTL-v1 B-to-W", KeyDerivation.INFO_BW_TEXT)
        assertEquals("NTL-v1 W-to-B", KeyDerivation.INFO_WB_TEXT)
        assertEquals(32, KeyDerivation.SALT_LENGTH)
    }
}
