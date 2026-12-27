// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-11 (T9), the v2 binary part: the validator of REQ-R-1 … REQ-R-6 on the demo registry of
 * TC-21 (conformance.md §3). The v1 JSON part is `Tc11RegistryV1Test`; the valid file and its
 * fields are `Tc21RegistryV2Test`.
 */
class Tc11RegistryV2Test {
    private val base = hex(DEMO_REGISTRY_HEX)

    /** A copy of the demo file with the u32be at [offset] replaced. */
    private fun withU32(
        offset: Int,
        value: Long,
    ): ByteArray {
        val out = base.copyOf()
        out[offset] = (value shr 24 and 0xFFL).toByte()
        out[offset + 1] = (value shr 16 and 0xFFL).toByte()
        out[offset + 2] = (value shr 8 and 0xFFL).toByte()
        out[offset + 3] = (value and 0xFFL).toByte()
        return out
    }

    /** A copy of the demo file with the u16be at [offset] replaced. */
    private fun withU16(
        offset: Int,
        value: Int,
    ): ByteArray {
        val out = base.copyOf()
        out[offset] = (value shr 8 and 0xFF).toByte()
        out[offset + 1] = (value and 0xFF).toByte()
        return out
    }

    /** A copy of the demo file with the octet at [offset] replaced. */
    private fun withByte(
        offset: Int,
        value: Int,
    ): ByteArray = base.copyOf().also { it[offset] = value.toByte() }

    @Test
    fun tc11_theUnmodifiedDemoFileIsValid() {
        assertTrue(Registry.decodeV2(base) is Decoded.Ok)
    }

    @Test
    fun tc11_aMagicThatIsNotNtlrIsRefused() {
        val bad = base.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        assertEquals(DecodeError.BAD_FORMAT, Registry.decodeV2(bad).err())
    }

    @Test
    fun tc11_aFormatVersionOtherThanTwoIsRefused() {
        assertEquals(DecodeError.BAD_VALUE, Registry.decodeV2(withByte(4, 0x01)).err())
        assertEquals(DecodeError.BAD_VALUE, Registry.decodeV2(withByte(4, 0x03)).err())
    }

    @Test
    fun tc11_aReservedOctetOtherThanZeroIsRefused() {
        assertEquals(DecodeError.BAD_VALUE, Registry.decodeV2(withByte(5, 0x01)).err())
    }

    @Test
    fun tc11_aHeaderShorterThanTenOctetsIsRefused() {
        assertEquals(DecodeError.BAD_LENGTH, Registry.decodeV2(ByteArray(0)).err())
        assertEquals(DecodeError.BAD_LENGTH, Registry.decodeV2(base.copyOf(9)).err())
    }

    @Test
    fun tc11_aTruncatedRegistryIsRefused() {
        assertEquals(DecodeError.BAD_LENGTH, Registry.decodeV2(base.copyOf(base.size - 1)).err())
        assertEquals(DecodeError.BAD_LENGTH, Registry.decodeV2(base.copyOf(80)).err())
    }

    @Test
    fun tc11_aTrailingOctetIsRefused() {
        val longer = base + byteArrayOf(0x00)
        assertEquals(DecodeError.BAD_LENGTH, Registry.decodeV2(longer).err())
    }

    @Test
    fun tc11_anEntryCountThatDoesNotMatchTheEntriesIsRefused() {
        assertEquals(DecodeError.BAD_LENGTH, Registry.decodeV2(withU16(8, 1)).err())
        assertEquals(DecodeError.BAD_LENGTH, Registry.decodeV2(withU16(8, 3)).err())
    }

    @Test
    fun tc11_anUnsortedRegistryIsRefused() {
        val swapped = ByteArray(base.size)
        System.arraycopy(base, 0, swapped, 0, 10)
        System.arraycopy(base, 80, swapped, 10, 54)
        System.arraycopy(base, 10, swapped, 64, 70)
        assertEquals(DecodeError.BAD_VALUE, Registry.decodeV2(swapped).err())
    }

    @Test
    fun tc11_aDuplicateDeviceIdIsRefused() {
        assertEquals(DecodeError.BAD_VALUE, Registry.decodeV2(withU32(80, 101)).err())
    }

    @Test
    fun tc11_aRoleOctetOtherThanZeroOrOneIsRefused() {
        assertEquals(DecodeError.BAD_VALUE, Registry.decodeV2(withByte(14, 2)).err())
        assertEquals(DecodeError.BAD_VALUE, Registry.decodeV2(withByte(84, 0xFF)).err())
    }

    @Test
    fun tc11_aDeviceIdOfZeroIsRefused() {
        assertEquals(DecodeError.BAD_VALUE, Registry.decodeV2(withU32(10, 0)).err())
    }

    @Test
    fun tc11_aBatteryEntryWithAServiceUuidIsRefused() {
        assertEquals(DecodeError.BAD_VALUE, Registry.decodeV2(withByte(118, 0x01)).err())
    }

    @Test
    fun tc11_aPublicKeyPrefixOtherThanTwoOrThreeIsRefused() {
        assertEquals(DecodeError.BAD_VALUE, Registry.decodeV2(withByte(15, 0x04)).err())
        assertEquals(DecodeError.BAD_VALUE, Registry.decodeV2(withByte(15, 0x05)).err())
    }

    @Test
    fun tc11_aPublicKeyThatIsNotOnTheCurveIsRefused() {
        val bad = base.copyOf().also { it[16] = (it[16].toInt() xor 0x01).toByte() }
        assertEquals(DecodeError.BAD_VALUE, Registry.decodeV2(bad).err())
    }
}
