// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import java.util.UUID

/**
 * The UUID mapping of REQ-R-5 and REQ-G-1, shared by both apps: the registry's 16 octets (RFC
 * 4122 order), the three characteristic UUIDs derived from the service UUID (octet 15 =
 * `0xF1`/`0xF2`/`0xF3`) and the CCC.
 */
class UuidMappingTest {
    private val service = UuidMapping.toUuid(parse(SharedTestData.SERVICE_UUID))

    @Test
    fun theServiceUuidOfTheRegistryIsReadInRfc4122Order() {
        assertEquals(UUID.fromString("12345678-1234-5678-1234-56789abcdef0"), service)
        assertArrayEquals(parse(SharedTestData.SERVICE_UUID), UuidMapping.fromUuid(service))
    }

    @Test
    fun theThreeCharacteristicsReplaceOnlyTheLastOctet() {
        val uuid = parse(SharedTestData.SERVICE_UUID)
        assertEquals(
            UUID.fromString("12345678-1234-5678-1234-56789abcdef1"),
            UuidMapping.toUuid(UuidMapping.characteristic(uuid, UuidMapping.TAG_NONCE)),
        )
        assertEquals(
            UUID.fromString("12345678-1234-5678-1234-56789abcdef2"),
            UuidMapping.toUuid(UuidMapping.characteristic(uuid, UuidMapping.TAG_DATA)),
        )
        assertEquals(
            UUID.fromString("12345678-1234-5678-1234-56789abcdef3"),
            UuidMapping.toUuid(UuidMapping.characteristic(uuid, UuidMapping.TAG_ACK)),
        )
    }

    @Test
    fun theDerivationLeavesTheServiceUuidUntouched() {
        val uuid = parse(SharedTestData.SERVICE_UUID)
        UuidMapping.characteristic(uuid, UuidMapping.TAG_ACK)
        assertEquals(UUID.fromString(SharedTestData.SERVICE_UUID), UuidMapping.toUuid(uuid))
    }

    @Test
    fun theCccIsTheStandardDescriptorUuid() {
        assertEquals(UUID.fromString("00002902-0000-1000-8000-00805f9b34fb"), UuidMapping.ccc())
        assertArrayEquals(byteArrayOf(0x01, 0x00), UuidMapping.CCC_NOTIFY)
        assertArrayEquals(byteArrayOf(0x00, 0x00), UuidMapping.CCC_NONE)
    }

    @Test(expected = IllegalArgumentException::class)
    fun aServiceUuidOfTheWrongLengthIsRefused() {
        UuidMapping.characteristic(ByteArray(15), UuidMapping.TAG_NONCE)
    }

    @Test(expected = IllegalArgumentException::class)
    fun aUuidOfTheWrongLengthIsRefused() {
        UuidMapping.toUuid(ByteArray(17))
    }

    private fun parse(text: String): ByteArray {
        val out = ByteArray(16)
        val hex = text.replace("-", "")
        for (index in out.indices) {
            out[index] = hex.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
        return out
    }
}
