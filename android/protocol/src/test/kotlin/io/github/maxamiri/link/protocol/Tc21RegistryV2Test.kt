// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-21: the v2 registry encode and decode of the demo registry (conformance.md §3): the 134-octet
 * file, its SHA-256, the entries and the lookup of REQ-R-7, and what the encoder refuses.
 *
 * At spec 1.0.0 the demo registry is version 5 with the keys of the vectors (wired 101 public key
 * `021c4e36…4f24`, broadcast key `00112233…eeff`, battery 202 public key `034081ab…a758`); its
 * SHA-256 is `397f0fc75c27fe8ebcc7b9cc8f66ea7b8e1232afae86bfb60d80f5241c700627` (a Python
 * SHA-256 of the file printed from `DEMO_REGISTRY_HEX`).
 */
class Tc21RegistryV2Test {
    private val demo = demoRegistry()
    private val demoFile = hex(DEMO_REGISTRY_HEX)

    private fun wired(): RegistryEntry = RegistryEntry(101u, Role.WIRED, DEMO_WIRED_PUBLIC_KEY, DEMO_SERVICE_UUID, DEMO_BROADCAST_KEY)

    private fun battery(): RegistryEntry = RegistryEntry(202u, Role.BATTERY, DEMO_BATTERY_PUBLIC_KEY, ByteArray(16), null)

    @Test
    fun tc21_theDemoRegistryEncodesToThe134OctetFile() {
        val encoded = demo.encode().ok()
        assertEquals(134, encoded.size)
        assertEquals(RegistryV2.HEADER_LENGTH + 70 + 54, encoded.size)
        assertArrayEquals(demoFile, encoded)
    }

    @Test
    fun tc21_theDemoRegistryFileHasTheSha256OfTheVector() {
        assertEquals(
            "397f0fc75c27fe8ebcc7b9cc8f66ea7b8e1232afae86bfb60d80f5241c700627",
            Aead.sha256(demo.encode().ok()).toHex(),
        )
    }

    @Test
    fun tc21_theEncodedFileDecodesToTheDemoRegistry() {
        val decoded = Registry.decodeV2(demoFile).ok()
        assertEquals(5, decoded.version)
        assertEquals(2, decoded.entries.size)
        assertEquals(demo, decoded)
        assertEquals(wired(), decoded.entries[0])
        assertEquals(battery(), decoded.entries[1])
        assertEquals(101u, decoded.entries[0].deviceId)
        assertEquals(Role.WIRED, decoded.entries[0].role)
        assertEquals(70, decoded.entries[0].length)
        assertEquals(202u, decoded.entries[1].deviceId)
        assertEquals(Role.BATTERY, decoded.entries[1].role)
        assertEquals(54, decoded.entries[1].length)
    }

    @Test
    fun tc21_theDecodedEntriesCarryTheirPublicKeysUuidAndBroadcastKey() {
        val decoded = Registry.decodeV2(demoFile).ok()
        val wiredEntry = decoded.entries[0]
        assertArrayEquals(DEMO_WIRED_PUBLIC_KEY, wiredEntry.publicKey)
        assertArrayEquals(DEMO_SERVICE_UUID, wiredEntry.gattServiceUUID)
        assertArrayEquals(DEMO_BROADCAST_KEY, wiredEntry.broadcastKey)
        val batteryEntry = decoded.entries[1]
        assertArrayEquals(DEMO_BATTERY_PUBLIC_KEY, batteryEntry.publicKey)
        assertArrayEquals(ByteArray(16), batteryEntry.gattServiceUUID)
        assertNull(batteryEntry.broadcastKey)
    }

    @Test
    fun tc21_theBroadcastKeyIsOnlyOfTheWiredEntry() {
        assertArrayEquals(DEMO_BROADCAST_KEY, demo.broadcastKeyOf(101u))
        assertNull(demo.broadcastKeyOf(202u))
        assertNull(demo.broadcastKeyOf(999u))
    }

    @Test
    fun tc21_theLookupChecksThatTheRoleIsTheOneTheCallerNeeds() {
        assertNotNull(demo.lookup(101u, Role.WIRED))
        assertNotNull(demo.lookup(202u, Role.BATTERY))
        assertNull(demo.lookup(101u, Role.BATTERY))
        assertNull(demo.lookup(202u, Role.WIRED))
        assertNull(demo.lookup(999u, Role.WIRED))
        assertNull(demo.lookup(999u, Role.BATTERY))
    }

    @Test
    fun tc21_encodeRefusesEntriesThatAreNotInAscendingOrder() {
        val batteryFirst = RegistryV2(5, listOf(battery(), wired()))
        assertEquals(DecodeError.BAD_VALUE, batteryFirst.encode().err())
    }

    @Test
    fun tc21_encodeRefusesADuplicateDeviceId() {
        val duplicate = RegistryV2(5, listOf(wired(), wired()))
        assertEquals(DecodeError.BAD_VALUE, duplicate.encode().err())
    }

    @Test
    fun tc21_encodeRefusesADeviceIdOfZero() {
        val zero =
            RegistryV2(
                5,
                listOf(RegistryEntry(0u, Role.WIRED, DEMO_WIRED_PUBLIC_KEY, DEMO_SERVICE_UUID, DEMO_BROADCAST_KEY)),
            )
        assertEquals(DecodeError.BAD_VALUE, zero.encode().err())
    }

    @Test
    fun tc21_encodeRefusesABatteryEntryWithAServiceUuidOrABroadcastKey() {
        val withUuid =
            RegistryV2(
                5,
                listOf(RegistryEntry(202u, Role.BATTERY, DEMO_BATTERY_PUBLIC_KEY, DEMO_SERVICE_UUID, null)),
            )
        assertEquals(DecodeError.BAD_VALUE, withUuid.encode().err())
        val withKey =
            RegistryV2(
                5,
                listOf(RegistryEntry(202u, Role.BATTERY, DEMO_BATTERY_PUBLIC_KEY, ByteArray(16), DEMO_BROADCAST_KEY)),
            )
        assertEquals(DecodeError.BAD_VALUE, withKey.encode().err())
    }

    @Test
    fun tc21_encodeRefusesAWiredEntryWithoutABroadcastKey() {
        val noKey = RegistryV2(5, listOf(RegistryEntry(101u, Role.WIRED, DEMO_WIRED_PUBLIC_KEY, DEMO_SERVICE_UUID)))
        assertEquals(DecodeError.BAD_VALUE, noKey.encode().err())
    }

    @Test
    fun tc21_encodeRefusesAPublicKeyThatIsNotAP256Point() {
        val notOnCurve = DEMO_WIRED_PUBLIC_KEY.copyOf().also { it[1] = (it[1].toInt() xor 1).toByte() }
        val bad =
            RegistryV2(
                5,
                listOf(RegistryEntry(101u, Role.WIRED, notOnCurve, DEMO_SERVICE_UUID, DEMO_BROADCAST_KEY)),
            )
        assertEquals(DecodeError.BAD_VALUE, bad.encode().err())
        val wrongPrefix = DEMO_WIRED_PUBLIC_KEY.copyOf().also { it[0] = 0x04 }
        val badPrefix =
            RegistryV2(
                5,
                listOf(RegistryEntry(101u, Role.WIRED, wrongPrefix, DEMO_SERVICE_UUID, DEMO_BROADCAST_KEY)),
            )
        assertEquals(DecodeError.BAD_VALUE, badPrefix.encode().err())
    }

    @Test
    fun tc21_encodeRefusesABroadcastKeyOfAnotherLength() {
        val shortKey =
            RegistryV2(
                5,
                listOf(RegistryEntry(101u, Role.WIRED, DEMO_WIRED_PUBLIC_KEY, DEMO_SERVICE_UUID, ByteArray(15))),
            )
        assertEquals(DecodeError.BAD_LENGTH, shortKey.encode().err())
    }

    @Test
    fun tc21_encodeRefusesAVersionOutsideU16() {
        val entries = listOf(wired(), battery())
        assertEquals(DecodeError.BAD_VALUE, RegistryV2(-1, entries).encode().err())
        assertEquals(DecodeError.BAD_VALUE, RegistryV2(0x10000, entries).encode().err())
        assertTrue(RegistryV2(0, entries).encode() is Decoded.Ok)
        assertTrue(RegistryV2(0xFFFF, entries).encode() is Decoded.Ok)
    }
}
