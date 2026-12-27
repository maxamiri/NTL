// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import io.github.maxamiri.link.protocol.Advert
import io.github.maxamiri.link.protocol.Decoded
import io.github.maxamiri.link.protocol.LocationRecord
import io.github.maxamiri.link.protocol.RegistryV2
import io.github.maxamiri.link.protocol.Role
import io.github.maxamiri.link.protocol.Verdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Test

/**
 * The registry mapping and the key schedule of both apps (REQ-R-7, REQ-C-2, REQ-C-3): the demo
 * registry of TC-21, the own scalars of battery 202 and wired 101, the two keys of TC-3, and the
 * acceptance rule over the registry's `broadcastKey`.
 */
class RegistrySessionKeysTest {
    private val registry: RegistryV2 =
        (RegistryV2.decode(hex(SharedTestData.REGISTRY)) as Decoded.Ok).value

    private val keys = RegistrySessionKeys(registry, ScalarOwnKey(hex(SharedTestData.BATTERY_SCALAR)))

    private val wiredKeys =
        RegistrySessionKeys(registry, ScalarOwnKey(hex(SharedTestData.WIRED_SCALAR)), Role.BATTERY)

    @Test
    fun theTwoKeysOfTheDemoPairAreTheKeysOfTc3() {
        val pair = keys.keysFor(SharedTestData.WIRED_ID)
        assertNotNull(pair)
        assertEquals(SharedTestData.K_BW, pair!!.kBW.toHex())
        assertEquals(SharedTestData.K_WB, pair.kWB.toHex())
    }

    @Test
    fun theWiredDeviceDerivesTheSamePairFromItsOwnSide() {
        // the wired device 101 looks up the battery entry 202 and gets the same two keys
        // (REQ-C-2: both sides compute the same Z, hence the same K_BW and K_WB).
        val pair = wiredKeys.keysFor(SharedTestData.BATTERY_DEVICE_ID)
        assertNotNull(pair)
        assertEquals(SharedTestData.K_BW, pair!!.kBW.toHex())
        assertEquals(SharedTestData.K_WB, pair.kWB.toHex())
    }

    @Test
    fun aBatteryEntryIsNotAWiredLookup() {
        assertNull(keys.keysFor(SharedTestData.BATTERY_DEVICE_ID))
    }

    @Test
    fun aWiredEntryIsNotABatteryLookupOfTheWiredDevice() {
        assertNull(wiredKeys.keysFor(SharedTestData.WIRED_ID))
    }

    @Test
    fun anAbsentDeviceHasNoKeys() {
        assertNull(keys.keysFor(999u))
    }

    @Test
    fun theRoleOfEachRegistryEntryIsRead() {
        assertEquals(Role.WIRED, keys.roleOf(SharedTestData.WIRED_ID))
        assertEquals(Role.BATTERY, keys.roleOf(SharedTestData.BATTERY_DEVICE_ID))
        assertNull(keys.roleOf(999u))
    }

    @Test
    fun theKeysAreDerivedOnceAndCached() {
        val first = keys.keysFor(SharedTestData.WIRED_ID)
        val second = keys.keysFor(SharedTestData.WIRED_ID)
        assertSame(first, second)
    }

    @Test
    fun aScalarOfTheWrongLengthGivesNoKeys() {
        val broken = RegistrySessionKeys(registry, ScalarOwnKey(ByteArray(31)))
        assertNull(broken.keysFor(SharedTestData.WIRED_ID))
    }

    @Test
    fun theBroadcastOfTheRegistryKeyIsAccepted() {
        val broadcastKey = registry.broadcastKeyOf(SharedTestData.WIRED_ID)
        assertNotNull(broadcastKey)
        assertEquals(SharedTestData.BROADCAST_KEY, broadcastKey!!.toHex())
        val record = LocationRecord(101u, 1767225600u, -393176, 173840)
        val payload = (Advert.encodeWithKey(record, broadcastKey) as Decoded.Ok).value
        assertEquals(
            Verdict.ACCEPT,
            Advert.accept(payload, registry),
        )
        // A payload of a device that is not in the registry is UNKNOWN_DEVICE (REQ-M-7 step 2).
        val unknown = LocationRecord(303u, 1767225600u, 0, 0)
        val other = (Advert.encodeWithKey(unknown, broadcastKey) as Decoded.Ok).value
        assertEquals(Verdict.UNKNOWN_DEVICE, Advert.accept(other, registry))
        // The same record under the wrong key is BAD_MAC (REQ-M-7 step 3).
        val wrongKey = (Advert.encodeWithKey(record, hex("000102030405060708090a0b0c0d0e0f")) as Decoded.Ok).value
        assertEquals(Verdict.BAD_MAC, Advert.accept(wrongKey, registry))
    }

    private fun hex(text: String): ByteArray {
        val out = ByteArray(text.length / 2)
        for (index in out.indices) {
            out[index] = text.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
        return out
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
}
