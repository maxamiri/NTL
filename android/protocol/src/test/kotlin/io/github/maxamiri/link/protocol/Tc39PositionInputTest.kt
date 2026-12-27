// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-39: the position input and the boundary (REQ-A-20), at spec 1.0.0.
 *
 * A wired device 101 whose application has supplied no position; then
 * `setPosition(−393176, 173840)` (the E4 coordinates of the 1.0.0 vectors), the time source at
 * 1767225600; the same value again; then `setPosition(800000, 1800001)`.
 *
 * Before the call no broadcast is built (REQ-A-20, REQ-M-6); after the call the broadcast is the
 * payload of vector V1 `6500000000b955692800faff10a70200d2f054be9b525df0` (24 octets of payload,
 * 31 octets with the Flags AD), unchanged by the second call to the same value; the last call
 * returns false and leaves the previous position in place.
 */
class Tc39PositionInputTest {
    private val time = 1767225600uL
    private val kbc = Vectors.kBc
    private val lat = Vectors.latitudeE4
    private val lon = Vectors.longitudeE4
    private val payload = Vectors.vector("V1").broadcast

    @Test
    fun tc39_noAdvertisementIsBuiltBeforeTheFirstPosition() {
        val position = PositionInput()
        assertFalse(position.hasPosition)
        assertNull(position.record(101u, time))
        assertNull(position.broadcastPayload(101u, time, kbc))
    }

    @Test
    fun tc39_theAdvertisementIsTheTc13Payload() {
        val position = PositionInput()
        assertTrue(position.setPosition(lat, lon))
        assertTrue(position.hasPosition)
        val broadcast = position.broadcastPayload(101u, time, kbc)!!.ok()
        assertArrayEquals(payload, broadcast)
        assertEquals(24, broadcast.size)
        assertEquals(LocationRecord(101u, time.toUInt(), lat, lon), position.record(101u, time))
    }

    @Test
    fun tc39_theAdvertisementIs31OctetsWithTheFlagsAd() {
        // REQ-M-2: the 28-octet manufacturer-specific AD structure and the 3-octet Flags AD.
        val position = PositionInput()
        position.setPosition(lat, lon)
        val broadcast = position.broadcastPayload(101u, time, kbc)!!.ok()
        val structure = Advert.adStructure(broadcast).ok()
        assertEquals(28, structure.size)
        assertEquals(Advert.AD_STRUCTURE_LENGTH, structure.size)
        assertEquals(31, structure.size + 3)
        assertEquals("1b", structure.copyOfRange(0, 1).toHex())
        assertEquals("ff", structure.copyOfRange(1, 2).toHex())
        assertEquals("ffff", structure.copyOfRange(2, 4).toHex())
        assertArrayEquals(broadcast, structure.copyOfRange(4, 28))
    }

    @Test
    fun tc39_theSameValueAgainChangesNothing() {
        val position = PositionInput()
        assertTrue(position.setPosition(lat, lon))
        val first = position.broadcastPayload(101u, time, kbc)!!.ok()
        assertTrue(position.setPosition(lat, lon))
        assertArrayEquals(first, position.broadcastPayload(101u, time, kbc)!!.ok())
    }

    @Test
    fun tc39_aPositionOutsideTheRangesOfDef5IsRefusedAndThePreviousStays() {
        val position = PositionInput()
        assertTrue(position.setPosition(lat, lon))
        assertFalse(position.setPosition(800000, 1800001))
        assertArrayEquals(payload, position.broadcastPayload(101u, time, kbc)!!.ok())
        assertFalse(position.setPosition(900001, 0))
        assertFalse(position.setPosition(0, -1800001))
        assertTrue(position.setPosition(900000, -1800000))
        assertEquals(LocationRecord(101u, time.toUInt(), 900000, -1800000), position.record(101u, time))
    }

    @Test
    fun tc39_thereIsNoAgeRuleAndNoFallbackPosition() {
        // REQ-A-20: the position stays in force until the operation is called again, however old
        // the time; a broadcast carries it at the time the clock gives now.
        val position = PositionInput()
        position.setPosition(lat, lon)
        val later = position.broadcastPayload(101u, time + 10_000_000uL, kbc)!!.ok()
        val record = Advert.decode(later).ok().record
        assertEquals(lat, record.latitude)
        assertEquals(lon, record.longitude)
        assertEquals((time + 10_000_000uL).toUInt(), record.time)
    }
}
