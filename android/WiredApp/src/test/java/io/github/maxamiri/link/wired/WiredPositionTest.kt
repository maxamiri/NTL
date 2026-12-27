// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import io.github.maxamiri.link.protocol.Advert
import io.github.maxamiri.link.protocol.Decoded
import io.github.maxamiri.link.protocol.LocationRecord
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * "no advertisement without a position" (REQ-A-20, REQ-M-6, TC-39):
 * the position and the time are inputs of the application. There is no demo position and no
 * unknown sentinel any more; before the first [WiredPosition.setPosition] nothing is advertised,
 * after it the advertisement is the core's payload for the position last supplied, the position
 * stays in force, a value outside the ranges of DEF-5 is refused, the epoch never goes backwards
 * (REQ-K-4), and a fix in degrees is rounded by the core's DEF-5 rule with its age logged only as
 * a diagnostic (no age rule, REQ-A-20).
 */
class WiredPositionTest {
    private val broadcastKey = hex(DemoTestData.BROADCAST_KEY)

    private fun position(now: () -> Long = { 1_797_725_600_000L }): WiredPosition = WiredPosition(DemoTestData.WIRED_ID, broadcastKey, now)

    @Test
    fun noAdvertisementIsBuiltBeforeTheFirstPosition() {
        val position = position()
        assertFalse(position.hasPosition)
        assertNull("no advertisement before the first position", position.content(DemoTestData.DEMO_TIME))
        assertNull(position.content(0uL))
        // A refused call leaves the device without a position: still nothing to advertise.
        assertFalse(position.setPosition(800_000, 1_800_001))
        assertFalse(position.hasPosition)
        assertNull(position.content(DemoTestData.DEMO_TIME))
    }

    @Test
    fun theFirstPositionEnablesTheAdvertisementAndItsPayloadIsTheCoreEncoderOutput() {
        val position = position()
        assertTrue(position.setPosition(DemoTestData.DEMO_LATITUDE_E4, DemoTestData.DEMO_LONGITUDE_E4))
        assertTrue(position.hasPosition)
        val content = position.content(DemoTestData.DEMO_TIME)
        assertNotNull(content)
        val record =
            LocationRecord(
                DemoTestData.WIRED_ID,
                DemoTestData.DEMO_TIME.toUInt(),
                DemoTestData.DEMO_LATITUDE_E4,
                DemoTestData.DEMO_LONGITUDE_E4,
            )
        assertEquals(record, content!!.record)
        assertArrayEquals((Advert.encodeWithKey(record, broadcastKey) as Decoded.Ok).value, content.payload)
        // The app supplied no fix time: no age is claimed.
        assertEquals(WiredPosition.NO_FIX_TIME, content.fixAgeMs)
    }

    @Test
    fun thePositionOfTheTc13RecordEncodesToTheVectorOfConformance() {
        // TC-66 / TC-39: wired device 101, time 1767225600, -393176 / 173840 -> the 24-octet
        // payload of the vector.
        val position = position()
        assertTrue(position.setPosition(DemoTestData.DEMO_LATITUDE_E4, DemoTestData.DEMO_LONGITUDE_E4))
        val content = position.content(1_767_225_600uL)
        assertEquals("6500000000b955692800faff10a70200d2f054be9b525df0", content!!.payload.toHex())
        assertEquals(24, content.payload.size)
        assertEquals(31, AdvertAd.build(content.payload).size)
    }

    @Test
    fun aSecondCallWithTheSameValueChangesNothing() {
        // REQ-A-20: "a position stays in force until the operation is called again; calling it with
        // the same value changes nothing".
        val position = position()
        assertTrue(position.setPosition(-458_712, 1_705_043))
        val first = position.content(1_767_225_600uL)!!
        assertTrue(position.setPosition(-458_712, 1_705_043))
        val second = position.content(1_767_225_600uL)!!
        assertEquals(first.record, second.record)
        assertArrayEquals(first.payload, second.payload)
    }

    @Test
    fun aValueOutsideTheRangesOfDef5IsRefusedAndLeavesThePreviousPosition() {
        // REQ-A-20, TC-39: the call returns false and the previous position stays.
        val position = position()
        assertTrue(position.setPosition(-458_712, 1_705_043))
        assertFalse(position.setPosition(800_000, 1_800_001))
        assertFalse(position.setPosition(900_001, 1_705_043))
        assertFalse(position.setPosition(-458_712, -1_800_001))
        assertTrue(position.setPosition(900_000, -1_800_000))
        assertEquals(900_000, position.content(1_767_225_600uL)!!.record.latitude)
        assertEquals(-1_800_000, position.content(1_767_225_600uL)!!.record.longitude)
    }

    @Test
    fun aFixInDegreesIsRoundedByTheCoreRuleAndItsAgeIsOnlyLogged() {
        // DEF-5: halves away from zero (45.87125 -> 458712.5 -> 458713; -45.87125 -> -458713).
        var now = 10_000L
        val position = position(now = { now })
        assertTrue(position.onFix(-45.87125, -170.50425, 4_000L))
        val content = position.content(1_767_225_600uL)!!
        assertEquals(-458_713, content.record.latitude)
        assertEquals(-1_705_043, content.record.longitude)
        assertEquals(6_000L, content.fixAgeMs)
        // The age is a diagnostic of the app's own fix and no rule: it never blocks a rebuild.
        now = 70_000L
        assertEquals(66_000L, position.content(1_767_225_600uL)!!.fixAgeMs)
        assertTrue(position.onFix(45.87125, 170.50425, 4_000L))
        assertEquals(458_713, position.content(1_767_225_600uL)!!.record.latitude)
        assertEquals(1_705_043, position.content(1_767_225_600uL)!!.record.longitude)
    }

    @Test
    fun aFixOutsideTheRangeOfDef5OrNotFiniteIsRefusedAndLeavesThePreviousOne() {
        val position = position()
        assertTrue(position.onFix(-45.8712, 170.5043, 0L))
        assertFalse(position.onFix(91.0, 0.0, 0L))
        assertFalse(position.onFix(0.0, -181.0, 0L))
        assertFalse(position.onFix(Double.NaN, 0.0, 0L))
        assertFalse(position.onFix(0.0, Double.POSITIVE_INFINITY, 0L))
        val content = position.content(1_767_225_600uL)!!
        assertEquals(-458_712, content.record.latitude)
        assertEquals(1_705_043, content.record.longitude)
    }

    @Test
    fun theEpochFieldIsTheUnsigned32BitSecond() {
        // REQ-K-4: the epoch is unsigned 32 bits on the air.
        val position = position()
        assertTrue(position.setPosition(-458_712, 1_705_043))
        val content = position.content(DemoTestData.DEMO_TIME)!!
        assertEquals(1_767_225_600u, content.record.time)
        assertEquals(content.record.time, content.record.time.toUInt())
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
