// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TC-12 (T10), the acceptance rule called directly (REQ-M-7): the three tests of 1.0.0 —
 * the length (REQ-M-3), the wired entry of the registry (REQ-R-7) and the code under the entry's
 * broadcast key (REQ-M-1) — in that order.
 *
 * There is no test of the time or of the position (REQ-M-10). The state machine's reaction to a verdict is
 * `Tc12UnknownDeviceTest`; this class is the rule that produces the verdict the session takes.
 */
class Tc12AcceptanceRuleTest {
    private val registry = demoRegistry()
    private val time: UInt = Vectors.time
    private val record = LocationRecord(Vectors.wiredId, time, Vectors.latitudeE4, Vectors.longitudeE4)
    private val payload = demoPayload(record)

    private fun accept(bytes: ByteArray): Verdict = Advert.accept(bytes, registry)

    @Test
    fun tc12_anUnknownDeviceIsUnknownDeviceWithAValidAndWithAnInvalidMac() {
        val unknown = LocationRecord(999u, time, Vectors.latitudeE4, Vectors.longitudeE4)
        val macValid = demoPayload(unknown)
        assertEquals(Verdict.UNKNOWN_DEVICE, accept(macValid))
        val macInvalid = macValid.copyOf().also { it[20] = (it[20].toInt() xor 0x01).toByte() }
        assertEquals(Verdict.UNKNOWN_DEVICE, accept(macInvalid))
    }

    @Test
    fun tc12_aBatteryEntryIsNotAWiredDevice() {
        val batteryRecord = LocationRecord(Vectors.batteryId, time, 0, 0)
        assertEquals(Verdict.UNKNOWN_DEVICE, accept(demoPayload(batteryRecord)))
    }

    @Test
    fun tc12_aPayloadOfAnotherLengthIsBadLength() {
        assertEquals(Verdict.BAD_LENGTH, accept(ByteArray(0)))
        assertEquals(Verdict.BAD_LENGTH, accept(Advert.encodeRecord(record)))
        assertEquals(Verdict.BAD_LENGTH, accept(payload + byteArrayOf(0x00)))
        assertEquals(Verdict.BAD_LENGTH, accept(payload.copyOf(23)))
    }

    @Test
    fun tc12_aFlippedCodeOctetIsBadMac() {
        for (index in 16 until 24) {
            val bad = payload.copyOf().also { it[index] = (it[index].toInt() xor 0x01).toByte() }
            assertEquals("code octet $index", Verdict.BAD_MAC, accept(bad))
        }
    }

    @Test
    fun tc12_aChangedRecordUnderTheSameCodeIsBadMac() {
        val changedPosition = payload.copyOf().also { it[9] = (it[9].toInt() xor 0x01).toByte() }
        assertEquals(Verdict.BAD_MAC, accept(changedPosition))
        val changedTime = payload.copyOf().also { it[4] = (it[4].toInt() xor 0x01).toByte() }
        assertEquals(Verdict.BAD_MAC, accept(changedTime))
    }

    @Test
    fun tc12_anAcceptedBroadcastAndAReplayOfIt() {
        // REQ-M-7 is pure and has no replay test: a replay of an accepted advertisement is
        // accepted again (nothing of an exchange is stored).
        assertEquals(Verdict.ACCEPT, accept(payload))
        assertEquals(record, Advert.decode(payload).ok().record)
        assertEquals(Verdict.ACCEPT, accept(payload))
    }

    @Test
    fun tc12_theDecodeOfAnAcceptedPayloadIsTheRecordAndCodeOfTheVectors() {
        val decoded = Advert.decode(payload).ok()
        assertEquals(Vectors.wiredId, decoded.record.deviceId)
        assertEquals(record, decoded.record)
        assertEquals(8, decoded.code.size)
        assertEquals(Verdict.ACCEPT, accept(Advert.encode(record, decoded.code).ok()))
    }

    @Test
    fun tc12_theOrderOfTheTestsIsTheRequirement() {
        val badMac = payload.copyOf().also { it[20] = (it[20].toInt() xor 0x01).toByte() }
        // Step 1 before all: a short payload of an unknown device is BAD_LENGTH.
        assertEquals(Verdict.BAD_LENGTH, accept(Advert.encodeRecord(LocationRecord(999u, time, 0, 0))))
        // Step 2 before step 3: a bad MAC of an unknown device is UNKNOWN_DEVICE.
        val unknownBad =
            demoPayload(LocationRecord(999u, time, 0, 0))
                .copyOf()
                .also { it[20] = (it[20].toInt() xor 0x01).toByte() }
        assertEquals(Verdict.UNKNOWN_DEVICE, accept(unknownBad))
        // Step 3: a bad MAC of a known wired device is BAD_MAC.
        assertEquals(Verdict.BAD_MAC, accept(badMac))
    }
}
