// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The broadcast payload and its acceptance rule of spec 1.0.0 (TC-66, TC-67, TC-102, TC-10,
 * TC-13, TC-17): 24 octets, the code under `K_bc`, and the verdicts `ACCEPT`, `BAD_LENGTH`,
 * `UNKNOWN_DEVICE`, `BAD_MAC` — with no test of the time and no test of the position.
 */
class AdvertTest {
    private val v2 = Vectors.vector("V2")
    private val demoRecord =
        LocationRecord(Vectors.wiredId, Vectors.time, Vectors.latitudeE4, Vectors.longitudeE4)

    private val keys =
        object : BroadcastKeyLookup {
            override fun broadcastKeyOf(deviceId: UInt): ByteArray? = if (deviceId == Vectors.wiredId) Vectors.kBc else null
        }

    @Test
    fun tc66_theBroadcastOf700IsTheVectorOf24Octets() {
        assertArrayEquals(v2.broadcast, Advert.encodeWithKey(demoRecord, Vectors.kBc).ok())
        assertEquals(24, v2.broadcast.size)
        val code = Advert.code(Vectors.kBc, Advert.encodeRecord(demoRecord)).ok()
        assertArrayEquals(v2.broadcast.copyOfRange(16, 24), code)
        assertEquals(8, code.size)
    }

    @Test
    fun tc66_aPayloadOf16Or25OctetsIsBadLength() {
        assertEquals(Verdict.BAD_LENGTH, Advert.accept(v2.broadcast.copyOfRange(0, 16), keys))
        assertEquals(Verdict.BAD_LENGTH, Advert.accept(v2.broadcast + byteArrayOf(0), keys))
    }

    @Test
    fun tc67_aBitInTheFirst16OctetsOrTheCodeIsBadMac() {
        for (index in listOf(0, 4, 8, 12, 16)) {
            val changed = v2.broadcast.copyOf().also { it[index] = (it[index].toInt() xor 0x01).toByte() }
            val verdict = Advert.accept(changed, keys)
            assertTrue("octet $index: $verdict", verdict == Verdict.BAD_MAC || verdict == Verdict.UNKNOWN_DEVICE)
        }
    }

    @Test
    fun tc67_anUnknownWiredIdIsUnknownDevice() {
        val record = LocationRecord(103u, Vectors.time, Vectors.latitudeE4, Vectors.longitudeE4)
        val payload = Advert.encodeWithKey(record, Vectors.kBc).ok()
        assertEquals(Verdict.UNKNOWN_DEVICE, Advert.accept(payload, keys))
    }

    @Test
    fun aBroadcastOfABatteryEntryIsUnknownDevice() {
        val payload = Advert.encodeWithKey(LocationRecord(202u, 1u, 0, 0), Vectors.kBc).ok()
        assertEquals(Verdict.UNKNOWN_DEVICE, Advert.accept(payload, keys))
    }

    @Test
    fun theTimeIsNotTestedAndNoStoredTimeIsChecked() {
        val later = LocationRecord(Vectors.wiredId, Vectors.time - 1000u, Vectors.latitudeE4, Vectors.longitudeE4)
        val payload = Advert.encodeWithKey(later, Vectors.kBc).ok()
        assertEquals(Verdict.ACCEPT, Advert.accept(payload, keys))
        val veryOld = LocationRecord(Vectors.wiredId, 1u, Vectors.latitudeE4, Vectors.longitudeE4)
        assertEquals(Verdict.ACCEPT, Advert.accept(Advert.encodeWithKey(veryOld, Vectors.kBc).ok(), keys))
    }

    @Test
    fun tc10_theRecordCodecRoundTripsAndRefusesOtherLengths() {
        assertArrayEquals(Advert.encodeRecord(demoRecord), Advert.encodeRecord(demoRecord))
        val decoded = Advert.decodeRecord(Advert.encodeRecord(demoRecord)).ok()
        assertEquals(demoRecord, decoded)
        assertEquals(DecodeError.BAD_LENGTH, Advert.decodeRecord(ByteArray(15)).err())
        assertEquals(DecodeError.BAD_LENGTH, Advert.decode(ByteArray(16)).err())
        val payload = Advert.decode(v2.broadcast).ok()
        assertEquals(demoRecord, payload.record)
        assertArrayEquals(v2.broadcast.copyOfRange(16, 24), payload.code)
    }

    @Test
    fun theAdStructureIs28OctetsOfLength27Type0xffCompanyFfff() {
        val ad = Advert.adStructure(v2.broadcast).ok()
        assertEquals(28, ad.size)
        assertEquals(27, ad[0].toInt() and 0xFF)
        assertEquals(0xFF, ad[1].toInt() and 0xFF)
        assertEquals(0xFF, ad[2].toInt() and 0xFF)
        assertEquals(0xFF, ad[3].toInt() and 0xFF)
        assertArrayEquals(v2.broadcast, ad.copyOfRange(4, 28))
    }

    @Test
    fun tc102_anAcceptedBroadcastIsPassedToTheApplicationUnchanged() {
        val fixture = BatteryFixture()
        val reported = ArrayList<BatteryCommand.BroadcastReport>()
        fixture.session.setBroadcastHandler { time, lat, lon -> reported.add(BatteryCommand.BroadcastReport(time, lat, lon)) }
        fixture.session.onEvent(acceptedBroadcast(record = demoRecord))
        assertEquals(1, reported.size)
        assertEquals(Vectors.time.toInt(), reported[0].time)
        assertEquals(Vectors.latitudeE4, reported[0].latitudeE4)
        assertEquals(Vectors.longitudeE4, reported[0].longitudeE4)
        // No payload pending: the broadcast is counted and starts no exchange (REQ-M-11).
        assertEquals(BatteryState.LISTENING, fixture.session.state)
        assertEquals(1, fixture.session.verdictCount(Verdict.ACCEPT))
        // A second accepted broadcast with a lower time is accepted too: no stored time, no clock check.
        fixture.session.onEvent(acceptedBroadcast(record = demoRecord.copy(time = 1u)))
        assertEquals(2, reported.size)
        assertEquals(1, reported[1].time)
    }

    @Test
    fun tc102_aBadCodeBroadcastIsDroppedAndTheHandlerIsNotCalled() {
        val fixture = BatteryFixture()
        var calls = 0
        fixture.session.setBroadcastHandler { _, _, _ -> calls += 1 }
        fixture.session.onEvent(
            BatteryEvent.Broadcast(
                demoRecord,
                Verdict.BAD_MAC,
                "AA:BB:CC:DD:EE:FF",
                -50,
            ),
        )
        assertEquals(0, calls)
        assertEquals(1, fixture.session.verdictCount(Verdict.BAD_MAC))
    }

    @Test
    fun aWiredDeviceDoesNotBroadcastBeforeAPositionIsSupplied() {
        val fixture = WiredFixture(position = PositionInput())
        assertNull(fixture.session.broadcastPayload())
        assertTrue(fixture.session.setPosition(Vectors.latitudeE4, Vectors.longitudeE4))
        assertArrayEquals(v2.broadcast, fixture.session.broadcastPayload())
        val position = PositionInput()
        assertEquals(false, position.setPosition(900_001, 0))
        assertEquals(false, position.setPosition(0, -1_800_001))
        assertTrue(position.setPosition(900_000, 1_800_000))
    }

    @Test
    fun aPositionOutsideTheRangeLeavesThePreviousValue() {
        val fixture = WiredFixture()
        assertEquals(false, fixture.session.setPosition(900_001, 0))
        assertArrayEquals(v2.broadcast, fixture.session.broadcastPayload())
    }
}
