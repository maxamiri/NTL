// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import io.github.maxamiri.link.protocol.BatteryState
import io.github.maxamiri.link.protocol.Outcome
import io.github.maxamiri.link.protocol.Verdict
import io.github.maxamiri.link.protocol.WiredState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * the log lines of the `NTL` tag — the machine-readable
 * result lines of both roles and the absence of any secret in the text.
 */
class NtlLogTest {
    @Test
    fun theResultLineHasTheRequiredFields() {
        assertEquals(
            "NTL-RESULT role=battery id=202 peer=101 outcome=OK bytes=8 ms=412",
            NtlLog.result(202u, 101u, Outcome.OK, 8, 412),
        )
    }

    @Test
    fun theResultLineOfAFailureNamesTheOutcome() {
        assertEquals(
            "NTL-RESULT role=battery id=202 peer=101 outcome=BAD_TAG bytes=8 ms=5012",
            NtlLog.result(202u, 101u, Outcome.BAD_TAG, 8, 5012),
        )
        assertEquals(
            "NTL-RESULT role=battery id=202 peer=0 outcome=RADIO bytes=8 ms=3",
            NtlLog.result(202u, 0u, Outcome.RADIO, 8, 3),
        )
    }

    @Test
    fun theWiredResultLineHasTheFieldsOfTheTask() {
        assertEquals(
            "NTL-RESULT role=wired id=101 peer=202 outcome=ACCEPTED bytes=8 ms=632",
            NtlLog.wiredResult(101u, 202u, "ACCEPTED", 8, 632),
        )
        assertEquals(
            "NTL-RESULT role=wired id=101 peer=202 outcome=BAD_TAG bytes=0 ms=95",
            NtlLog.wiredResult(101u, 202u, "BAD_TAG", 0, 95),
        )
        assertEquals(
            "NTL-RESULT role=wired id=101 peer=0 outcome=IDLE bytes=0 ms=10012",
            NtlLog.wiredResult(101u, 0u, "IDLE", 0, 10012),
        )
        assertEquals(
            "NTL-RESULT role=wired id=101 peer=0 outcome=SETUP bytes=0 ms=30016",
            NtlLog.wiredResult(101u, 0u, "SETUP", 0, 30016),
        )
        assertEquals(
            "NTL-RESULT role=wired id=101 peer=0 outcome=DISCONNECTED bytes=0 ms=41",
            NtlLog.wiredResult(101u, 0u, "DISCONNECTED", 0, 41),
        )
    }

    @Test
    fun theStateLineNamesBothStatesAndThePeer() {
        assertEquals(
            "state LISTENING->CANDIDATE peer=101",
            NtlLog.stateChange(BatteryState.LISTENING, BatteryState.CANDIDATE, 101u),
        )
        assertEquals(
            "state LISTENING->LISTENING",
            NtlLog.stateChange(BatteryState.LISTENING, BatteryState.LISTENING, null),
        )
    }

    @Test
    fun theWiredStateLineNamesBothStatesAndTheAddress() {
        assertEquals(
            "state BROADCASTING->EXCHANGE_OPEN peer=AA:BB:CC:DD:EE:FF",
            NtlLog.wiredStateChange(WiredState.BROADCASTING, WiredState.EXCHANGE_OPEN, "AA:BB:CC:DD:EE:FF"),
        )
        assertEquals(
            "state EXCHANGE_OPEN->NONCE_ISSUED peer=AA:BB:CC:DD:EE:FF",
            NtlLog.wiredStateChange(WiredState.EXCHANGE_OPEN, WiredState.NONCE_ISSUED, "AA:BB:CC:DD:EE:FF"),
        )
        assertEquals(
            "state NONCE_ISSUED->BROADCASTING",
            NtlLog.wiredStateChange(WiredState.NONCE_ISSUED, WiredState.BROADCASTING, null),
        )
    }

    @Test
    fun theTimerLinesCarryTheNameAndTheDuration() {
        assertEquals("timer CONNECT start 10000 ms", NtlLog.timer("CONNECT", 10000L, false))
        assertEquals("timer READ restart 5000 ms", NtlLog.timer("READ", 5000L, true))
        assertEquals("timer ACK expired", NtlLog.timerExpired("ACK"))
        assertEquals("timer COOLDOWN cancel", NtlLog.timerCancelled("COOLDOWN"))
        assertEquals("timer SETUP start 30000 ms", NtlLog.timer("SETUP", 30000L, false))
        assertEquals("timer IDLE restart 10000 ms", NtlLog.timer("IDLE", 10000L, true))
    }

    @Test
    fun theCountsLineHasEveryCounterOfTheProtocolAndTheAdapter() {
        assertEquals(
            "counts accept=3 duplicate=1 bad_length=0 unknown_device=2 bad_mac=1 ignored_acks=0",
            NtlLog.counts(
                accept = 3,
                duplicate = 1,
                badLength = 0,
                unknownDevice = 2,
                badMac = 1,
                ignoredAcks = 0,
            ),
        )
    }

    @Test
    fun theOutcomeLineCarriesTheSizeAndTheTime() {
        assertEquals("outcome OK bytes=8 ms=412", NtlLog.outcome(Outcome.OK, 8, 412))
        assertEquals("outcome TIMEOUT bytes=0 ms=10000", NtlLog.outcome(Outcome.TIMEOUT, 0, 10000))
    }

    @Test
    fun theTwoCasesOfReqS6HaveTheirOwnLines() {
        // REQ-S-6: a write the platform refused at once was not issued ("not sent"); a TIMEOUT or
        // DISCONNECTED after the DATA write was issued is "delivery unknown". Two lines, so that
        // the bench and the screen show the two cases apart.
        assertEquals("delivery unknown outcome=TIMEOUT", NtlLog.deliveryUnknown(Outcome.TIMEOUT))
        assertEquals("delivery unknown outcome=DISCONNECTED", NtlLog.deliveryUnknown(Outcome.DISCONNECTED))
        assertEquals("delivery not sent outcome=DISCONNECTED", NtlLog.deliveryNotSent(Outcome.DISCONNECTED))
        assertEquals("write refused octets=24", NtlLog.writeRefused(24))
        assertFalse(NtlLog.deliveryUnknown(Outcome.TIMEOUT) == NtlLog.deliveryNotSent(Outcome.TIMEOUT))
    }

    @Test
    fun theVerdictLineCarriesTheVerdictAndTheCounts() {
        val counts =
            NtlLog.counts(
                accept = 1,
                duplicate = 0,
                badLength = 0,
                unknownDevice = 0,
                badMac = 0,
                ignoredAcks = 0,
            )
        assertTrue(NtlLog.verdict(Verdict.ACCEPT, counts).startsWith("verdict ACCEPT counts accept=1 "))
        assertTrue(NtlLog.duplicate(counts).startsWith("verdict duplicate counts accept=1 "))
    }

    @Test
    fun theScanLinesCarryTheWindowAndTheStartCount() {
        assertEquals("scan window start 1000/10000 ms starts=1", NtlLog.scanWindow(true, 1, 1000L, 10000L))
        assertEquals("scan window stop starts=1", NtlLog.scanWindow(false, 1, 1000L, 10000L))
        assertEquals("scan failed code=2", NtlLog.scanFailed(2))
    }

    @Test
    fun theStartLineCarriesTheSpecTheRoleAndTheRegistryVersion() {
        // the bench reads the registry version of a device from this line, no exchange
        assertEquals(
            "spec=1.0.0 role=battery device=202 registryVersion=5",
            NtlLog.start("battery", "202", 5),
        )
        assertEquals(
            "spec=1.0.0 role=wired device=101 registryVersion=12",
            NtlLog.start("wired", "101", 12),
        )
    }

    @Test
    fun theWiredLinesCarrySizesAndNamesOnly() {
        assertEquals("data delivered sender=202 bytes=8", NtlLog.dataDelivered(202u, 8))
        assertEquals("status BAD_TAG octets=1", NtlLog.status("BAD_TAG"))
        assertEquals(
            "adv time=1767225600 lat_e4=-393176 lon_e4=173840 fix_age_ms=0 octets=31 changed=true",
            NtlLog.advert(1767225600uL, -393176, 173840, 0L, 31, true),
        )
        assertEquals(
            "adv time=1767225601 lat_e4=-393176 lon_e4=173840 fix_age_ms=-1 octets=31 changed=true",
            NtlLog.advert(1767225601uL, -393176, 173840, -1L, 31, true),
        )
    }

    @Test
    fun noLineOfTheAdapterCanCarryAKeyOrAPayload() {
        // The demo credentials, as hex: none of the lines the adapters print may contain them.
        val secrets =
            listOf(
                SharedTestData.BATTERY_SCALAR,
                SharedTestData.WIRED_SCALAR,
                SharedTestData.K_BW,
                SharedTestData.K_WB,
                SharedTestData.BROADCAST_KEY,
            )
        val lines =
            listOf(
                NtlLog.result(202u, 101u, Outcome.OK, 8, 412),
                NtlLog.result(202u, 101u, Outcome.UNSUPPORTED_VERSION, 8, 41),
                NtlLog.wiredResult(101u, 202u, "ACCEPTED", 8, 632),
                NtlLog.wiredResult(101u, 0u, "BAD_STATE", 0, 14),
                NtlLog.stateChange(BatteryState.LISTENING, BatteryState.CANDIDATE, 101u),
                NtlLog.wiredStateChange(WiredState.ACK_SENT, WiredState.BROADCASTING, "AA:BB:CC:DD:EE:FF"),
                NtlLog.timer("CONNECT", 10000L, false),
                NtlLog.timer("IDLE", 10000L, true),
                NtlLog.timerExpired("ACK"),
                NtlLog.timerCancelled("WRITE"),
                NtlLog.event("notification", 56),
                NtlLog.event("read", 12),
                NtlLog.attResponse(BatteryState.READ_NONCE),
                NtlLog.submitted(8),
                NtlLog.outcome(Outcome.BAD_TAG, 8, 5012),
                NtlLog.counts(1, 0, 0, 0, 0, 0),
                NtlLog.verdict(Verdict.ACCEPT, "counts accept=1"),
                NtlLog.duplicate("counts accept=1"),
                NtlLog.scanWindow(true, 3, 1000L, 10000L),
                NtlLog.scanFailed(2),
                NtlLog.dataDelivered(202u, 8),
                NtlLog.status("BAD_STATE"),
                NtlLog.advert(1767225600uL, -393176, 173840, 0L, 31, true),
                NtlLog.deliveryUnknown(Outcome.TIMEOUT),
                NtlLog.deliveryNotSent(Outcome.DISCONNECTED),
                NtlLog.writeRefused(24),
                NtlLog.note("gatt call refused, event=WriteRefused"),
                NtlLog.note("notification octets=56 status=0"),
                NtlLog.note("mtu 247"),
                NtlLog.note("the wired device stores nothing of an exchange"),
            )
        for (line in lines) {
            for (secret in secrets) {
                assertFalse("a secret in: $line", line.contains(secret, ignoreCase = true))
            }
            // A line of an adapter never carries a hex run long enough to be a key, a nonce or a
            // ciphertext: the longest hex-looking token allowed is a status name or an id.
            assertFalse("hex value in: $line", Regex("[0-9a-fA-F]{16,}").containsMatchIn(line))
        }
    }
}
