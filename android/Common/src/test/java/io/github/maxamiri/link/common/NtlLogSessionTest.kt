// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import io.github.maxamiri.link.protocol.Advert
import io.github.maxamiri.link.protocol.Aead
import io.github.maxamiri.link.protocol.BatteryCommand
import io.github.maxamiri.link.protocol.BatteryConfig
import io.github.maxamiri.link.protocol.BatteryEvent
import io.github.maxamiri.link.protocol.BatterySession
import io.github.maxamiri.link.protocol.BatteryState
import io.github.maxamiri.link.protocol.BatteryTimer
import io.github.maxamiri.link.protocol.Clock
import io.github.maxamiri.link.protocol.DataMessage
import io.github.maxamiri.link.protocol.Decoded
import io.github.maxamiri.link.protocol.EpochClock
import io.github.maxamiri.link.protocol.LocationRecord
import io.github.maxamiri.link.protocol.NtlBatteryConfig
import io.github.maxamiri.link.protocol.NtlBleConfig
import io.github.maxamiri.link.protocol.NtlWiredConfig
import io.github.maxamiri.link.protocol.Outcome
import io.github.maxamiri.link.protocol.RandomSource
import io.github.maxamiri.link.protocol.RegistryV2
import io.github.maxamiri.link.protocol.Role
import io.github.maxamiri.link.protocol.Transport
import io.github.maxamiri.link.protocol.Verdict
import io.github.maxamiri.link.protocol.WiredCommand
import io.github.maxamiri.link.protocol.WiredEvent
import io.github.maxamiri.link.protocol.WiredSession
import io.github.maxamiri.link.protocol.WiredState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/**
 * a full session of **both** roles — the real
 * [BatterySession] and the real [WiredSession] of `:protocol` with the demo credentials of
 * spec 1.0.0, every state, timer, outcome and result line — fed through the log functions of
 * [NtlLog], and a failure if a key, a plaintext, a ciphertext, a tag or a nonce appears in the
 * text in hex or in Base64.
 *
 * The secrets are the ones the sessions actually use: the two directional keys `K_BW` / `K_WB`,
 * the broadcast key, both private scalars, the payload (plaintext), the data ciphertext and its
 * tag, the ACK notification and its tag, and the nonces (the 21-octet nonce message and the
 * 16-octet record). The test also asserts that the secrets are non-empty and that the same search
 * finds a secret in a line that does carry it (the check is not vacuous).
 */
class NtlLogSessionTest {
    private val registry: RegistryV2 = (RegistryV2.decode(hex(SharedTestData.REGISTRY)) as Decoded.Ok).value

    private val batteryId = SharedTestData.BATTERY_DEVICE_ID

    private val wiredId = SharedTestData.WIRED_ID

    private val payload = "NTL-T185 log check".toByteArray()

    private val record =
        LocationRecord(wiredId, SharedTestData.DEMO_TIME.toUInt(), SharedTestData.DEMO_LATITUDE_E4, SharedTestData.DEMO_LONGITUDE_E4)

    private fun hex(text: String): ByteArray {
        val out = ByteArray(text.length / 2)
        for (index in out.indices) {
            out[index] = text.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
        return out
    }

    private class RecordingTransport : Transport {
        val commands = ArrayList<BatteryCommand>()

        override fun execute(command: BatteryCommand) {
            commands.add(command)
        }
    }

    /** The lines the two adapters can print for a session, from the log functions only. */
    private fun linesOfTheSessions(ackOctets: Int): List<String> {
        val lines = ArrayList<String>()
        // Battery: the states of DEF-S-2, the timers of REQ-S-9, the verdicts and the counters.
        for (index in 1 until BatteryState.entries.size) {
            lines.add(
                NtlLog.stateChange(
                    BatteryState.entries[index - 1],
                    BatteryState.entries[index],
                    wiredId,
                ),
            )
        }
        for (timer in BatteryTimer.entries.map { it.name }) {
            lines.add(NtlLog.timer(timer, 10000L, false))
            lines.add(NtlLog.timer(timer, 10000L, true))
            lines.add(NtlLog.timerExpired(timer))
            lines.add(NtlLog.timerCancelled(timer))
        }
        lines.add(NtlLog.attResponse(BatteryState.READ_NONCE))
        lines.add(NtlLog.submitted(payload.size))
        for (verdict in Verdict.entries) {
            lines.add(NtlLog.verdict(verdict, counts()))
            lines.add(NtlLog.duplicate(counts()))
        }
        lines.add(NtlLog.outcome(Outcome.OK, payload.size, 412))
        lines.add(NtlLog.deliveryUnknown(Outcome.TIMEOUT))
        lines.add(NtlLog.deliveryNotSent(Outcome.DISCONNECTED))
        lines.add(NtlLog.writeRefused(payload.size))
        lines.add(NtlLog.result(batteryId, wiredId, Outcome.OK, payload.size, 412))
        lines.add(NtlLog.result(batteryId, wiredId, Outcome.BAD_TAG, payload.size, 5012))
        lines.add(NtlLog.result(batteryId, 0u, Outcome.RADIO, payload.size, 3))
        lines.add(NtlLog.scanWindow(true, 1, 1000L, 10000L))
        lines.add(NtlLog.scanWindow(false, 1, 1000L, 10000L))
        lines.add(NtlLog.scanFailed(2))
        lines.add(NtlLog.event("notification", ackOctets))
        lines.add(NtlLog.event("read", 21))
        lines.add(NtlLog.event("nonce message", 21))
        lines.add(NtlLog.event("write", 24))
        // Wired: the states of DEF-S-1, the timers, the result line, the advertisement.
        for (
        (from, to) in
        listOf(
            WiredState.BROADCASTING to WiredState.EXCHANGE_OPEN,
            WiredState.EXCHANGE_OPEN to WiredState.NONCE_ISSUED,
            WiredState.NONCE_ISSUED to WiredState.VALIDATED,
            WiredState.VALIDATED to WiredState.ACK_SENT,
            WiredState.NONCE_ISSUED to WiredState.REJECTED,
            WiredState.ACK_SENT to WiredState.BROADCASTING,
        )
        ) {
            lines.add(NtlLog.wiredStateChange(from, to, "AA:BB:CC:DD:EE:FF"))
        }
        for (timer in listOf("SETUP", "IDLE")) {
            lines.add(NtlLog.timer(timer, 30000L, false))
            lines.add(NtlLog.timer(timer, 10000L, true))
            lines.add(NtlLog.timerExpired(timer))
            lines.add(NtlLog.timerCancelled(timer))
        }
        lines.add(NtlLog.wiredResult(wiredId, batteryId, "ACCEPTED", payload.size, 632))
        lines.add(NtlLog.wiredResult(wiredId, 0u, "BAD_STATE", 0, 14))
        lines.add(NtlLog.dataDelivered(batteryId, payload.size))
        lines.add(NtlLog.status("BAD_TAG"))
        lines.add(NtlLog.status("BAD_STATE"))
        lines.add(NtlLog.advert(record.time.toULong(), record.latitude, record.longitude, 0L, 31, true))
        // the start line of a service (the registry version, no exchange).
        lines.add(NtlLog.start("battery", batteryId.toString(), 5))
        lines.add(NtlLog.start("wired", wiredId.toString(), 12))
        // The adapter notes: sizes, names and counters only.
        for (
        note in
        listOf(
            "mtu 247",
            "old c_BW entry removed (spec 1.0.0: the wired device stores nothing)",
            "old lastNonce:101 removed (spec 1.0.0: nothing of an exchange is stored)",
            "answer status=0x00 kind=READ attribute=NONCE",
            "notification sent status=0",
            "notification held: it arrived before the write result (bytes=18)",
            "held notification delivered after the write result (bytes=18)",
            "gatt service added characteristics=3 ccc=1",
            "advertising started",
            "advertising stopped",
            "radio on",
            "radio off state=13",
            "data handler: sender=202 bytes=20",
            "offer: battery=202 number=7 bytes=0 (announced, not ready)",
            "fetch outcome=OK number=7 bytes=12 sha256=-",
        )
        ) {
            lines.add(NtlLog.note(note))
        }
        return lines
    }

    private fun counts(): String =
        NtlLog.counts(
            accept = 1,
            duplicate = 1,
            badLength = 0,
            unknownDevice = 0,
            badMac = 0,
            ignoredAcks = 0,
        )

    /** Every form in which a secret could be printed: hex (both cases) and Base64 (standard / URL-safe, padded / not). */
    private fun forms(secret: ByteArray): List<String> {
        val lower = secret.joinToString("") { "%02x".format(it) }
        val upper = lower.uppercase()
        val standard = Base64.getEncoder().encodeToString(secret)
        val url = Base64.getUrlEncoder().encodeToString(secret)
        return listOf(lower, upper, standard, standard.trimEnd('='), url, url.trimEnd('='))
    }

    /** The secrets of the exchange of the two real sessions. */
    private class Secrets(
        val write: ByteArray,
        val dataCiphertext: ByteArray,
        val dataTag: ByteArray,
        val ack: ByteArray,
        val nonceMessage: ByteArray,
        val nonceRecord: ByteArray,
    )

    private fun runTheSessions(): Secrets {
        val transport = RecordingTransport()
        val batteryKeys = RegistrySessionKeys(registry, ScalarOwnKey(hex(SharedTestData.BATTERY_SCALAR)))
        val battery =
            BatterySession(
                BatteryConfig(batteryId, batteryKeys, batteryConfig(), NtlBleConfig(10_000, 10_000, 247)),
                transport,
                Clock { 0L },
                FixedRandom(hex(SharedTestData.B)),
            )
        // A full battery session: submit, broadcast accepted, connected, MTU, discover, the nonce
        // message, the data message, the ACK -> OK.
        battery.beginSubmit(payload)
        battery.onEvent(BatteryEvent.Broadcast(record, Verdict.ACCEPT, "AA:BB:CC:DD:EE:FF", -40))
        battery.onEvent(BatteryEvent.Connected)
        battery.onEvent(BatteryEvent.MtuNegotiated(247))
        battery.onEvent(BatteryEvent.ServicesDiscovered(true))
        val nonce = nonceMessage(w)
        battery.onEvent(BatteryEvent.ReadResponse(nonce))
        val message =
            (
                DataMessage.decode(
                    transport.commands
                        .filterIsInstance<BatteryCommand.WriteDataPiece>()
                        .single()
                        .bytes,
                ) as Decoded.Ok
            ).value
        battery.onEvent(BatteryEvent.WriteResult(true))
        val sealedAck = (Aead.sealAck(hex(SharedTestData.K_WB), b, wiredId, w, payload, 0) as Decoded.Ok).value
        val ack = (sealedAck.encode() as Decoded.Ok).value
        battery.onEvent(BatteryEvent.Notification(ack))
        assertEquals(Outcome.OK, battery.outcome)

        // The wired session of the same exchange: connection, MTU, the read that issues the nonce
        // message, the data message pieces -> ACK.
        val wiredKeys = RegistrySessionKeys(registry, ScalarOwnKey(hex(SharedTestData.WIRED_SCALAR)), Role.BATTERY)
        val wired =
            WiredSession(
                wiredId,
                wiredKeys,
                Clock { 0L },
                EpochClock { epoch.toULong() },
                params = NtlWiredConfig(1000, 2000),
                random = FixedRandom(w),
            )
        wired.setMtu(247)
        wired.handle(WiredEvent.ExchangeOpened("AA:BB:CC:DD:EE:FF"))
        val nonceFromWired =
            wired
                .handle(
                    WiredEvent.Requested("AA:BB:CC:DD:EE:FF"),
                ).filterIsInstance<WiredCommand.RespondRead>()
                .single()
                .value
        assertEquals(nonce.toList(), nonceFromWired.toList())
        val writeValue = (message.encode() as Decoded.Ok).value
        val pieces =
            io.github.maxamiri.link.protocol.Pieces
                .cut(writeValue, 20)
        var commands: List<WiredCommand> = emptyList()
        for (piece in pieces) {
            commands =
                wired.handle(WiredEvent.MessageReceived("AA:BB:CC:DD:EE:FF", io.github.maxamiri.link.protocol.MessageKind.DATA, piece))
        }
        val ackWired = commands.filterIsInstance<WiredCommand.SendNotification>().single().value
        assertEquals(ack.toList(), ackWired.toList())
        assertTrue(commands.any { it is WiredCommand.DeliverData })
        return Secrets(
            write = writeValue,
            dataCiphertext = message.ciphertext,
            dataTag = message.tag,
            ack = ackWired,
            nonceMessage = nonceFromWired,
            nonceRecord = Advert.encodeRecord(record),
        )
    }

    /** The epoch of the session: the record's time. */
    private val epoch: UInt = SharedTestData.DEMO_TIME.toUInt()

    /** The challenge `W` of the exchange: the vector V1's. */
    private val w: ByteArray = hex(SharedTestData.W)

    /** The battery device's nonce `B` of the exchange: the vector V1's. */
    private val b: ByteArray = hex(SharedTestData.B)

    /** The 21-octet nonce message of the wired device for [challenge] (DEF-M-2). */
    private fun nonceMessage(challenge: ByteArray): ByteArray {
        val code =
            (
                io.github.maxamiri.link.protocol.NonceMessage.code(
                    hex(SharedTestData.BROADCAST_KEY),
                    wiredId,
                    challenge,
                ) as Decoded.Ok
            ).value
        return io.github.maxamiri.link.protocol
            .NonceMessage(0x01, wiredId, challenge, code)
            .encode()
    }

    /** A random source that always gives [value] (8 octets for W, 12 for B). */
    private class FixedRandom(
        private val value: ByteArray,
    ) : RandomSource {
        override fun fill(out: ByteArray): Boolean {
            System.arraycopy(value, 0, out, 0, out.size)
            return true
        }
    }

    /** REQ-A-21: the values the test supplies for the battery role (doc/implementing.md §6). */
    private fun batteryConfig(): NtlBatteryConfig =
        NtlBatteryConfig(
            scanWindowMs = 1000,
            scanPeriodMs = 10000,
            readTimeoutMs = 5000,
            writeTimeoutMs = 5000,
            ackTimeoutMs = 5000,
            cooldownMs = 8000,
            retryMax = 2,
            backoffMs = longArrayOf(2000, 4000),
            notReadyMax = 2,
            notReadyWaitMs = 2000,
        )

    @Test
    fun noSecretOfAFullSessionOfEitherRoleAppearsInHexOrBase64InAnyLine() {
        val secrets = runTheSessions()
        val keyBw = hex(SharedTestData.K_BW)
        val keyWb = hex(SharedTestData.K_WB)
        val broadcastKey = hex(SharedTestData.BROADCAST_KEY)
        val batteryScalar = hex(SharedTestData.BATTERY_SCALAR)
        val wiredScalar = hex(SharedTestData.WIRED_SCALAR)
        val ackTag = secrets.ack.copyOfRange(secrets.ack.size - 16, secrets.ack.size)
        val all =
            listOf(
                "K_BW" to keyBw,
                "K_WB" to keyWb,
                "K_bc" to broadcastKey,
                "battery scalar" to batteryScalar,
                "wired scalar" to wiredScalar,
                "plaintext" to payload,
                "DATA write value" to secrets.write,
                "DATA ciphertext" to secrets.dataCiphertext,
                "DATA tag" to secrets.dataTag,
                "ACK notification" to secrets.ack,
                "ACK tag" to ackTag,
                "nonce message" to secrets.nonceMessage,
                "nonce record" to secrets.nonceRecord,
            )
        assertEquals(16, keyBw.size)
        assertEquals(16, keyWb.size)
        assertEquals(21, secrets.nonceMessage.size)
        assertEquals(16, secrets.nonceRecord.size)
        assertEquals(18, secrets.ack.size)
        assertEquals(payload.size, secrets.dataCiphertext.size)
        assertEquals(16, secrets.dataTag.size)

        val lines = linesOfTheSessions(secrets.ack.size)
        assertTrue("the session produced lines", lines.size > 50)
        for (line in lines) {
            for ((name, secret) in all) {
                for (form in forms(secret)) {
                    assertFalse("the $name appears in hex or Base64 in: $line", line.contains(form, ignoreCase = true))
                }
            }
            // No long hex run either: the longest tokens of an adapter line are names and counts.
            assertFalse("a hex value in: $line", Regex("[0-9a-fA-F]{16,}").containsMatchIn(line))
        }
        // The search is not vacuous: it finds a secret in a line that carries it.
        val carrying = "key " + forms(keyBw).first()
        assertTrue(forms(keyBw).any { carrying.contains(it) })
        val payloadLine = "payload " + forms(payload)[2]
        assertTrue(forms(payload).any { payloadLine.contains(it) })
    }
}
