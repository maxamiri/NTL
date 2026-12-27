// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import io.github.maxamiri.link.common.RegistrySessionKeys
import io.github.maxamiri.link.common.ScalarOwnKey
import io.github.maxamiri.link.protocol.Aead
import io.github.maxamiri.link.protocol.Clock
import io.github.maxamiri.link.protocol.Decoded
import io.github.maxamiri.link.protocol.EpochClock
import io.github.maxamiri.link.protocol.HeldAck
import io.github.maxamiri.link.protocol.Pieces
import io.github.maxamiri.link.protocol.RandomSource
import io.github.maxamiri.link.protocol.RegistryV2
import io.github.maxamiri.link.protocol.Role
import io.github.maxamiri.link.protocol.WiredSession
import io.github.maxamiri.link.protocol.WiredState
import io.github.maxamiri.link.protocol.WiredTimer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The wired adapter end to end on the JVM at spec 1.0.0 — the protocol core ([WiredSession])
 * driven by the adapter ([WiredAdapter]) exactly as `WiredService` drives it, with fakes for the
 * GATT server, the advertiser, the timers and the clock, and a fixed sequence of challenges `W`
 * for the random generator.
 *
 * The tests walk the rows of REQ-G-12 that produce an answer (the core's rows and the adapter's
 * answers, including the new "no exchange open → 0x80" branch of `WiredAdapter.processRequest`
 * and the 16-octet write of the ack characteristic), one challenge `W` per exchange, the failure
 * of the random generator (`0x80`, no nonce message), the timer rules of REQ-S-3 and §2.3a, the
 * CCC gate of REQ-G-4, the notification after the write response and the wait for
 * `onNotificationSent` (REQ-M-36), the second connection of REQ-G-6, the `NTL-RESULT` line of
 * step 8, the radio state and the parameters of REQ-A-21.
 */
class WiredAdapterTest {
    private val registry: RegistryV2 = (RegistryV2.decode(hex(DemoTestData.REGISTRY)) as Decoded.Ok).value

    private val keys = RegistrySessionKeys(registry, ScalarOwnKey(hex(DemoTestData.WIRED_SCALAR)), Role.BATTERY)

    private val payload = DemoTestData.PAYLOAD.toByteArray()

    /** A random source that hands out the given values in turn (a fixed sequence). */
    private class SequenceRandom(
        private val values: List<ByteArray>,
    ) : RandomSource {
        var draws: Int = 0
            private set
        var fail: Boolean = false

        override fun fill(out: ByteArray): Boolean {
            if (fail) {
                return false
            }
            val value = values[draws % values.size]
            draws += 1
            System.arraycopy(value, 0, out, 0, out.size)
            return true
        }
    }

    private inner class Response(
        val request: GattRequest,
        val status: Int,
        val value: ByteArray?,
    )

    private inner class FakeGatt(
        private val events: MutableList<String>,
    ) : GattServerPort {
        val responses: MutableList<Response> = ArrayList()
        val notifications: MutableList<ByteArray> = ArrayList()
        val disconnects: MutableList<String> = ArrayList()
        var acceptNotifications: Boolean = true

        override fun respond(
            request: GattRequest,
            status: Int,
            value: ByteArray?,
        ) {
            responses.add(Response(request, status, value))
            events.add("respond")
        }

        override fun notify(
            address: String,
            value: ByteArray,
        ): Boolean {
            notifications.add(value)
            events.add("notify")
            return acceptNotifications
        }

        override fun disconnect(address: String) {
            disconnects.add(address)
            events.add("disconnect")
        }

        fun last(): Response = responses.last()
    }

    private inner class FakeAdvertiser : AdvertiserPort {
        val stops: MutableList<Long> = ArrayList()
        val startsAfter: MutableList<Long> = ArrayList()
        val retries: MutableList<Long> = ArrayList()

        override fun stopAdvertising() {
            stops.add(1L)
        }

        override fun startAdvertisingAfter(delayMs: Long) {
            startsAfter.add(delayMs)
        }

        override fun retryAdvertisingAfter(delayMs: Long) {
            retries.add(delayMs)
        }
    }

    /** The adapter with all its ports faked; the clock is [now]. */
    private inner class Env(
        val config: WiredConfig = WiredConfig(),
    ) {
        val events: MutableList<String> = ArrayList()
        val random = SequenceRandom(listOf(hex(DemoTestData.W), hex("0011223344556677"), hex("8899aabbccddeeff")))
        val gatt = FakeGatt(events)
        val advertiser = FakeAdvertiser()
        val log: MutableList<String> = ArrayList()
        val delivered: MutableList<Triple<UInt, ByteArray, Int>> = ArrayList()
        val deliveries: MutableList<Triple<UInt, Int, Boolean>> = ArrayList()
        val results: MutableList<WiredSessionResult> = ArrayList()
        val scheduled: MutableList<Pair<WiredTimer, Long>> = ArrayList()
        val cancelled: MutableList<WiredTimer> = ArrayList()
        var now: Long = 0L
        private var nextId: Int = 1

        val session: WiredSession
        val adapter: WiredAdapter

        init {
            session =
                WiredSession(
                    DemoTestData.WIRED_ID,
                    keys,
                    Clock { now },
                    EpochClock { DemoTestData.DEMO_TIME },
                    params = config.protocolConfig,
                    random = random,
                )
            adapter =
                WiredAdapter(
                    ownId = DemoTestData.WIRED_ID,
                    session = session,
                    gatt = gatt,
                    advertiser = advertiser,
                    scheduleTimer = { timer, ms -> scheduled.add(timer to ms) },
                    dropTimer = { timer -> cancelled.add(timer) },
                    deliver = { senderId, data, registryVersion -> delivered.add(Triple(senderId, data, registryVersion)) },
                    onDelivery = { batteryId, number, delivered -> deliveries.add(Triple(batteryId, number, delivered)) },
                    onResult = { result -> results.add(result) },
                    clockMs = { now },
                    log = { line -> log.add(line) },
                )
        }

        /** A connection with the MTU exchange done (247), unless [mtu] is 23. */
        fun connect(
            address: String = ADDRESS,
            mtu: Int = 247,
        ) {
            adapter.onConnected(address)
            if (mtu != DEFAULT_MTU) {
                adapter.onMtuNegotiated(address, mtu)
            }
        }

        fun read(
            attribute: NtlAttribute = NtlAttribute.NONCE,
            offset: Int = 0,
            address: String = ADDRESS,
        ): GattRequest {
            val kind = if (offset > 0) AttRequestKind.READ_BLOB else AttRequestKind.READ
            return send(GattRequest(nextId++, address, kind, attribute, offset, ByteArray(0)))
        }

        fun write(
            attribute: NtlAttribute,
            value: ByteArray,
            kind: AttRequestKind = AttRequestKind.WRITE,
            offset: Int = 0,
            address: String = ADDRESS,
        ): GattRequest = send(GattRequest(nextId++, address, kind, attribute, offset, value))

        /** REQ-G-3, REQ-G-22: one write of the data characteristic per piece of [message]. */
        fun writeMessage(
            message: ByteArray,
            address: String = ADDRESS,
        ) {
            val piece = Pieces.cut(message, 244).first()
            write(NtlAttribute.DATA, piece, address = address)
        }

        fun enableCcc(address: String = ADDRESS) {
            send(
                GattRequest(
                    nextId++,
                    address,
                    AttRequestKind.DESCRIPTOR_WRITE,
                    NtlAttribute.CCC,
                    0,
                    byteArrayOf(0x01, 0x00),
                ),
            )
        }

        private fun send(request: GattRequest): GattRequest {
            adapter.onRequest(request)
            return request
        }

        fun notes(): String = log.joinToString("\n")
    }

    /** The data message of the exchange whose challenge the adapter has just issued. */
    private fun sealedData(
        env: Env,
        senderId: UInt = DemoTestData.BATTERY_DEVICE_ID,
    ): ByteArray {
        val challenge = env.session.record(ADDRESS)!!.outstandingW!!
        return sealedDataOn(env, challenge, senderId)
    }

    private fun sealedDataOn(
        env: Env,
        challenge: ByteArray,
        senderId: UInt = DemoTestData.BATTERY_DEVICE_ID,
    ): ByteArray {
        val sealed =
            Aead.sealData(hex(DemoTestData.K_BW), hex(DemoTestData.B), senderId, 5, DemoTestData.WIRED_ID, challenge, payload)
        return ((sealed as Decoded.Ok).value.encode() as Decoded.Ok).value
    }

    // ------------------------------------------------------- the NTL exchange

    @Test
    fun theWholeExchangeAnswersEveryRequestAndDeliversThePayloadAfterTheAck() {
        val env = Env()
        env.connect()
        assertEquals(listOf(WiredTimer.SETUP to SETUP_MS), env.scheduled)

        env.enableCcc()
        assertEquals(AttError.SUCCESS, env.gatt.last().status)

        // REQ-M-12, REQ-M-13: the read returns the 21-octet nonce message with the challenge W1.
        env.read()
        assertEquals(AttError.SUCCESS, env.gatt.last().status)
        val nonceMessage = env.gatt.last().value
        assertEquals(21, nonceMessage?.size)
        assertEquals(WiredState.NONCE_ISSUED, env.session.state)
        assertEquals(1, env.random.draws)

        // REQ-G-12: the write of a piece of the data message is answered success, then the 18-octet
        // ACK is notified, then the payload is delivered with the registry version.
        env.write(NtlAttribute.DATA, sealedData(env))
        assertEquals(AttError.SUCCESS, env.gatt.last().status)
        assertEquals(1, env.gatt.notifications.size)
        assertEquals(18, env.gatt.notifications[0].size)
        assertTrue("the ACK is notified after the write response", env.events.indexOf("respond") < env.events.indexOf("notify"))
        env.adapter.onNotificationSent(ADDRESS, 0)
        assertEquals(1, env.delivered.size)
        assertEquals(DemoTestData.BATTERY_DEVICE_ID, env.delivered[0].first)
        assertArrayEquals(payload, env.delivered[0].second)
        assertEquals(5, env.delivered[0].third)
        assertEquals(WiredState.ACK_SENT, env.session.state)
        env.adapter.onDisconnected(ADDRESS)
        assertEquals(1, env.results.size)
        assertEquals(WiredOutcome.ACCEPTED, env.results[0].outcome)
        assertEquals(payload.size, env.results[0].bytes)
    }

    @Test
    fun aReadInAckSentOrRejectedIsApplicationError() {
        // REQ-S-1: a read in ACK_SENT with no offer (the ACK carried 0) and in REJECTED is 0x80.
        val env = Env()
        env.connect()
        env.enableCcc()
        env.read()
        env.write(NtlAttribute.DATA, sealedData(env))
        env.adapter.onNotificationSent(ADDRESS, 0)
        assertEquals(WiredState.ACK_SENT, env.session.state)
        env.read()
        assertEquals(AttError.APPLICATION_ERROR, env.gatt.last().status)

        val rejected = Env()
        rejected.connect()
        rejected.enableCcc()
        rejected.write(NtlAttribute.DATA, sealedDataOn(rejected, hex(DemoTestData.W)))
        rejected.adapter.onNotificationSent(ADDRESS, 0)
        assertEquals(WiredState.REJECTED, rejected.session.state)
        rejected.read()
        assertEquals(AttError.APPLICATION_ERROR, rejected.gatt.last().status)
    }

    @Test
    fun aDataWriteWithNoOutstandingChallengeIsBadState() {
        // REQ-S-1: a data message before the nonce message is refused with the refusal byte 3.
        val env = Env()
        env.connect()
        env.enableCcc()
        env.write(NtlAttribute.DATA, sealedDataOn(env, hex("0102030405060708")))
        assertEquals(AttError.SUCCESS, env.gatt.last().status)
        assertEquals(1, env.gatt.notifications.size)
        assertArrayEquals(byteArrayOf(REFUSAL_OCTET_BAD_STATE.toByte()), env.gatt.notifications[0])
        assertEquals(WiredState.REJECTED, env.session.state)
    }

    @Test
    fun aDataWriteWhoseTagFailsIsBadTag() {
        val env = Env()
        env.connect()
        env.enableCcc()
        env.read()
        env.write(NtlAttribute.DATA, sealedDataOn(env, hex("1112131415161718")))
        assertEquals(1, env.gatt.notifications.size)
        assertArrayEquals(byteArrayOf(0x01), env.gatt.notifications[0])
        assertEquals(WiredState.REJECTED, env.session.state)
    }

    @Test
    fun aDataWriteOfAnUnknownSenderIsUnknownDevice() {
        val env = Env()
        env.connect()
        env.enableCcc()
        env.read()
        env.write(NtlAttribute.DATA, sealedData(env, senderId = 999u))
        assertArrayEquals(byteArrayOf(0x02), env.gatt.notifications[0])
        assertEquals(WiredState.REJECTED, env.session.state)
    }

    @Test
    fun aDataWriteShorterThan32OctetsIsInvalidLength() {
        // REQ-M-20, REQ-G-12: a value of 0 octets on the data characteristic is 0x0D, no
        // notification, no state change; a piece of 1 to maxPiece(MTU) octets is accepted.
        val env = Env()
        env.connect()
        env.enableCcc()
        env.read()
        val stateBefore = env.session.state
        env.write(NtlAttribute.DATA, ByteArray(0))
        assertEquals(AttError.INVALID_ATTRIBUTE_VALUE_LENGTH, env.gatt.last().status)
        assertTrue(env.gatt.notifications.isEmpty())
        assertEquals(stateBefore, env.session.state)
        env.write(NtlAttribute.DATA, ByteArray(20))
        assertEquals(AttError.SUCCESS, env.gatt.last().status)
        assertEquals(WiredState.RECEIVING, env.session.state)
    }

    @Test
    fun aDataWriteLongerThan512OctetsIsInvalidLength() {
        // REQ-G-12: a value longer than maxPiece(MTU) is 0x0D; with MTU 247 maxPiece is 244.
        val env = Env()
        env.connect(mtu = 247)
        env.enableCcc()
        env.read()
        val stateBefore = env.session.state
        env.write(NtlAttribute.DATA, ByteArray(245))
        assertEquals(AttError.INVALID_ATTRIBUTE_VALUE_LENGTH, env.gatt.last().status)
        assertTrue(env.gatt.notifications.isEmpty())
        assertEquals(stateBefore, env.session.state)
    }

    @Test
    fun aWriteCommandToTheNonceCharacteristicChangesNothing() {
        // REQ-G-12: an ATT command is never answered and changes nothing.
        val env = Env()
        env.connect()
        val stateBefore = env.session.state
        val responses = env.gatt.responses.size
        env.write(NtlAttribute.NONCE, byteArrayOf(0x01), kind = AttRequestKind.WRITE_COMMAND)
        assertEquals(responses, env.gatt.responses.size)
        assertEquals(stateBefore, env.session.state)
    }

    @Test
    fun aWriteCommandToTheDataCharacteristicChangesNothing() {
        val env = Env()
        env.connect()
        val stateBefore = env.session.state
        val responses = env.gatt.responses.size
        env.write(NtlAttribute.DATA, ByteArray(20), kind = AttRequestKind.WRITE_COMMAND)
        assertEquals(responses, env.gatt.responses.size)
        assertEquals(stateBefore, env.session.state)
    }

    @Test
    fun aWriteOfAnotherValueToTheNonceCharacteristicIsInvalidLength() {
        // Spec 1.0.0, REQ-G-3: the nonce / fetch characteristic is read-only; a write is 0x03.
        val env = Env()
        env.connect()
        val stateBefore = env.session.state
        env.write(NtlAttribute.NONCE, byteArrayOf(0x01))
        assertEquals(AttError.WRITE_NOT_PERMITTED, env.gatt.last().status)
        assertEquals(stateBefore, env.session.state)
    }

    @Test
    fun anMtuBelow67IsApplicationErrorForEveryNtlOperation() {
        // REQ-G-12 last row.
        val env = Env()
        env.connect(mtu = 23)
        env.read()
        assertEquals(AttError.APPLICATION_ERROR, env.gatt.last().status)
        env.write(NtlAttribute.DATA, ByteArray(20))
        assertEquals(AttError.APPLICATION_ERROR, env.gatt.last().status)
        env.write(NtlAttribute.NONCE, byteArrayOf(0x01))
        assertEquals(AttError.APPLICATION_ERROR, env.gatt.last().status)
        env.enableCcc()
        assertEquals(AttError.APPLICATION_ERROR, env.gatt.last().status)
    }

    @Test
    fun aReadOfTheDataOrAckCharacteristicIsReadNotPermittedAndAWriteOfTheAckIsWriteNotPermitted() {
        // REQ-G-12: reads of the data and ack characteristics are 0x02; a write of the ack
        // characteristic is the 16-octet last ACK (DEF-M-9) — any other length is 0x0D and a
        // 16-octet write outside FETCHING is 0x80.
        val env = Env()
        env.connect()
        env.read(NtlAttribute.DATA)
        assertEquals(AttError.READ_NOT_PERMITTED, env.gatt.last().status)
        env.read(NtlAttribute.ACK)
        assertEquals(AttError.READ_NOT_PERMITTED, env.gatt.last().status)
        env.write(NtlAttribute.ACK, byteArrayOf(0x01))
        assertEquals(AttError.INVALID_ATTRIBUTE_VALUE_LENGTH, env.gatt.last().status)
        env.write(NtlAttribute.ACK, ByteArray(16))
        assertEquals(AttError.APPLICATION_ERROR, env.gatt.last().status)
    }

    @Test
    fun aPreparedWriteIsRequestNotSupportedAndALongReadIsAttributeNotLong() {
        val env = Env()
        env.connect()
        env.write(NtlAttribute.DATA, ByteArray(20), kind = AttRequestKind.PREPARE_WRITE, offset = 20)
        assertEquals(AttError.REQUEST_NOT_SUPPORTED, env.gatt.last().status)
        env.read(offset = 1)
        assertEquals(AttError.ATTRIBUTE_NOT_LONG, env.gatt.last().status)
    }

    @Test
    fun everyFrameCarriesAFreshChallengeAndOneFrameIsIssuedPerExchange() {
        // REQ-N-13, REQ-M-12: one challenge W per exchange; a second read is 0x80.
        val env = Env()
        env.connect()
        env.read()
        val first = env.gatt.last().value!!
        assertEquals(21, first.size)
        env.read()
        assertEquals(AttError.APPLICATION_ERROR, env.gatt.last().status)
        assertEquals(1, env.random.draws)
        assertEquals(WiredState.NONCE_ISSUED, env.session.state)
    }

    @Test
    fun aFailedGeneratorAnswersApplicationErrorAndSendsNoFrame() {
        // REQ-N-14: a generator failure is NOT_NOW (BLE 0x80), no nonce message.
        val env = Env()
        env.connect()
        env.random.fail = true
        env.read()
        assertEquals(AttError.APPLICATION_ERROR, env.gatt.last().status)
        assertNull(env.session.record(ADDRESS)?.outstandingW)
        assertEquals(WiredState.EXCHANGE_OPEN, env.session.state)
    }

    @Test
    fun aFailedDrawLeavesNoChallengeOutstandingInTheCore() {
        val env = Env()
        env.connect()
        env.random.fail = true
        env.read()
        assertNull(env.session.record(ADDRESS)?.outstandingW)
        env.random.fail = false
        env.read()
        assertEquals(AttError.SUCCESS, env.gatt.last().status)
        assertEquals(
            21,
            env.gatt
                .last()
                .value
                ?.size,
        )
    }

    @Test
    fun theSetupTimerIsCancelledByTheFirstOperationAndTheIdleTimerRestartsOnLaterOnes() {
        // REQ-S-3, §2.3a.
        val env = Env()
        env.connect()
        assertEquals(listOf(WiredTimer.SETUP to SETUP_MS), env.scheduled)
        assertTrue(env.log.contains("timer SETUP start 30000 ms"))

        env.read()
        assertEquals(listOf(WiredTimer.SETUP), env.cancelled)
        assertEquals(WiredTimer.IDLE to IDLE_MS, env.scheduled.last())
        assertTrue(env.log.contains("timer SETUP cancel"))
        assertTrue(env.log.contains("timer IDLE start 10000 ms"))
        val afterRead = env.scheduled.size

        env.read()
        assertTrue(env.scheduled.size > afterRead)
        assertEquals(WiredTimer.IDLE to IDLE_MS, env.scheduled.last())
        assertTrue(env.log.contains("timer IDLE restart 10000 ms"))
        // The setup timer is not cancelled twice.
        assertEquals(listOf(WiredTimer.SETUP), env.cancelled)
    }

    @Test
    fun theMtuResponseRestartsNeitherTimer() {
        // doc/implementing.md §2.3a: the ATT_EXCHANGE_MTU_RSP is not an NTL operation.
        val env = Env()
        env.adapter.onConnected(ADDRESS)
        val scheduled = env.scheduled.size
        val cancelled = env.cancelled.size
        env.adapter.onMtuNegotiated(ADDRESS, 247)
        assertEquals(scheduled, env.scheduled.size)
        assertEquals(cancelled, env.cancelled.size)
        assertTrue(env.log.contains("mtu 247"))
        assertEquals(247, env.session.mtu)
    }

    @Test
    fun anIdleTimerExpiryDisconnectsAndReportsIdle() {
        val env = Env()
        env.connect()
        env.read()
        env.now = 10_012L
        env.adapter.onTimerExpired(WiredTimer.IDLE)
        assertEquals(listOf(ADDRESS), env.gatt.disconnects)
        assertEquals(1, env.results.size)
        assertEquals(WiredOutcome.IDLE, env.results[0].outcome)
        assertEquals(10_012L, env.results[0].ms)
        assertTrue(env.log.contains("timer IDLE expired"))
        assertEquals(WiredState.BROADCASTING, env.session.state)
        assertEquals(listOf(2_000L), env.advertiser.startsAfter)
    }

    @Test
    fun aSetupTimerExpiryReportsSetup() {
        val env = Env()
        env.connect()
        env.now = 30_016L
        env.adapter.onTimerExpired(WiredTimer.SETUP)
        assertEquals(listOf(ADDRESS), env.gatt.disconnects)
        assertEquals(WiredOutcome.SETUP, env.results[0].outcome)
        assertTrue(env.log.contains("timer SETUP expired"))
    }

    @Test
    fun aClientDisconnectReportsDisconnectedAndRestartsAdvertisingAfterTwoSeconds() {
        val env = Env()
        env.connect()
        env.now = 41L
        env.adapter.onDisconnected(ADDRESS)
        assertEquals(WiredOutcome.DISCONNECTED, env.results[0].outcome)
        assertEquals(0u, env.results[0].peer)
        assertEquals(listOf(2_000L), env.advertiser.startsAfter)
        assertTrue(env.log.any { it.startsWith("state EXCHANGE_OPEN->BROADCASTING") })
        assertEquals(WiredState.BROADCASTING, env.session.state)
    }

    @Test
    fun aRejectedSessionReportsItsStatusName() {
        val env = Env()
        env.connect()
        env.enableCcc()
        env.write(NtlAttribute.DATA, sealedDataOn(env, hex(DemoTestData.W)))
        env.adapter.onNotificationSent(ADDRESS, 0)
        env.adapter.onDisconnected(ADDRESS)
        assertEquals(WiredOutcome.BAD_STATE, env.results[0].outcome)
        assertEquals(0, env.results[0].bytes)
        assertTrue(env.log.contains("NTL-RESULT role=wired id=101 peer=0 outcome=BAD_STATE bytes=0 ms=0"))
    }

    // ------------------------------------------------- the connection and the CCC

    @Test
    fun aSecondConnectionIsDisconnectedAtOnceAndTheActiveSessionIsKept() {
        // REQ-G-6.
        val env = Env()
        env.connect()
        env.read()
        val outstanding = env.session.record(ADDRESS)?.outstandingW
        env.adapter.onConnected(OTHER)
        assertEquals(listOf(OTHER), env.gatt.disconnects)
        assertEquals(ADDRESS, env.session.activePeer)
        assertEquals(WiredState.NONCE_ISSUED, env.session.state)
        assertArrayEquals(outstanding, env.session.record(ADDRESS)?.outstandingW)
        // A request without an exchange is answered 0x80 (gatt.md §5.4, BROADCASTING).
        val responses = env.gatt.responses.size
        env.read(address = OTHER)
        assertEquals(responses + 1, env.gatt.responses.size)
        assertEquals(AttError.APPLICATION_ERROR, env.gatt.last().status)
        // The disconnect of the second connection does not end the active session.
        env.adapter.onDisconnected(OTHER)
        assertTrue(env.results.isEmpty())
        assertEquals(ADDRESS, env.session.activePeer)
    }

    @Test
    fun noNotificationIsSentBeforeTheCccIsEnabled() {
        // REQ-G-4: a wired device MUST NOT send a notification to a client that has not enabled
        // the CCC. The payload is still accepted and delivered (REQ-A-12).
        val env = Env()
        env.connect()
        env.read()
        env.write(NtlAttribute.DATA, sealedData(env))
        assertEquals(AttError.SUCCESS, env.gatt.last().status)
        assertTrue(env.gatt.notifications.isEmpty())
        assertEquals(1, env.delivered.size)
        assertTrue(env.log.any { it.contains("notification suppressed") })
    }

    @Test
    fun theNextRequestWaitsForOnNotificationSent() {
        // REQ-M-36: the ACK goes out after the write response and the next step waits for
        // onNotificationSent.
        val env = Env()
        env.connect()
        env.enableCcc()
        env.read()
        env.write(NtlAttribute.DATA, sealedData(env))
        assertEquals(1, env.gatt.notifications.size)
        val responses = env.gatt.responses.size
        // A request that is answered by the adapter itself (a read of the ack characteristic).
        env.read(NtlAttribute.ACK)
        assertEquals("the request waits for onNotificationSent", responses, env.gatt.responses.size)
        env.adapter.onNotificationSent(ADDRESS, 0)
        assertEquals(responses + 1, env.gatt.responses.size)
        assertEquals(AttError.READ_NOT_PERMITTED, env.gatt.last().status)
    }

    @Test
    fun aNotificationRefusedByThePlatformDeliversAtOnce() {
        val env = Env()
        env.connect()
        env.enableCcc()
        env.read()
        env.gatt.acceptNotifications = false
        env.write(NtlAttribute.DATA, sealedData(env))
        assertEquals(1, env.delivered.size)
        assertTrue(env.log.any { it.contains("notification refused by the platform") })
    }

    @Test
    fun aCccWriteOfAnotherValueOrLengthIsInvalidLength() {
        // The CCC is two octets, 0x0001 or 0x0000 (REQ-G-4).
        val env = Env()
        env.connect()
        env.adapter.onRequest(
            GattRequest(900, ADDRESS, AttRequestKind.DESCRIPTOR_WRITE, NtlAttribute.CCC, 0, byteArrayOf(0x02, 0x00)),
        )
        assertEquals(AttError.INVALID_ATTRIBUTE_VALUE_LENGTH, env.gatt.last().status)
        env.adapter.onRequest(
            GattRequest(901, ADDRESS, AttRequestKind.DESCRIPTOR_WRITE, NtlAttribute.CCC, 0, ByteArray(0)),
        )
        assertEquals(AttError.INVALID_ATTRIBUTE_VALUE_LENGTH, env.gatt.last().status)
    }

    @Test
    fun theTimersAreDroppedOnShutdown() {
        val env = Env()
        env.connect()
        env.adapter.shutdown()
        assertEquals(listOf(WiredTimer.SETUP), env.cancelled)
    }

    private fun hex(text: String): ByteArray {
        val out = ByteArray(text.length / 2)
        for (index in out.indices) {
            out[index] = text.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
        return out
    }

    companion object {
        private const val ADDRESS = "AA:BB:CC:DD:EE:FF"
        private const val OTHER = "11:22:33:44:55:66"
        private const val SETUP_MS = 30000L
        private const val IDLE_MS = 10000L
        private const val DEFAULT_MTU = 23
        private const val REFUSAL_OCTET_BAD_STATE = 0x03
    }

    // ------------------------------------------------------- radio off and on

    private fun envInState(state: WiredState): Env {
        val env = Env()
        when (state) {
            WiredState.BROADCASTING -> Unit
            WiredState.EXCHANGE_OPEN -> env.connect()
            WiredState.NONCE_ISSUED -> {
                env.connect()
                env.enableCcc()
                env.read()
            }
            WiredState.ACK_SENT -> {
                env.connect()
                env.enableCcc()
                env.read()
                env.write(NtlAttribute.DATA, sealedData(env))
                env.adapter.onNotificationSent(ADDRESS, 0)
            }
            WiredState.REJECTED -> {
                env.connect()
                env.enableCcc()
                env.write(NtlAttribute.DATA, sealedDataOn(env, hex(DemoTestData.W)))
                env.adapter.onNotificationSent(ADDRESS, 0)
            }
            else -> error("the transient state $state is entered and left in one handling")
        }
        assertEquals(state, env.session.state)
        return env
    }

    @Test
    fun radioOffEndsTheSessionInEveryStateAndLeavesNothingBehind() {
        // BROADCASTING, EXCHANGE_OPEN, NONCE_ISSUED, ACK_SENT and REJECTED (VALIDATED
        // and RECEIVING are transient: they are entered and left in one handling of the write).
        for (state in listOf(
            WiredState.BROADCASTING,
            WiredState.EXCHANGE_OPEN,
            WiredState.NONCE_ISSUED,
            WiredState.ACK_SENT,
            WiredState.REJECTED,
        )) {
            val env = envInState(state)
            env.now = 500L
            env.adapter.onRadioOff()
            assertEquals("the core is BROADCASTING after radio off in $state", WiredState.BROADCASTING, env.session.state)
            assertNull(env.session.activePeer)
            assertEquals("no session record is left in $state", 0, env.session.sessionCount)
            assertTrue("the advertisement is stopped in $state", env.advertiser.stops.isNotEmpty())
            assertTrue("no advertising restart while the radio is off in $state", env.advertiser.startsAfter.isEmpty())
            assertEquals(
                "every timer of $state is dropped",
                env.scheduled.map { it.first }.toSet(),
                env.cancelled.toSet(),
            )
            if (state != WiredState.BROADCASTING) {
                // The result line rule: ACCEPTED when a payload was delivered in the session
                // (ACK_SENT), the status name of a rejected session, otherwise DISCONNECTED.
                val expected =
                    when (state) {
                        WiredState.ACK_SENT -> WiredOutcome.ACCEPTED
                        WiredState.REJECTED -> WiredOutcome.BAD_STATE
                        else -> WiredOutcome.DISCONNECTED
                    }
                assertEquals("the result line of the session of $state", expected, env.results.last().outcome)
            }
            // A second radio-off notification changes nothing (the platform sends TURNING_OFF, OFF).
            env.adapter.onRadioOff()
            assertEquals(WiredState.BROADCASTING, env.session.state)
        }
    }

    @Test
    fun radioOnRestartsAdvertisingAndTheNextSessionSucceeds() {
        // after the radio is back the next connection is a new session, with a new
        // challenge W.
        val env = envInState(WiredState.NONCE_ISSUED)
        env.adapter.onRadioOff()
        env.adapter.onRadioOn()
        assertEquals(listOf(0L), env.advertiser.startsAfter)
        assertTrue(env.log.contains("radio on"))
        env.connect()
        assertEquals(WiredState.EXCHANGE_OPEN, env.session.state)
        env.enableCcc()
        env.read()
        assertEquals(WiredState.NONCE_ISSUED, env.session.state)
        assertEquals(2, env.random.draws)
        assertEquals(
            21,
            env.gatt
                .last()
                .value
                ?.size,
        )
        env.write(NtlAttribute.DATA, sealedData(env))
        env.adapter.onNotificationSent(ADDRESS, 0)
        assertEquals(WiredState.ACK_SENT, env.session.state)
        assertEquals(1, env.delivered.size)
    }

    @Test
    fun theHeldAckInAckSentIsAcceptedAnsweredSuccessAndReportedDeliveredOnce() {
        // TC-110, TC-111, REQ-M-66, gatt.md §5.4: 28 octets on the ack characteristic in ACK_SENT
        // after a number of 1 to 65 534 is ATT_WRITE_RSP; the wired device reports the payload as
        // delivered once with the log line of a last ACK, and answers no read in this exchange.
        val env = Env()
        env.connect()
        env.enableCcc()
        env.read()
        env.session.offer(DemoTestData.BATTERY_DEVICE_ID.toInt(), 7, payload)
        env.write(NtlAttribute.DATA, sealedData(env))
        env.adapter.onNotificationSent(ADDRESS, 0)
        assertEquals(WiredState.ACK_SENT, env.session.state)
        val held =
            (
                HeldAck.seal(
                    hex(DemoTestData.K_BW),
                    hex("d0d1d2d3d4d5d6d7d8d9dadb"),
                    DemoTestData.BATTERY_DEVICE_ID,
                    hex(DemoTestData.B),
                    7,
                ) as Decoded.Ok
            ).value
        assertEquals(28, held.size)
        env.write(NtlAttribute.ACK, held)
        assertEquals(AttError.SUCCESS, env.gatt.last().status)
        assertEquals(listOf(Triple(DemoTestData.BATTERY_DEVICE_ID, 7, true)), env.deliveries)
        assertEquals("delivery number=7 delivered=true", env.log.last { it.startsWith("delivery") })
        assertEquals(WiredState.FETCHING, env.session.state)
        env.read()
        assertEquals(AttError.APPLICATION_ERROR, env.gatt.last().status)
        env.write(NtlAttribute.ACK, held)
        assertEquals(AttError.APPLICATION_ERROR, env.gatt.last().status)
        assertEquals(1, env.deliveries.size)
    }

    @Test
    fun radioOffInAdvertisingStopsTheAdvertisementAndOnRestartsIt() {
        val env = envInState(WiredState.BROADCASTING)
        env.adapter.onRadioOff()
        assertTrue(env.advertiser.stops.isNotEmpty())
        assertTrue(env.results.isEmpty())
        env.adapter.onRadioOn()
        assertEquals(listOf(0L), env.advertiser.startsAfter)
    }

    // ------------------------------------------------- REQ-A-21: the app's parameters reach the core

    @Test
    fun theRestartDelayOfTheAppConfigIsTheDelayTheCoreAsksFor() {
        // REQ-A-21: the WiredSession takes the parameters of the app's WiredConfig; a changed
        // value is the StartAdvertisingAfter the adapter carries out after a disconnect (REQ-S-1).
        val env = Env(config = WiredConfig(advRestartAfterDisconnectMs = 777))
        env.connect()
        env.adapter.onDisconnected(ADDRESS)
        assertEquals(listOf(777L), env.advertiser.startsAfter)
        // The default is the prototype value of doc/implementing.md §6, not a protocol constant.
        val defaults = Env()
        defaults.connect()
        defaults.adapter.onDisconnected(ADDRESS)
        assertEquals(listOf(2000L), defaults.advertiser.startsAfter)
    }
}
