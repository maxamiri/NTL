// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import io.github.maxamiri.link.common.NtlLog
import io.github.maxamiri.link.protocol.Outcome
import io.github.maxamiri.link.protocol.WiredCommand
import io.github.maxamiri.link.protocol.WiredEvent
import io.github.maxamiri.link.protocol.WiredSession
import io.github.maxamiri.link.protocol.WiredTimer

/**
 * The outcome of a finished wired session as the `NTL-RESULT` line names it: `ACCEPTED` (a data
 * message was accepted on the session), a status name (`BAD_TAG`, `UNKNOWN_DEVICE`, `BAD_STATE`),
 * `DELIVERED` (the battery's last ACK verified, REQ-M-60), `IDLE` or `SETUP` (the timer of
 * REQ-S-3 expired) or `DISCONNECTED` (the client went away without any of the above).
 */
enum class WiredOutcome {
    ACCEPTED,
    DELIVERED,
    BAD_TAG,
    UNKNOWN_DEVICE,
    BAD_STATE,
    IDLE,
    SETUP,
    DISCONNECTED,
}

/**
 * One finished wired session, for the `NTL-RESULT` line and the UI.
 *
 * @property peer the battery device ID seen in the session, or 0 when none was seen
 * @property outcome what ended the session
 * @property bytes the payload length delivered in the session, or 0
 * @property ms the duration of the session from the connection to its end
 */
data class WiredSessionResult(
    val peer: UInt,
    val outcome: WiredOutcome,
    val bytes: Int,
    val ms: Long,
)

/** The GATT server calls the adapter needs: `NtlGattServer` on the phone, a fake in the tests. */
interface GattServerPort {
    /**
     * Answer the request in flight.
     *
     * @param request the request being answered
     * @param status the ATT status (0x00 success or an error code of REQ-G-12)
     * @param value the value of a read response, or null
     */
    fun respond(
        request: GattRequest,
        status: Int,
        value: ByteArray?,
    )

    /**
     * Send a notification on the ack characteristic (REQ-M-35, REQ-M-38).
     *
     * @param address the client
     * @param value the notification value (18-octet ACK or 1-octet refusal byte)
     * @return true when the platform accepted the notification
     */
    fun notify(
        address: String,
        value: ByteArray,
    ): Boolean

    /**
     * Disconnect the client (REQ-G-6, REQ-S-1).
     *
     * @param address the client
     */
    fun disconnect(address: String)
}

/** The advertising calls the adapter needs: `NtlAdvertiser` on the phone, a fake in the tests. */
interface AdvertiserPort {
    /** REQ-S-1 `BROADCASTING` row: stop broadcasting. */
    fun stopAdvertising()

    /**
     * REQ-B-8, REQ-K-2: start advertising after [delayMs].
     *
     * @param delayMs the delay in milliseconds
     */
    fun startAdvertisingAfter(delayMs: Long)

    /**
     * doc/implementing.md §2.1b: retry a failed advertising start after [delayMs].
     *
     * @param delayMs the delay in milliseconds
     */
    fun retryAdvertisingAfter(delayMs: Long)
}

/**
 * The wired device's adapter: it drives [WiredSession] with [WiredEvent]s and carries out the
 * [WiredCommand]s the core returns, and it makes **no protocol decision of its own** — the state
 * machine, the challenge `W`, the piece assembly, the validation of the data message, the ACK and
 * the fetched data are the core's.
 *
 * What is left here is what the core does not model: the permanent part of REQ-G-12 ([GattRules]),
 * the correlation of an answer command with the ATT request in flight, the order of the
 * notification (the write response first, REQ-M-36), the CCC gate of REQ-G-4, the retry backoff of
 * a failed advertising start (doc/implementing.md §2.1b), the two timers of REQ-S-3 and the session
 * record of the `NTL-RESULT` line.
 *
 * @param ownId the wired device's own ID
 * @param session the protocol core's state machine
 * @param gatt the GATT server port
 * @param advertiser the advertising port
 * @param scheduleTimer starts (or restarts) a timer of REQ-S-3
 * @param dropTimer cancels a timer of REQ-S-3
 * @param deliver the application's data handler (REQ-A-11)
 * @param onDelivery the application's delivery handler (REQ-A-27)
 * @param onResult called once per finished session with its [WiredSessionResult]
 * @param clockMs a monotonic clock in milliseconds (the session duration)
 * @param log the `NTL` log
 */
class WiredAdapter(
    private val ownId: UInt,
    private val session: WiredSession,
    private val gatt: GattServerPort,
    private val advertiser: AdvertiserPort,
    private val scheduleTimer: (WiredTimer, Long) -> Unit,
    private val dropTimer: (WiredTimer) -> Unit,
    private val deliver: (UInt, ByteArray, Int) -> Unit,
    private val onDelivery: (UInt, Int, Boolean) -> Unit,
    private val onResult: (WiredSessionResult) -> Unit,
    private val clockMs: () -> Long,
    private val log: (String) -> Unit,
) {
    private val runningTimers = HashSet<WiredTimer>()
    private val cccEnabled = HashMap<String, Boolean>()
    private val deferredDeliveries = ArrayDeque<Delivery>()
    private val pendingRequests = ArrayDeque<GattRequest>()

    private var activeAddress: String? = null
    private var sessionStartedMs: Long? = null
    private var sessionPeer: UInt = 0u
    private var sessionBytes: Int = 0
    private var sessionAccepted: Boolean = false
    private var sessionDelivered: Boolean = false
    private var sessionStatus: WiredOutcome? = null
    private var endByTimer: WiredTimer? = null

    private var currentRequest: GattRequest? = null
    private var answered: Boolean = false
    private var notificationInFlight: Boolean = false
    private var radioOn: Boolean = true
    private var advertisingFailures: Int = 0

    private class Delivery(
        val senderId: UInt,
        val payload: ByteArray,
        val registryVersion: Int,
    )

    // ------------------------------------------------------------ the connection

    /**
     * REQ-G-17: the connection is established — the exchange opens (`ExchangeOpened(peer)`). A
     * connection while an exchange is open becomes `Disconnect` from the core (REQ-G-6).
     *
     * @param address the client's address
     */
    fun onConnected(address: String) {
        if (sessionStartedMs != null) {
            if (activeAddress != address) {
                dispatch(WiredEvent.ExchangeOpened(address))
                return
            }
            finishSession(address, WiredOutcome.DISCONNECTED)
        }
        activeAddress = address
        sessionStartedMs = clockMs()
        sessionPeer = 0u
        sessionBytes = 0
        sessionAccepted = false
        sessionDelivered = false
        sessionStatus = null
        endByTimer = null
        notificationInFlight = false
        cccEnabled[address] = false
        deferredDeliveries.clear()
        pendingRequests.clear()
        dispatch(WiredEvent.ExchangeOpened(address))
    }

    /**
     * The client disconnected: the exchange ends (`ExchangeClosed(peer)`), the core cancels its
     * timer and restarts broadcasting after the delay (REQ-B-8).
     *
     * @param address the client's address
     */
    fun onDisconnected(address: String) {
        cccEnabled.remove(address)
        notificationInFlight = false
        deferredDeliveries.clear()
        pendingRequests.clear()
        dispatch(WiredEvent.ExchangeClosed(address))
        finishSession(address, WiredOutcome.DISCONNECTED)
    }

    /**
     * The ATT MTU exchange is done. The core records the MTU; neither timer restarts
     * (doc/implementing.md §2.3a, REQ-S-3).
     *
     * @param address the client's address
     * @param mtu the negotiated ATT MTU
     */
    fun onMtuNegotiated(
        address: String,
        mtu: Int,
    ) {
        log(NtlLog.note("mtu $mtu"))
        session.setMtu(mtu)
        GattRules.maxPieceMtu = mtu
    }

    /** doc/implementing.md §2.1b: the advertising start succeeded (the retry backoff restarts). */
    fun onAdvertisingStarted() {
        advertisingFailures = 0
    }

    /** doc/implementing.md §2.1b: the advertising start failed — retried after 1, 2, 4 s, then 8 s. */
    fun onAdvertisingFailed() {
        dispatch(WiredEvent.BroadcastFailed)
        advertisingFailures += 1
        if (radioOn) {
            advertiser.retryAdvertisingAfter(retryDelayMs(advertisingFailures))
        }
    }

    /**
     * The timer of REQ-S-3 expired: the core closes the exchange (REQ-S-1 `idle` and `setup timer
     * expired` rows).
     *
     * @param timer the timer that expired
     */
    fun onTimerExpired(timer: WiredTimer) {
        val address = session.activePeer ?: return
        if (!runningTimers.remove(timer)) {
            return
        }
        log(NtlLog.timerExpired(timer.name))
        endByTimer = timer
        dispatch(WiredEvent.TimerFired(address, timer))
    }

    // ------------------------------------------------------------ the requests

    /**
     * One ATT request from the client: classified by [GattRules], then either fed to the core as
     * its event (the answer comes back as commands) or answered by the adapter.
     *
     * @param request the request
     */
    fun onRequest(request: GattRequest) {
        if (notificationInFlight) {
            pendingRequests.addLast(request)
            return
        }
        processRequest(request)
    }

    /**
     * `BluetoothGattServerCallback.onNotificationSent`: the notification is out; the delivery that
     * follows the ACK (REQ-A-13) runs, and the requests that waited are handled.
     *
     * @param address the client
     * @param status the status of the platform callback (0 is success)
     */
    fun onNotificationSent(
        address: String,
        status: Int,
    ) {
        if (!notificationInFlight) {
            return
        }
        notificationInFlight = false
        log(NtlLog.note("notification sent status=$status"))
        while (deferredDeliveries.isNotEmpty()) {
            val delivery = deferredDeliveries.removeFirst()
            deliverNow(delivery.senderId, delivery.payload, delivery.registryVersion)
        }
        while (!notificationInFlight && pendingRequests.isNotEmpty()) {
            processRequest(pendingRequests.removeFirst())
        }
    }

    /** The radio went off: the exchange ends and the timers and the advertisement are dropped. */
    fun onRadioOff() {
        if (!radioOn) {
            return
        }
        radioOn = false
        log(NtlLog.note("radio off"))
        val address = session.activePeer
        if (address != null) {
            dispatch(WiredEvent.ExchangeClosed(address))
            finishSession(address, WiredOutcome.DISCONNECTED)
        }
        for (timer in runningTimers.toList()) {
            cancelTimer(timer)
        }
        advertiser.stopAdvertising()
        notificationInFlight = false
        deferredDeliveries.clear()
        pendingRequests.clear()
        cccEnabled.clear()
    }

    /** The radio is back: advertising is asked for at once. */
    fun onRadioOn() {
        if (radioOn) {
            return
        }
        radioOn = true
        log(NtlLog.note("radio on"))
        advertiser.startAdvertisingAfter(0)
    }

    /** Drops the timers (the service's teardown); nothing is logged as an outcome. */
    fun shutdown() {
        for (timer in runningTimers.toList()) {
            runningTimers.remove(timer)
            dropTimer(timer)
        }
    }

    private fun processRequest(request: GattRequest) {
        val record = session.record(request.address)
        val action =
            GattRules.classify(
                request,
                session.mtu,
                record?.state,
                record?.messageNumber ?: 0,
            )
        when (action) {
            RequestAction.Ignore ->
                log(NtlLog.note("request ${request.kind} ${request.attribute}: an ATT command, no response"))
            is RequestAction.Answer -> {
                action.enableCcc?.let { cccEnabled[request.address] = it }
                log(NtlLog.note("answer status=${hexStatus(action.status)} kind=${request.kind} attribute=${request.attribute}"))
                gatt.respond(request, action.status, null)
            }
            is RequestAction.Feed -> {
                if (record == null) {
                    // gatt.md §5.4: a read or a write the core has no exchange for (state
                    // BROADCASTING) is answered 0x80: a read of the nonce / fetch characteristic,
                    // a write of the data characteristic and a 16-octet or 28-octet write of the
                    // ack one.
                    log(NtlLog.note("no exchange: ${request.kind} ${request.attribute} answered 0x80"))
                    gatt.respond(request, AttError.APPLICATION_ERROR, null)
                    return
                }
                currentRequest = request
                answered = false
                dispatch(action.event)
                if (!answered) {
                    log(NtlLog.note("no answer: ${request.kind} ${request.attribute} has no command"))
                }
                currentRequest = null
            }
        }
    }

    // ------------------------------------------------------------ the core

    private fun dispatch(event: WiredEvent) {
        val before = session.state
        val commands = session.handle(event)
        val after = session.state
        if (after != before) {
            log(NtlLog.wiredStateChange(before, after, session.activePeer ?: activeAddress))
        }
        for (command in commands) {
            execute(command)
        }
    }

    private fun execute(command: WiredCommand) {
        when (command) {
            WiredCommand.StopBroadcast -> advertiser.stopAdvertising()
            is WiredCommand.RestartBroadcastAfter ->
                if (radioOn) {
                    advertiser.startAdvertisingAfter(command.delayMs)
                } else {
                    log(NtlLog.note("advertising not restarted: radio off"))
                }
            is WiredCommand.RespondRead -> answer(AttError.SUCCESS, command.value)
            is WiredCommand.AttWriteResponse -> answer(AttError.SUCCESS, null)
            is WiredCommand.AttErrorResponse -> answer(command.code, null)
            is WiredCommand.StartTimer -> startTimer(command.timer, command.durationMs)
            is WiredCommand.CancelTimer -> cancelTimer(command.timer)
            is WiredCommand.SendNotification -> sendNotification(command.peer, command.value)
            is WiredCommand.Disconnect -> disconnect(command.peer)
            is WiredCommand.DeliverData -> deliverData(command.senderId, command.payload, command.registryVersion)
            is WiredCommand.ReportDelivery -> {
                sessionDelivered = command.delivered
                onDelivery(command.batteryId, command.messageNumber, command.delivered)
                log(NtlLog.note("delivery number=${command.messageNumber} delivered=${command.delivered}"))
            }
        }
    }

    private fun answer(
        status: Int,
        value: ByteArray?,
    ) {
        val request = currentRequest
        if (request == null) {
            log(NtlLog.note("answer status=${hexStatus(status)} without a request"))
            return
        }
        answered = true
        log(NtlLog.note("answer status=${hexStatus(status)} octets=${value?.size ?: 0}"))
        gatt.respond(request, status, value)
    }

    private fun startTimer(
        timer: WiredTimer,
        durationMs: Long,
    ) {
        val restart = runningTimers.contains(timer)
        runningTimers.add(timer)
        scheduleTimer(timer, durationMs)
        log(NtlLog.timer(timer.name, durationMs, restart))
    }

    private fun cancelTimer(timer: WiredTimer) {
        if (!runningTimers.remove(timer)) {
            return
        }
        dropTimer(timer)
        log(NtlLog.timerCancelled(timer.name))
    }

    private fun sendNotification(
        address: String,
        value: ByteArray,
    ) {
        if (cccEnabled[address] != true) {
            log(NtlLog.note("notification suppressed: ccc not enabled (REQ-G-4)"))
            return
        }
        if (value.size == 1) {
            sessionStatus = WiredOutcome.valueOf(Outcome.fromRefusalOctet(value[0].toInt() and 0xFF).name)
            log(NtlLog.status(Outcome.fromRefusalOctet(value[0].toInt() and 0xFF).name))
        } else {
            log(NtlLog.event("notification", value.size))
        }
        if (gatt.notify(address, value)) {
            notificationInFlight = true
        } else {
            log(NtlLog.note("notification refused by the platform"))
        }
    }

    private fun disconnect(address: String) {
        gatt.disconnect(address)
        if (endByTimer != null) {
            finishSession(address, WiredOutcome.DISCONNECTED)
        }
    }

    private fun deliverData(
        senderId: UInt,
        payload: ByteArray,
        registryVersion: Int,
    ) {
        sessionAccepted = true
        sessionPeer = senderId
        sessionBytes = payload.size
        if (notificationInFlight) {
            deferredDeliveries.addLast(Delivery(senderId, payload, registryVersion))
            return
        }
        deliverNow(senderId, payload, registryVersion)
    }

    private fun deliverNow(
        senderId: UInt,
        payload: ByteArray,
        registryVersion: Int,
    ) {
        log(NtlLog.dataDelivered(senderId, payload.size))
        deliver(senderId, payload, registryVersion)
    }

    private fun finishSession(
        address: String,
        how: WiredOutcome,
    ) {
        val started = sessionStartedMs
        if (address != activeAddress || started == null) {
            return
        }
        val outcome =
            when {
                sessionDelivered -> WiredOutcome.DELIVERED
                sessionAccepted -> WiredOutcome.ACCEPTED
                sessionStatus != null -> sessionStatus!!
                endByTimer == WiredTimer.IDLE -> WiredOutcome.IDLE
                endByTimer == WiredTimer.SETUP -> WiredOutcome.SETUP
                else -> how
            }
        val result = WiredSessionResult(sessionPeer, outcome, sessionBytes, clockMs() - started)
        sessionStartedMs = null
        activeAddress = null
        endByTimer = null
        sessionDelivered = false
        log(NtlLog.wiredResult(ownId, result.peer, result.outcome.name, result.bytes, result.ms))
        onResult(result)
    }

    private fun hexStatus(status: Int): String = "0x%02x".format(status)

    companion object {
        /**
         * doc/implementing.md §2.1b: the delay after the failed advertising start number [attempt]
         * (1-based): 1000, 2000, 4000 ms, then 8000 ms for every later attempt.
         *
         * @param attempt the failure count, 1 for the first failure
         * @return the delay in milliseconds
         */
        fun retryDelayMs(attempt: Int): Long =
            when {
                attempt <= 1 -> 1000
                attempt == 2 -> 2000
                attempt == 3 -> 4000
                else -> 8000
            }
    }
}
