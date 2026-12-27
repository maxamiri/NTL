// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

/**
 * The wired device's states, DEF-S-1 (spec §6.1): `BROADCASTING`, `EXCHANGE_OPEN`, `NONCE_ISSUED`,
 * `RECEIVING`, `VALIDATED`, `ACK_SENT`, `FETCHING`, `REJECTED`. The names are normative.
 */
enum class WiredState {
    BROADCASTING,
    EXCHANGE_OPEN,
    NONCE_ISSUED,
    RECEIVING,
    VALIDATED,
    ACK_SENT,
    FETCHING,
    REJECTED,
}

/**
 * The wired device's timers of REQ-S-3: the setup timer `setupTimeoutMs`, which runs from
 * `ExchangeOpened` to the first NTL operation, and the idle timer `idleTimeoutMs`, which runs
 * from the first NTL operation on. Their durations are the parameters of REQ-A-21.
 */
enum class WiredTimer {
    SETUP,
    IDLE,
}

/**
 * The kind of a message or a request (REQ-BC-2): the read, the nonce message, a piece of the data
 * message, the ACK, the fetched data, the last ACK, the refusal byte.
 */
enum class MessageKind {
    READ,
    NONCE_MESSAGE,
    DATA,
    ACK,
    FETCHED_DATA,
    ACK8,
    REFUSAL,
}

/**
 * The events the wired state machine is driven by (REQ-BC-2, doc/implementing.md §2.3). No Android
 * type: the BLE adapter translates the GATT server's callbacks into these events.
 */
sealed interface WiredEvent {
    /** The advertising start failed (the retry policy is the implementation's, doc/implementing.md §2.1b). */
    data object BroadcastFailed : WiredEvent

    /**
     * The exchange starts: the connection is established (REQ-G-17).
     *
     * @property peer the peer the binding names (the connection)
     */
    data class ExchangeOpened(
        val peer: String,
    ) : WiredEvent

    /**
     * The exchange ends: the connection is closed (REQ-G-17).
     *
     * @property peer the peer of the exchange
     */
    data class ExchangeClosed(
        val peer: String,
    ) : WiredEvent

    /**
     * The battery asked for the next message: a read of the nonce / fetch characteristic
     * (REQ-BC-10, REQ-M-44).
     *
     * @property peer the peer
     */
    data class Requested(
        val peer: String,
    ) : WiredEvent

    /**
     * A message or a piece of a message was received.
     *
     * @property peer the peer
     * @property kind `DATA` (a piece of the data message) or `ACK8` (the last ACK, 16 octets, or
     *     the ACK without a download, 28 octets; told apart by the length, REQ-M-66)
     * @property bytes the octets received
     */
    data class MessageReceived(
        val peer: String,
        val kind: MessageKind,
        val bytes: ByteArray,
    ) : WiredEvent {
        override fun equals(other: Any?): Boolean =
            other is MessageReceived && peer == other.peer && kind == other.kind && bytes.contentEquals(other.bytes)

        override fun hashCode(): Int = 31 * (31 * peer.hashCode() + kind.hashCode()) + bytes.contentHashCode()
    }

    /**
     * A message the core asked to send was issued by the binding (REQ-BC-2).
     *
     * @property peer the peer
     * @property kind the kind of the message
     */
    data class MessageDelivered(
        val peer: String,
        val kind: MessageKind,
    ) : WiredEvent

    /**
     * A message the core asked to send failed.
     *
     * @property peer the peer
     * @property kind the kind of the message
     * @property issued true when the octets were handed to the radio, false when not
     */
    data class DeliveryFailed(
        val peer: String,
        val kind: MessageKind,
        val issued: Boolean,
    ) : WiredEvent

    /**
     * A timer of REQ-S-3 expired.
     *
     * @property peer the peer of the exchange
     * @property timer the timer
     */
    data class TimerFired(
        val peer: String,
        val timer: WiredTimer,
    ) : WiredEvent

    /** The radio is unavailable: adapter error, no permission. */
    data object RadioUnavailable : WiredEvent
}

/**
 * The commands the wired state machine emits (REQ-BC-2); the platform adapter carries them out.
 */
sealed interface WiredCommand {
    /** REQ-S-1 `BROADCASTING` row: stop broadcasting. */
    data object StopBroadcast : WiredCommand

    /**
     * REQ-B-8, REQ-A-21: restart broadcasting after the delay the application supplies.
     *
     * @property delayMs the delay in milliseconds
     */
    data class RestartBroadcastAfter(
        val delayMs: Long,
    ) : WiredCommand

    /**
     * REQ-M-12, REQ-M-55: the answer to a read — the 21-octet nonce message or one piece of the
     * fetched-data message.
     *
     * @property peer the peer
     * @property value the octets of the ATT read response
     */
    data class RespondRead(
        val peer: String,
        val value: ByteArray,
    ) : WiredCommand {
        override fun equals(other: Any?): Boolean = other is RespondRead && peer == other.peer && value.contentEquals(other.value)

        override fun hashCode(): Int = 31 * peer.hashCode() + value.contentHashCode()
    }

    /**
     * REQ-M-35, REQ-M-38: a notification on the ack characteristic (the 18-octet ACK or the
     * 1-octet refusal byte).
     *
     * @property peer the peer
     * @property value the notification value
     */
    data class SendNotification(
        val peer: String,
        val value: ByteArray,
    ) : WiredCommand {
        override fun equals(other: Any?): Boolean = other is SendNotification && peer == other.peer && value.contentEquals(other.value)

        override fun hashCode(): Int = 31 * peer.hashCode() + value.contentHashCode()
    }

    /**
     * REQ-G-12, REQ-G-14: an ATT error response — `0x80`, the application error "not now",
     * which answers the binding's refusal command `Refuse(kind)` (REQ-BC-7).
     *
     * @property peer the peer
     * @property code the ATT error code
     */
    data class AttErrorResponse(
        val peer: String,
        val code: Int,
    ) : WiredCommand

    /**
     * REQ-M-22: an ATT write response (success) for a piece of the data message.
     *
     * @property peer the peer
     */
    data class AttWriteResponse(
        val peer: String,
    ) : WiredCommand

    /**
     * REQ-S-3: start (or restart) the setup timer or the idle timer.
     *
     * @property peer the peer
     * @property timer the timer
     * @property durationMs the duration in milliseconds
     */
    data class StartTimer(
        val peer: String,
        val timer: WiredTimer,
        val durationMs: Long,
    ) : WiredCommand

    /**
     * REQ-S-3: cancel a timer.
     *
     * @property peer the peer
     * @property timer the timer
     */
    data class CancelTimer(
        val peer: String,
        val timer: WiredTimer,
    ) : WiredCommand

    /**
     * REQ-G-6, REQ-S-1: disconnect a client.
     *
     * @property peer the peer
     */
    data class Disconnect(
        val peer: String,
    ) : WiredCommand

    /**
     * REQ-A-12: deliver an accepted data message to the application, after the ACK is sent.
     *
     * @property senderId the battery device's ID
     * @property payload the payload octets, unchanged
     * @property registryVersion the battery device's registry version of the message
     */
    data class DeliverData(
        val senderId: UInt,
        val payload: ByteArray,
        val registryVersion: Int,
    ) : WiredCommand {
        override fun equals(other: Any?): Boolean =
            other is DeliverData &&
                senderId == other.senderId &&
                payload.contentEquals(other.payload) &&
                registryVersion == other.registryVersion

        override fun hashCode(): Int = 31 * (31 * senderId.hashCode() + payload.contentHashCode()) + registryVersion
    }

    /**
     * REQ-A-27: the battery's last ACK or ACK without a download, verified (`delivered = true`) or
     * not.
     *
     * @property batteryId the battery device's ID
     * @property messageNumber the message number of the fetched payload
     * @property delivered true when the check of REQ-M-60 or REQ-M-66 verifies
     */
    data class ReportDelivery(
        val batteryId: UInt,
        val messageNumber: Int,
        val delivered: Boolean,
    ) : WiredCommand
}

/**
 * An application payload the platform offered for one battery device (REQ-A-23): a payload of 0
 * octets announces [messageNumber] while the payload is not ready yet.
 */
class Offer(
    val messageNumber: Int,
    payload: ByteArray,
) {
    val payload: ByteArray = payload.copyOf()
}

/**
 * The wired device's exchange record, REQ-S-2: `{peer, state, outstanding W, lastActivity,
 * batteryId, registryVersion, buffered octets, fetched message}`. `peer` is the identity the
 * binding reports (REQ-BC-9).
 */
class WiredExchangeRecord internal constructor(
    val peer: String,
    state: WiredState,
    lastActivity: Long,
) {
    /** The state of the exchange. */
    var state: WiredState = state
        internal set

    /** The challenge `W` outstanding in this exchange, or null (used up or never issued). */
    var outstandingW: ByteArray? = null
        internal set

    /** The time of the last NTL operation or answer, in milliseconds. */
    var lastActivity: Long = lastActivity
        internal set

    /** The sender ID of the accepted data message (REQ-M-21 step 2). */
    var batteryId: UInt? = null
        internal set

    /** The battery device's registry version from the accepted data message. */
    var registryVersion: Int? = null
        internal set

    /** The `B` of the accepted data message. */
    var batteryNonce: ByteArray? = null
        internal set

    /** The data message in pieces being received (REQ-B-10). */
    var buffer: DataMessageAssembly? = null
        internal set

    /** The message number the ACK carried (REQ-M-33). */
    var messageNumber: Int = 0
        internal set

    /** The fetched payload of this exchange, held for the exchange only. */
    var fetchedPayload: ByteArray? = null
        internal set

    /** Whether the fetched-data message served now is the 30-octet "not ready" (REQ-M-54). */
    var fetchedNotReady: Boolean = false
        internal set

    /** The `N` drawn for the fetched-data message. */
    var nonceN: ByteArray? = null
        internal set

    /** The pieces of the fetched-data message and how many were sent. */
    internal var fetchedPieces: List<ByteArray> = emptyList()

    internal var fetchedSent: Int = 0

    /** Whether the setup timer is the timer running on this exchange (REQ-S-3). */
    var setupTimerRunning: Boolean = true
        internal set
}

/**
 * The wired device's state machine, DEF-S-1 and REQ-S-1 … REQ-S-3 (spec §6.1), and the wired
 * API of §7.4 (REQ-A-11 … REQ-A-27).
 *
 * Pure: no Android type, no I/O of its own. It is driven by [WiredEvent]s and emits
 * [WiredCommand]s. The registry and its keys are the [SessionKeys] of the adapter; the registry a
 * signed change produces is stored through [SessionKeys.replace] in one atomic commit (REQ-R-18).
 *
 * @param ownId the wired device's own ID
 * @param keys the registry lookup, the keys of the pair and the registry itself
 * @param clock the time source (milliseconds, for the timers)
 * @param timeSource the wired device's clock (seconds, for the broadcast, DEF-4)
 * @param position REQ-A-20: the position the application supplies
 * @param params REQ-A-21: the parameters the application supplies
 * @param random the cryptographic random generator (REQ-C-12)
 * @param platformPublicKey REQ-R-14: the platform's public key, or null when none is provisioned
 */
class WiredSession(
    private val ownId: UInt,
    private val keys: SessionKeys,
    private val clock: Clock,
    private val timeSource: EpochClock,
    private val position: PositionInput = PositionInput(),
    private val params: NtlWiredConfig,
    private val random: RandomSource = SecureRandomSource(),
    private val platformPublicKey: ByteArray? = null,
) : NtlWired {
    private val sessions: MutableMap<String, WiredExchangeRecord> = LinkedHashMap()
    private val offers: MutableMap<UInt, Offer> = LinkedHashMap()
    private val heldChanges: MutableList<SignedChange> = ArrayList()
    private var dataHandler: NtlDataHandler? = null
    private var deliveryHandler: NtlDeliveryHandler? = null
    private var broadcastFailures: Int = 0

    /** DEF-R-3: the version of the registry the device holds now. */
    val registryVersion: Int
        get() = keys.registryVersion()

    /** The state of the active exchange, or `BROADCASTING` when there is none. */
    val state: WiredState
        get() = activeRecord()?.state ?: WiredState.BROADCASTING

    /** The peer of the active exchange, or null. */
    val activePeer: String?
        get() = sessions.keys.firstOrNull()

    /** The number of records in the session table (0 or `MAX_SESSIONS`). */
    val sessionCount: Int
        get() = sessions.size

    /** How many failed advertising starts were reported (the retry policy is the adapter's). */
    val broadcastFailureCount: Int
        get() = broadcastFailures

    /** The signed changes the wired device holds now (REQ-R-19). */
    val heldChangeCount: Int
        get() = heldChanges.size

    /**
     * The exchange record of [peer], or null if no exchange is active for it.
     *
     * @param peer the peer the binding names
     * @return the record, or null
     */
    fun record(peer: String): WiredExchangeRecord? = sessions[peer]

    /**
     * REQ-A-20, REQ-M-1: the 24-octet broadcast payload to advertise now, or null while the
     * application has supplied no position or the device has no `broadcastKey` (REQ-M-6).
     *
     * @return the 24 octets, or null
     */
    fun broadcastPayload(): ByteArray? {
        val key = keys.broadcastKeyOf(ownId) ?: return null
        val encoded = position.broadcastPayload(ownId, timeSource.nowSeconds(), key) ?: return null
        return when (encoded) {
            is Decoded.Ok -> encoded.value
            is Decoded.Err -> null
        }
    }

    override fun setDataHandler(handler: NtlDataHandler) {
        dataHandler = handler
    }

    override fun setDeliveryHandler(handler: NtlDeliveryHandler) {
        deliveryHandler = handler
    }

    override fun offer(
        batteryId: Int,
        messageNumber: Int,
        payload: ByteArray,
    ) {
        if (messageNumber !in 1..Constants.MAX_APP_MESSAGE_NUMBER) {
            return
        }
        if (payload.size > Constants.MAX_PAYLOAD) {
            return
        }
        offers[batteryId.toUInt()] = Offer(messageNumber, payload)
    }

    override fun withdrawOffer(batteryId: Int) {
        offers.remove(batteryId.toUInt())
    }

    /**
     * REQ-A-24, REQ-R-19: verifies, applies and keeps the signed changes the platform gives this
     * wired device.
     *
     * @param signedChanges the list of changes (REQ-R-20)
     * @return `OK`, or the outcome of the first change that failed: `BAD_TAG` for a signature
     *     that does not verify, `BAD_STATE` for the octets of a change (its count, its entries,
     *     a version rule, the order of the entries) and for an operation that is not possible
     */
    override fun giveRegistryChanges(signedChanges: ByteArray): Outcome {
        val parsed =
            when (val list = SignedChange.parseList(signedChanges)) {
                is Decoded.Ok -> list.value
                is Decoded.Err -> return Outcome.BAD_STATE
            }
        val result = RegistryUpdates.apply(keys.registry(), parsed, platformPublicKey, keys)
        for (index in 0 until result.applied) {
            heldChanges.add(parsed[index])
        }
        heldChanges.sortBy { it.from }
        return result.outcome
    }

    override fun setPosition(
        latitudeE4: Int,
        longitudeE4: Int,
    ): Boolean = position.setPosition(latitudeE4, longitudeE4)

    /**
     * Feeds one event to the state machine.
     *
     * @param event the event
     * @return the emitted commands, in order
     */
    fun handle(event: WiredEvent): List<WiredCommand> {
        val commands = ArrayList<WiredCommand>()
        when (event) {
            WiredEvent.BroadcastFailed -> broadcastFailures += 1
            is WiredEvent.ExchangeOpened -> handleExchangeOpened(event, commands)
            is WiredEvent.ExchangeClosed -> handleExchangeClosed(event, commands)
            is WiredEvent.Requested -> handleRequested(event, commands)
            is WiredEvent.MessageReceived ->
                when (event.kind) {
                    MessageKind.DATA -> handleDataPiece(event, commands)
                    // REQ-M-66: the two messages the battery device sends on the ack path are
                    // told apart by their length — 16 octets is the last ACK, 28 octets is the
                    // ACK without a download.
                    MessageKind.ACK8 ->
                        if (event.bytes.size == HeldAck.LENGTH) {
                            handleHeldAck(event, commands)
                        } else {
                            handleLastAck(event, commands)
                        }
                    else -> Unit
                }
            is WiredEvent.MessageDelivered -> Unit
            is WiredEvent.DeliveryFailed -> Unit
            is WiredEvent.TimerFired -> handleTimerFired(event, commands)
            WiredEvent.RadioUnavailable -> Unit
        }
        return commands
    }

    private fun activeRecord(): WiredExchangeRecord? = sessions.values.firstOrNull()

    private fun handleExchangeOpened(
        event: WiredEvent.ExchangeOpened,
        commands: MutableList<WiredCommand>,
    ) {
        if (sessions.size >= Constants.MAX_SESSIONS) {
            // REQ-G-6: a second connection is disconnected at once and the active exchange untouched.
            commands.add(WiredCommand.Disconnect(event.peer))
            return
        }
        sessions[event.peer] = WiredExchangeRecord(event.peer, WiredState.EXCHANGE_OPEN, clock.nowMs())
        commands.add(WiredCommand.StopBroadcast)
        // REQ-S-3: the setup timer runs from ExchangeOpened to the first NTL operation.
        commands.add(WiredCommand.StartTimer(event.peer, WiredTimer.SETUP, params.setupTimeoutMs))
    }

    private fun handleExchangeClosed(
        event: WiredEvent.ExchangeClosed,
        commands: MutableList<WiredCommand>,
    ) {
        val record = sessions.remove(event.peer) ?: return
        commands.add(WiredCommand.CancelTimer(record.peer, if (record.setupTimerRunning) WiredTimer.SETUP else WiredTimer.IDLE))
        commands.add(WiredCommand.RestartBroadcastAfter(params.broadcastRestartAfterExchangeMs))
    }

    private fun handleRequested(
        event: WiredEvent.Requested,
        commands: MutableList<WiredCommand>,
    ) {
        val record = sessions[event.peer]
        if (record == null) {
            commands.add(WiredCommand.AttErrorResponse(event.peer, ATT_ERROR_APPLICATION))
            return
        }
        // REQ-G-12 last row: any request while the MTU is below 67 is 0x80, whatever it is and
        // without restarting a timer.
        if (mtuValue < Constants.MIN_MTU) {
            commands.add(WiredCommand.AttErrorResponse(event.peer, ATT_ERROR_APPLICATION))
            return
        }
        noteOperation(record, commands)
        when (record.state) {
            WiredState.EXCHANGE_OPEN -> issueNonceMessage(record, commands)
            WiredState.ACK_SENT -> serveFirstFetchedPiece(record, commands)
            WiredState.FETCHING -> serveNextFetchedPiece(record, commands)
            else -> commands.add(WiredCommand.AttErrorResponse(record.peer, ATT_ERROR_APPLICATION))
        }
        answerRestartsIdle(record, commands)
    }

    /** REQ-M-12, REQ-N-14: the first read of the exchange draws `W` and gets the nonce message. */
    private fun issueNonceMessage(
        record: WiredExchangeRecord,
        commands: MutableList<WiredCommand>,
    ) {
        val w = random.randomValue(Constants.CHALLENGE_LEN)
        if (w == null) {
            // REQ-N-14: generator failure — NOT_NOW, no nonce message, no W outstanding.
            commands.add(WiredCommand.AttErrorResponse(record.peer, ATT_ERROR_APPLICATION))
            return
        }
        val broadcastKey = keys.broadcastKeyOf(ownId)
        if (broadcastKey == null) {
            commands.add(WiredCommand.AttErrorResponse(record.peer, ATT_ERROR_APPLICATION))
            return
        }
        val code = NonceMessage.code(broadcastKey, ownId, w)
        if (code !is Decoded.Ok) {
            commands.add(WiredCommand.AttErrorResponse(record.peer, ATT_ERROR_APPLICATION))
            return
        }
        val message = NonceMessage(Constants.PROTOCOL_VERSION, ownId, w, code.value)
        record.outstandingW = w
        record.state = WiredState.NONCE_ISSUED
        commands.add(WiredCommand.RespondRead(record.peer, message.encode()))
    }

    /** REQ-M-55, REQ-N-16: the first read after the ACK draws `N` and returns the first piece. */
    private fun serveFirstFetchedPiece(
        record: WiredExchangeRecord,
        commands: MutableList<WiredCommand>,
    ) {
        serveFetchedMessage(record, commands)
    }

    /**
     * REQ-A-23, REQ-M-54: the payload of the fetched-data message served now. A registry update is
     * the list the ACK carried; an offered payload is the one the platform offers now under the
     * number of the ACK — `0` octets when the offer gives none (announced, withdrawn or replaced),
     * which is the 30-octet "not ready".
     */
    private fun currentFetchedPayload(record: WiredExchangeRecord): ByteArray? {
        val batteryId = record.batteryId ?: return null
        if (record.messageNumber == Constants.REGISTRY_UPDATE_MESSAGE_NUMBER) {
            return record.fetchedPayload
        }
        val offered = offers[batteryId]
        return if (offered != null && offered.messageNumber == record.messageNumber) offered.payload else ByteArray(0)
    }

    /** REQ-M-53 … REQ-M-55: a fetched-data message (the payload or "not ready"), in pieces. */
    private fun serveFetchedMessage(
        record: WiredExchangeRecord,
        commands: MutableList<WiredCommand>,
    ) {
        val batteryId = record.batteryId
        val batteryNonce = record.batteryNonce
        val payload = currentFetchedPayload(record)
        if (record.messageNumber == 0 || batteryId == null || batteryNonce == null || payload == null) {
            commands.add(WiredCommand.AttErrorResponse(record.peer, ATT_ERROR_APPLICATION))
            return
        }
        val n = random.randomValue(Constants.NONCE_LEN)
        if (n == null) {
            commands.add(WiredCommand.AttErrorResponse(record.peer, ATT_ERROR_APPLICATION))
            return
        }
        val key = keys.keysFor(batteryId)?.kWB
        if (key == null) {
            commands.add(WiredCommand.AttErrorResponse(record.peer, ATT_ERROR_APPLICATION))
            return
        }
        val fetched = Aead.sealFetched(key, n, ownId, batteryId, batteryNonce, record.messageNumber, payload)
        if (fetched !is Decoded.Ok) {
            commands.add(WiredCommand.AttErrorResponse(record.peer, ATT_ERROR_APPLICATION))
            return
        }
        val encoded = fetched.value.encode()
        if (encoded !is Decoded.Ok) {
            commands.add(WiredCommand.AttErrorResponse(record.peer, ATT_ERROR_APPLICATION))
            return
        }
        val pieces = Pieces.cut(encoded.value, Constants.maxPiece(mtuValue))
        record.nonceN = n
        record.fetchedPayload = payload
        record.fetchedNotReady = payload.isEmpty()
        record.fetchedPieces = pieces
        record.fetchedSent = 1
        record.state = WiredState.FETCHING
        commands.add(WiredCommand.RespondRead(record.peer, pieces[0]))
    }

    /**
     * REQ-G-22, REQ-M-56, REQ-M-57: one piece per read; after a "not ready" the next read serves a
     * new fetched-data message (new `N`); after the last piece of a payload, a read is refused.
     */
    private fun serveNextFetchedPiece(
        record: WiredExchangeRecord,
        commands: MutableList<WiredCommand>,
    ) {
        if (record.fetchedSent < record.fetchedPieces.size) {
            commands.add(WiredCommand.RespondRead(record.peer, record.fetchedPieces[record.fetchedSent]))
            record.fetchedSent += 1
        } else if (record.fetchedNotReady) {
            serveFetchedMessage(record, commands)
        } else {
            commands.add(WiredCommand.AttErrorResponse(record.peer, ATT_ERROR_APPLICATION))
        }
    }

    /** The MTU of the exchange; the adapter reports it with [setMtu] and it is 23 until then. */
    private var mtuValue: Int = 23

    /** REQ-G-8: the negotiated ATT MTU of the connection (23 until the MTU exchange). */
    val mtu: Int
        get() = mtuValue

    /**
     * REQ-G-8: the negotiated ATT MTU of the connection; it bounds the fetched-data pieces the
     * wired device returns (REQ-G-23).
     *
     * @param value the negotiated MTU
     */
    fun setMtu(value: Int) {
        mtuValue = value
    }

    private fun handleDataPiece(
        event: WiredEvent.MessageReceived,
        commands: MutableList<WiredCommand>,
    ) {
        val record = sessions[event.peer] ?: return
        noteOperation(record, commands)
        // REQ-M-22: every accepted piece is answered with ATT_WRITE_RSP before any notification.
        commands.add(WiredCommand.AttWriteResponse(record.peer))
        if (record.state == WiredState.EXCHANGE_OPEN || record.state == WiredState.NONCE_ISSUED) {
            record.state = WiredState.RECEIVING
        }
        if (record.state == WiredState.ACK_SENT || record.state == WiredState.FETCHING) {
            record.state = WiredState.RECEIVING
        }
        val assembly = record.buffer ?: DataMessageAssembly().also { record.buffer = it }
        when (val result = assembly.append(event.bytes)) {
            is AssemblyResult.NeedMore -> Unit
            is AssemblyResult.Overrun -> refuseDataMessage(record, commands, Refusal.BAD_TAG)
            is AssemblyResult.Complete -> validateDataMessage(record, result.value, commands)
        }
        answerRestartsIdle(record, commands)
    }

    /**
     * REQ-M-21: the checks of a complete data message, once for the whole message, in the order of
     * the requirement; the first failing step is the refusal byte (REQ-M-38).
     */
    private fun validateDataMessage(
        record: WiredExchangeRecord,
        message: DataMessage,
        commands: MutableList<WiredCommand>,
    ) {
        record.buffer = null
        if (message.length != DataMessage.OVERHEAD + message.payloadLength) {
            refuseDataMessage(record, commands, Refusal.BAD_TAG)
            return
        }
        if (keys.roleOf(message.senderId) != Role.BATTERY) {
            refuseDataMessage(record, commands, Refusal.UNKNOWN_DEVICE)
            return
        }
        val w = record.outstandingW
        if (w == null) {
            refuseDataMessage(record, commands, Refusal.BAD_STATE)
            return
        }
        val pair = keys.keysFor(message.senderId)
        if (pair == null) {
            refuseDataMessage(record, commands, Refusal.UNKNOWN_DEVICE)
            return
        }
        val opened = Aead.openData(pair.kBW, message, ownId, w)
        if (opened !is Decoded.Ok) {
            refuseDataMessage(record, commands, Refusal.BAD_TAG)
            return
        }
        val payload = opened.value
        // REQ-M-21 step 5: the W is used up; the ACK is sent; the payload is delivered.
        record.outstandingW = null
        record.batteryId = message.senderId
        record.registryVersion = message.registryVersion
        record.batteryNonce = message.nonce
        record.state = WiredState.VALIDATED
        val update = registryUpdateFor(message.registryVersion)
        val offered = offers[message.senderId]
        val number: Int
        val fetchedPayload: ByteArray?
        when {
            update != null -> {
                number = Constants.REGISTRY_UPDATE_MESSAGE_NUMBER
                fetchedPayload = update
            }
            offered != null -> {
                number = offered.messageNumber
                fetchedPayload = offered.payload
            }
            else -> {
                number = 0
                fetchedPayload = null
            }
        }
        record.messageNumber = number
        record.fetchedPayload = fetchedPayload
        val ack = Aead.sealAck(pair.kWB, message.nonce, ownId, w, payload, number)
        if (ack !is Decoded.Ok) {
            refuseDataMessage(record, commands, Refusal.BAD_TAG)
            return
        }
        val encoded = ack.value.encode()
        if (encoded !is Decoded.Ok) {
            refuseDataMessage(record, commands, Refusal.BAD_TAG)
            return
        }
        commands.add(WiredCommand.SendNotification(record.peer, encoded.value))
        record.state = WiredState.ACK_SENT
        dataHandler?.onData(message.senderId.toInt(), payload, message.registryVersion)
        commands.add(WiredCommand.DeliverData(message.senderId, payload, message.registryVersion))
    }

    /** REQ-21: a refused data message: the W is used up, the refusal byte is sent, state `REJECTED`. */
    private fun refuseDataMessage(
        record: WiredExchangeRecord,
        commands: MutableList<WiredCommand>,
        code: Int,
    ) {
        record.outstandingW = null
        record.buffer = null
        record.state = WiredState.REJECTED
        commands.add(WiredCommand.SendNotification(record.peer, byteArrayOf(code.toByte())))
    }

    /** REQ-M-60: the wired device's validation of the last ACK. */
    private fun handleLastAck(
        event: WiredEvent.MessageReceived,
        commands: MutableList<WiredCommand>,
    ) {
        val record = sessions[event.peer] ?: return
        val batteryId = record.batteryId
        val n = record.nonceN
        val b = record.batteryNonce
        val payload = record.fetchedPayload
        // REQ-G-12: a 16-octet write of the ack characteristic in any state other than FETCHING,
        // after a "not ready" (n = 0) or before every piece of a message of length n >= 1 is sent,
        // is answered 0x80 and changes nothing (no report, no timer restart).
        val allPiecesSent = record.fetchedSent == record.fetchedPieces.size && record.fetchedPieces.isNotEmpty()
        if (record.state != WiredState.FETCHING ||
            record.fetchedNotReady ||
            !allPiecesSent ||
            batteryId == null ||
            n == null ||
            b == null ||
            payload == null ||
            payload.isEmpty()
        ) {
            commands.add(WiredCommand.AttErrorResponse(event.peer, ATT_ERROR_APPLICATION))
            return
        }
        noteOperation(record, commands)
        // REQ-G-12: the 16-octet write in this state is answered success, whatever the check says.
        commands.add(WiredCommand.AttWriteResponse(record.peer))
        val key = keys.keysFor(batteryId)?.kBW
        val verified =
            key != null && LastAck.verify(key, n, batteryId, b, payload, event.bytes)
        if (verified) {
            // REQ-A-27: a payload marked delivered is not offered again. Before the handler runs:
            // an offer the application makes in it stays.
            if (offers[batteryId]?.messageNumber == record.messageNumber) {
                offers.remove(batteryId)
            }
            deliveryHandler?.onDelivery(batteryId.toInt(), record.messageNumber, true)
        } else {
            deliveryHandler?.onDelivery(batteryId.toInt(), record.messageNumber, false)
        }
        commands.add(WiredCommand.ReportDelivery(batteryId, record.messageNumber, verified))
        answerRestartsIdle(record, commands)
    }

    /**
     * REQ-M-66: the wired device's check of the ACK without a download (DEF-M-10). It is accepted
     * only in `ACK_SENT`, after an ACK that carried a number of `1` to `65 534` and before any
     * fetched-data message was sent in this exchange; in any other state it is answered `0x80`
     * and nothing changes. When the tag verifies the payload of that number is delivered: it is
     * reported once (REQ-A-27), the payload is not offered again and no read is answered in this
     * exchange (`state.md` §6.1: `FETCHING` with nothing to send). When the tag fails the failure
     * is reported as for a last ACK (REQ-M-60) and nothing changes.
     */
    private fun handleHeldAck(
        event: WiredEvent.MessageReceived,
        commands: MutableList<WiredCommand>,
    ) {
        val record = sessions[event.peer] ?: return
        val batteryId = record.batteryId
        val b = record.batteryNonce
        if (record.state != WiredState.ACK_SENT ||
            record.messageNumber !in 1..Constants.MAX_APP_MESSAGE_NUMBER ||
            batteryId == null ||
            b == null
        ) {
            commands.add(WiredCommand.AttErrorResponse(event.peer, ATT_ERROR_APPLICATION))
            return
        }
        noteOperation(record, commands)
        // REQ-G-12: 28 octets in ACK_SENT after a number of 1 to 65 534 is answered success; the
        // message goes to the check of REQ-M-66 and no notification follows.
        commands.add(WiredCommand.AttWriteResponse(record.peer))
        val key = keys.keysFor(batteryId)?.kBW
        val verified =
            key != null && HeldAck.verify(key, batteryId, b, record.messageNumber, event.bytes)
        if (verified) {
            // REQ-A-27, REQ-M-66: the payload is delivered and not offered again. Before the
            // handler runs: an offer the application makes in it stays. Nothing more is sent in
            // this exchange: the state has no fetched data, so every read is refused 0x80.
            if (offers[batteryId]?.messageNumber == record.messageNumber) {
                offers.remove(batteryId)
            }
            record.state = WiredState.FETCHING
            deliveryHandler?.onDelivery(batteryId.toInt(), record.messageNumber, true)
        } else {
            deliveryHandler?.onDelivery(batteryId.toInt(), record.messageNumber, false)
        }
        commands.add(WiredCommand.ReportDelivery(batteryId, record.messageNumber, verified))
        answerRestartsIdle(record, commands)
    }

    private fun handleTimerFired(
        event: WiredEvent.TimerFired,
        commands: MutableList<WiredCommand>,
    ) {
        val record = sessions.remove(event.peer) ?: return
        commands.add(WiredCommand.CancelTimer(record.peer, event.timer))
        commands.add(WiredCommand.Disconnect(record.peer))
        commands.add(WiredCommand.RestartBroadcastAfter(params.broadcastRestartAfterExchangeMs))
    }

    /**
     * REQ-S-3: an NTL operation cancels the setup timer it is the first one of and starts (or
     * restarts) the idle timer.
     */
    private fun noteOperation(
        record: WiredExchangeRecord,
        commands: MutableList<WiredCommand>,
    ) {
        record.lastActivity = clock.nowMs()
        if (record.setupTimerRunning) {
            record.setupTimerRunning = false
            commands.add(WiredCommand.CancelTimer(record.peer, WiredTimer.SETUP))
        }
        commands.add(WiredCommand.StartTimer(record.peer, WiredTimer.IDLE, params.idleTimeoutMs))
    }

    /** REQ-S-3: every message sent in answer to an operation restarts `idleTimeoutMs`. */
    private fun answerRestartsIdle(
        record: WiredExchangeRecord,
        commands: MutableList<WiredCommand>,
    ) {
        commands.add(WiredCommand.StartTimer(record.peer, WiredTimer.IDLE, params.idleTimeoutMs))
    }

    /**
     * REQ-R-21, REQ-R-20: the list of changes that follow [batteryVersion], oldest first, as many
     * whole changes as fit in one fetched payload; null when the battery is not behind or no
     * change follows its version.
     */
    private fun registryUpdateFor(batteryVersion: Int): ByteArray? {
        val own = keys.registryVersion()
        if (!isNewerRegistryVersion(own, batteryVersion)) {
            return null
        }
        val out = ArrayList<Byte>()
        var version = batteryVersion
        while (true) {
            val change = heldChanges.firstOrNull { it.from == version } ?: break
            if (out.size + change.length > Constants.MAX_PAYLOAD) {
                break
            }
            for (octet in change.encode()) {
                out.add(octet)
            }
            version = change.to
        }
        if (out.isEmpty()) {
            return null
        }
        return ByteArray(out.size) { index -> out[index] }
    }

    companion object {
        /** ATT error `0x80`, Application Error: the state does not allow the request (REQ-G-14). */
        const val ATT_ERROR_APPLICATION: Int = 0x80
    }
}
