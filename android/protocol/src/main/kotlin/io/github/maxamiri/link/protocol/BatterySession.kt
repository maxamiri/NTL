// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

/**
 * The battery device's states, DEF-S-2 (spec §6.2): `LISTENING`, `CANDIDATE`, `READ_NONCE`,
 * `SENDING`, `WAIT_ACK`, `READ_FETCH`, `DONE`, `END_EXCHANGE`, `COOLDOWN`. The names are
 * normative.
 */
enum class BatteryState {
    LISTENING,
    CANDIDATE,
    READ_NONCE,
    SENDING,
    WAIT_ACK,
    READ_FETCH,
    DONE,
    END_EXCHANGE,
    COOLDOWN,
}

/**
 * The BLE binding's two binding-level states (REQ-G-18, `gatt.md` §5.7.2): between `CANDIDATE`
 * and `READ_NONCE` the battery device runs `CONNECTING` and `DISCOVERING`. They are the binding's
 * and not states of the core.
 */
enum class BleState {
    CONNECTING,
    DISCOVERING,
}

/**
 * The battery device's timers of REQ-S-9 and the binding's: the connect timer in `CONNECTING`,
 * the discover timer in `DISCOVERING`, the read timer in `READ_NONCE` and `READ_FETCH`, the write
 * timer in `SENDING`, the ACK timer in `WAIT_ACK`, the wait between a "not ready" and the next
 * read (REQ-M-56), and the `COOLDOWN` timer of REQ-S-5.
 */
enum class BatteryTimer {
    CONNECT,
    DISCOVER,
    READ,
    WRITE,
    ACK,
    NOT_READY,
    COOLDOWN,
}

/**
 * The events the battery state machine is driven by (REQ-BC-2, doc/implementing.md §2.3).
 */
sealed interface BatteryEvent {
    /**
     * A received broadcast with its verdict from the acceptance rule of REQ-M-7.
     *
     * @property record the 16-octet location block of the broadcast
     * @property verdict the verdict of REQ-M-7
     * @property address the advertiser's link-layer address
     * @property rssi the received signal strength
     */
    data class Broadcast(
        val record: LocationRecord,
        val verdict: Verdict,
        val address: String,
        val rssi: Int,
    ) : BatteryEvent

    /** The connection was established (the ATT MTU exchange follows). */
    data object Connected : BatteryEvent

    /**
     * The ATT MTU exchange is done.
     *
     * @property mtu the negotiated ATT MTU
     */
    data class MtuNegotiated(
        val mtu: Int,
    ) : BatteryEvent

    /**
     * The service and its three characteristics were found and the CCC was written `0x0001`.
     *
     * @property found true if the NTL service, its characteristics and the CCC write succeeded
     */
    data class ServicesDiscovered(
        val found: Boolean,
    ) : BatteryEvent

    /**
     * The result of a write request.
     *
     * @property ok true for an ATT write response, false for an ATT error response
     * @property code the ATT error code when the platform reported one
     */
    data class WriteResult(
        val ok: Boolean,
        val code: Int? = null,
    ) : BatteryEvent

    /**
     * REQ-S-6: the platform refused the write at once — its write call returned failure and no
     * ATT write request was sent — so the piece was **not issued**.
     */
    data object WriteRefused : BatteryEvent

    /**
     * The result of a read request.
     *
     * @property value the read value, or null for an ATT error response
     */
    data class ReadResponse(
        val value: ByteArray?,
    ) : BatteryEvent {
        override fun equals(other: Any?): Boolean {
            if (other !is ReadResponse) {
                return false
            }
            val mine = value
            val theirs = other.value
            return when {
                mine == null -> theirs == null
                theirs == null -> false
                else -> mine.contentEquals(theirs)
            }
        }

        override fun hashCode(): Int = value?.contentHashCode() ?: 0
    }

    /**
     * A notification on the ack characteristic: the 18-octet ACK, the 16-octet last ACK (ours) or
     * the 1-octet refusal byte.
     *
     * @property value the notification value
     */
    data class Notification(
        val value: ByteArray,
    ) : BatteryEvent {
        override fun equals(other: Any?): Boolean = other is Notification && value.contentEquals(other.value)

        override fun hashCode(): Int = value.contentHashCode()
    }

    /** An ATT response of the discovery that drives no transition (REQ-S-9 restarts the timer). */
    data object AttResponse : BatteryEvent

    /**
     * A timer of REQ-S-9 expired.
     *
     * @property timer the timer
     */
    data class TimerFired(
        val timer: BatteryTimer,
    ) : BatteryEvent

    /** The connection was lost, or the connection attempt failed. */
    data object Disconnected : BatteryEvent

    /** The GATT client was closed after the exchange (REQ-G-7). */
    data object Closed : BatteryEvent

    /** REQ-A-6: the caller cancelled the pending submission. */
    data object Cancel : BatteryEvent

    /** The radio is unavailable: Bluetooth off, no permission, adapter error. */
    data object RadioUnavailable : BatteryEvent
}

/**
 * The commands the battery state machine emits (REQ-BC-2); the platform adapter carries them out.
 */
sealed interface BatteryCommand {
    /**
     * REQ-S-4 `CANDIDATE` row: release any previous GATT client and issue the connection.
     *
     * @property deviceId the wired device's ID
     * @property address the advertiser's link-layer address
     */
    data class Connect(
        val deviceId: UInt,
        val address: String,
    ) : BatteryCommand

    /**
     * REQ-G-8: send `ATT_EXCHANGE_MTU_REQ` with the Client Rx MTU the application supplies.
     *
     * @property mtu the Client Rx MTU to ask for
     */
    data class ExchangeMtu(
        val mtu: Int,
    ) : BatteryCommand

    /** REQ-G-2: discover the service by its UUID and its three characteristics. */
    data object DiscoverServices : BatteryCommand

    /** REQ-G-4: write the CCC of the ack characteristic `0x0001`. */
    data object Subscribe : BatteryCommand

    /** REQ-M-44: the read of the nonce / fetch characteristic (message 2). */
    data object ReadNonce : BatteryCommand

    /** REQ-M-52: the read for the fetched data (message 6). */
    data object ReadFetched : BatteryCommand

    /**
     * REQ-M-46, REQ-G-22: write one piece of the data message to the data characteristic.
     *
     * @property bytes the octets of the piece
     */
    data class WriteDataPiece(
        val bytes: ByteArray,
    ) : BatteryCommand {
        override fun equals(other: Any?): Boolean = other is WriteDataPiece && bytes.contentEquals(other.bytes)

        override fun hashCode(): Int = bytes.contentHashCode()

        override fun toString(): String = "WriteDataPiece(${bytes.size} octets)"
    }

    /**
     * REQ-M-59: the last ACK on the ack characteristic.
     *
     * @property bytes the 16 octets
     */
    data class SendLastAck(
        val bytes: ByteArray,
    ) : BatteryCommand {
        override fun equals(other: Any?): Boolean = other is SendLastAck && bytes.contentEquals(other.bytes)

        override fun hashCode(): Int = bytes.contentHashCode()

        override fun toString(): String = "SendLastAck(${bytes.size} octets)"
    }

    /**
     * REQ-M-65: the ACK without a download (DEF-M-10) on the ack characteristic, in place of the
     * read, the fetched data and the last ACK.
     *
     * @property bytes the 28 octets `H(12) || tag(16)`
     */
    data class SendHeldAck(
        val bytes: ByteArray,
    ) : BatteryCommand {
        override fun equals(other: Any?): Boolean = other is SendHeldAck && bytes.contentEquals(other.bytes)

        override fun hashCode(): Int = bytes.contentHashCode()

        override fun toString(): String = "SendHeldAck(${bytes.size} octets)"
    }

    /**
     * REQ-S-9: start (or restart) a timer.
     *
     * @property timer the timer
     * @property durationMs the duration in milliseconds
     */
    data class StartTimer(
        val timer: BatteryTimer,
        val durationMs: Long,
    ) : BatteryCommand

    /**
     * REQ-S-9: cancel a timer.
     *
     * @property timer the timer
     */
    data class CancelTimer(
        val timer: BatteryTimer,
    ) : BatteryCommand

    /** REQ-G-7, REQ-S-7: close the connection. */
    data object Disconnect : BatteryCommand

    /**
     * REQ-S-10: report exactly one outcome to the caller of `submit`.
     *
     * @property outcome the outcome
     */
    data class ReportOutcome(
        val outcome: Outcome,
    ) : BatteryCommand

    /**
     * REQ-A-26: the fetch's report to the application's fetch handler.
     *
     * @property outcome `OK`, `NOT_READY`, `BAD_TAG`, `TIMEOUT` or `PROTOCOL`
     * @property messageNumber the message number the ACK carried
     * @property payload the fetched payload, or null
     */
    data class FetchReport(
        val outcome: Outcome,
        val messageNumber: Int,
        val payload: ByteArray?,
    ) : BatteryCommand {
        override fun equals(other: Any?): Boolean =
            other is FetchReport &&
                outcome == other.outcome &&
                messageNumber == other.messageNumber &&
                payload.contentEquals(other.payload)

        override fun hashCode(): Int = 31 * (31 * outcome.hashCode() + messageNumber) + (payload?.contentHashCode() ?: 0)
    }

    /**
     * REQ-A-22: the time and the position of an accepted broadcast.
     *
     * @property time seconds since 1970-01-01T00:00:00Z
     * @property latitudeE4 the E4 latitude
     * @property longitudeE4 the E4 longitude
     */
    data class BroadcastReport(
        val time: Int,
        val latitudeE4: Int,
        val longitudeE4: Int,
    ) : BatteryCommand
}

/**
 * The transport interface the battery session drives: the platform adapter carries out each
 * command (GATT client operations, timers) and reports the result as a [BatteryEvent] through
 * [BatterySession.onEvent]. A synchronous fake is used in the tests. The adapter MUST NOT call
 * the fetch or the broadcast handler itself: the session calls them and also emits
 * [BatteryCommand.FetchReport] and [BatteryCommand.BroadcastReport].
 */
fun interface Transport {
    /**
     * Carries out [command].
     *
     * @param command the command
     */
    fun execute(command: BatteryCommand)
}

/**
 * The static configuration of a battery session (REQ-A-1).
 *
 * @property ownId the battery device's own ID (DEF-3)
 * @property keys the registry lookup, the keys of the pair and the registry itself
 * @property params REQ-A-21: the parameters the application supplies; the protocol has no default
 * @property ble `gatt.md` §5.8: the BLE binding's parameters
 * @property platformPublicKey REQ-R-14: the platform's public key, or null when none is provisioned
 */
data class BatteryConfig(
    val ownId: UInt,
    val keys: SessionKeys,
    val params: NtlBatteryConfig,
    val ble: NtlBleConfig,
    val platformPublicKey: ByteArray? = null,
)

/**
 * The battery device's state machine, DEF-S-2 and REQ-S-4 … REQ-S-10 (spec §6.2), and the
 * `NtlBattery` API of §7.2 (REQ-A-2 … REQ-A-26).
 *
 * Pure state machine: no Android type, no I/O of its own. It is driven by [BatteryEvent]s and
 * emits [BatteryCommand]s. The battery device stores nothing of an exchange:
 * there is no store parameter.
 *
 * @param config the static configuration
 * @param transport the transport that carries out the commands
 * @param clock the time source
 * @param random the cryptographic random generator (REQ-C-12), for the nonce `B`
 */
class BatterySession(
    private val config: BatteryConfig,
    private val transport: Transport,
    private val clock: Clock,
    private val random: RandomSource = SecureRandomSource(),
) : NtlBattery {
    private val lock = java.lang.Object()
    private val verdictCounts: MutableMap<Verdict, Int> = LinkedHashMap()
    private val retryCounts: MutableMap<UInt, Int> = LinkedHashMap()
    private var ignoredAcks: Int = 0
    private var droppedRepeats: Int = 0
    private var fetchHandler: NtlFetchHandler? = null
    private var fetchDecision: NtlFetchDecision? = null
    private var broadcastHandler: NtlBroadcastHandler? = null

    /** The current state of DEF-S-2. */
    var state: BatteryState = BatteryState.LISTENING
        private set

    /** The BLE binding's state while the core is in `CANDIDATE`, or null. */
    var bleState: BleState? = null
        private set

    /** The outcome reported for the last submission, or null while none is reported. */
    val outcome: Outcome?
        get() = synchronized(lock) { lastOutcome }

    /** Whether a submission is pending (accepted and not yet reported). */
    val pending: Boolean
        get() = synchronized(lock) { pendingPayload != null }

    /** The candidate's link-layer address. */
    var candidateAddress: String? = null
        private set

    /** The candidate (the location block of the broadcast that started the exchange). */
    var candidate: LocationRecord? = null
        private set

    /** How many ACKs or other notifications were received outside `WAIT_ACK` (REQ-M-37). */
    val ignoredAckCount: Int
        get() = synchronized(lock) { ignoredAcks }

    /** How many messages REQ-S-12 dropped (a message the state does not expect). */
    val droppedRepeatCount: Int
        get() = synchronized(lock) { droppedRepeats }

    private var pendingPayload: ByteArray? = null
    private var lastOutcome: Outcome? = null
    private var peerId: UInt? = null
    private var dataNonce: ByteArray? = null
    private var dataChallenge: ByteArray? = null
    private var dataPieces: List<ByteArray> = emptyList()
    private var dataIndex: Int = 0
    private var mtuValue: Int = 23
    private var ackMessageNumber: Int = 0
    private var fetchedAssembly = FetchedDataAssembly()
    private var notReadyCount: Int = 0
    private var nextCooldownMs: Long = 0
    private var suppressRestart: Boolean = false

    override fun setFetchHandler(handler: NtlFetchHandler) {
        fetchHandler = handler
    }

    override fun setFetchDecision(decision: NtlFetchDecision) {
        fetchDecision = decision
    }

    override fun setBroadcastHandler(handler: NtlBroadcastHandler) {
        broadcastHandler = handler
    }

    /**
     * REQ-A-2: submits [payload] and waits for the outcome.
     *
     * @param payload the application payload, 0 to 65 535 octets (REQ-A-5)
     * @return the outcome
     */
    override fun submit(payload: ByteArray): Outcome {
        val immediate = beginSubmit(payload)
        if (immediate != null) {
            return immediate
        }
        synchronized(lock) {
            while (lastOutcome == null) {
                lock.wait()
            }
            return lastOutcome!!
        }
    }

    /**
     * REQ-A-6 awaitable variant of [submit]: accepts the payload and returns null at once, or the
     * immediate outcome (`BAD_STATE` if a submission is pending). A payload over 65 535 octets is
     * refused (REQ-A-5): it cannot be a payload of this protocol (the length field is 2 octets).
     *
     * @param payload the application payload
     * @return null if the submission is pending, otherwise the immediate outcome
     */
    fun beginSubmit(payload: ByteArray): Outcome? {
        require(payload.size <= Constants.MAX_PAYLOAD) {
            "payload is ${payload.size} octets; the largest payload is ${Constants.MAX_PAYLOAD} (REQ-A-5)"
        }
        synchronized(lock) {
            if (pendingPayload != null) {
                return Outcome.BAD_STATE
            }
            pendingPayload = payload.copyOf()
            lastOutcome = null
            return null
        }
    }

    /** REQ-A-6: cancels the pending submission. */
    override fun cancel() {
        val commands: List<BatteryCommand>
        synchronized(lock) {
            if (pendingPayload == null) {
                return
            }
            commands = dispatch(BatteryEvent.Cancel)
        }
        run(commands)
    }

    /**
     * Feeds one event to the state machine and returns the commands it emitted. Pure: no
     * transport is called and no command is executed.
     *
     * @param event the event
     * @return the emitted commands, in order
     */
    fun handle(event: BatteryEvent): List<BatteryCommand> = synchronized(lock) { dispatch(event) }

    /**
     * Feeds one event to the state machine and carries out the emitted commands through the
     * [Transport].
     *
     * @param event the event
     * @return the emitted commands, in order
     */
    fun onEvent(event: BatteryEvent): List<BatteryCommand> {
        val commands = handle(event)
        run(commands)
        return commands
    }

    /**
     * How many broadcasts with [verdict] have been counted (REQ-M-8).
     *
     * @param verdict the verdict
     * @return the count
     */
    fun verdictCount(verdict: Verdict): Int = synchronized(lock) { verdictCounts[verdict] ?: 0 }

    /**
     * The number of retries made for the wired device [deviceId] since its last outcome (REQ-S-6).
     *
     * @param deviceId the wired device ID
     * @return the count, 0 to `retryMax`
     */
    fun retryCount(deviceId: UInt): Int = synchronized(lock) { retryCounts[deviceId] ?: 0 }

    /** Carries out the platform commands; report commands complete the pending submission. */
    private fun run(commands: List<BatteryCommand>) {
        for (command in commands) {
            if (command is BatteryCommand.ReportOutcome) {
                continue
            }
            transport.execute(command)
        }
    }

    private fun dispatch(event: BatteryEvent): List<BatteryCommand> {
        val commands = ArrayList<BatteryCommand>()
        if (event is BatteryEvent.Cancel) {
            if (pendingPayload != null) {
                finish(Outcome.CANCELLED, commands)
            }
            return commands
        }
        if (event is BatteryEvent.RadioUnavailable) {
            if (pendingPayload != null) {
                finish(Outcome.RADIO, commands)
            }
            return commands
        }
        if (event is BatteryEvent.ReadResponse && (state == BatteryState.SENDING || state == BatteryState.WAIT_ACK)) {
            // REQ-S-12: a message of a kind the state does not expect is dropped and counted;
            // nothing is used, no command is emitted and no timer restarts (REQ-S-9).
            droppedRepeats += 1
            return commands
        }
        if (event is BatteryEvent.Notification && state != BatteryState.WAIT_ACK && state != BatteryState.SENDING) {
            // REQ-M-37: a notification received outside WAIT_ACK (an ACK out of the blue) is
            // ignored, counted, and changes no state.
            ignoredAcks += 1
            restartTimer(event, commands)
            return commands
        }
        if (event is BatteryEvent.Notification && state == BatteryState.SENDING) {
            handleAckOrRefusal(event.value, commands)
            return commands
        }
        val stateBefore = state
        when (state) {
            BatteryState.LISTENING -> handleListening(event, commands)
            BatteryState.CANDIDATE -> handleCandidate(event, commands)
            BatteryState.READ_NONCE -> handleReadNonce(event, commands)
            BatteryState.SENDING -> handleSending(event, commands)
            BatteryState.WAIT_ACK -> handleWaitAck(event, commands)
            BatteryState.READ_FETCH -> handleReadFetch(event, commands)
            BatteryState.END_EXCHANGE -> handleEndExchange(event, commands)
            BatteryState.COOLDOWN -> handleCooldown(event, commands)
            BatteryState.DONE -> Unit
        }
        if (state == stateBefore && !suppressRestart) {
            restartTimer(event, commands)
        }
        suppressRestart = false
        return commands
    }

    private fun handleListening(
        event: BatteryEvent,
        commands: MutableList<BatteryCommand>,
    ) {
        if (event !is BatteryEvent.Broadcast) {
            return
        }
        verdictCounts[event.verdict] = (verdictCounts[event.verdict] ?: 0) + 1
        if (event.verdict != Verdict.ACCEPT) {
            return
        }
        // REQ-A-22: every accepted broadcast is passed to the application, once, unchanged —
        // also one that starts no exchange (REQ-M-11).
        broadcastHandler?.onBroadcast(
            event.record.time.toInt(),
            event.record.latitude,
            event.record.longitude,
        )
        commands.add(
            BatteryCommand.BroadcastReport(
                event.record.time.toInt(),
                event.record.latitude,
                event.record.longitude,
            ),
        )
        if (pendingPayload == null) {
            return
        }
        val deviceId = event.record.deviceId
        candidate = event.record
        candidateAddress = event.address
        peerId = deviceId
        state = BatteryState.CANDIDATE
        bleState = BleState.CONNECTING
        commands.add(BatteryCommand.Disconnect)
        commands.add(BatteryCommand.Connect(deviceId, event.address))
        commands.add(BatteryCommand.StartTimer(BatteryTimer.CONNECT, config.ble.connectTimeoutMs))
    }

    private fun handleCandidate(
        event: BatteryEvent,
        commands: MutableList<BatteryCommand>,
    ) {
        when (bleState) {
            BleState.CONNECTING -> handleConnecting(event, commands)
            BleState.DISCOVERING -> handleDiscovering(event, commands)
            null -> Unit
        }
    }

    private fun handleConnecting(
        event: BatteryEvent,
        commands: MutableList<BatteryCommand>,
    ) {
        when (event) {
            BatteryEvent.Connected -> commands.add(BatteryCommand.ExchangeMtu(config.ble.preferredMtu))
            is BatteryEvent.MtuNegotiated -> {
                mtuValue = event.mtu
                if (event.mtu < Constants.MIN_MTU) {
                    // REQ-M-28: below 67 no read and no write; outcome PROTOCOL.
                    finish(Outcome.PROTOCOL, commands)
                } else {
                    cancelTimer(commands)
                    bleState = BleState.DISCOVERING
                    commands.add(BatteryCommand.DiscoverServices)
                    commands.add(BatteryCommand.Subscribe)
                    commands.add(BatteryCommand.StartTimer(BatteryTimer.DISCOVER, config.ble.discoverTimeoutMs))
                }
            }
            is BatteryEvent.TimerFired -> {
                if (event.timer == BatteryTimer.CONNECT) {
                    transportFailure(Outcome.TIMEOUT, commands)
                }
            }
            BatteryEvent.Disconnected -> transportFailure(Outcome.DISCONNECTED, commands)
            else -> Unit
        }
    }

    private fun handleDiscovering(
        event: BatteryEvent,
        commands: MutableList<BatteryCommand>,
    ) {
        when (event) {
            is BatteryEvent.ServicesDiscovered -> {
                if (!event.found) {
                    finish(Outcome.PROTOCOL, commands)
                } else {
                    cancelTimer(commands)
                    bleState = null
                    // REQ-G-18: ExchangeOpened(peer) with the connection; the core enters
                    // READ_NONCE and sends the read (message 2).
                    state = BatteryState.READ_NONCE
                    commands.add(BatteryCommand.ReadNonce)
                    commands.add(BatteryCommand.StartTimer(BatteryTimer.READ, config.params.readTimeoutMs))
                }
            }
            is BatteryEvent.TimerFired -> {
                if (event.timer == BatteryTimer.DISCOVER) {
                    transportFailure(Outcome.TIMEOUT, commands)
                }
            }
            BatteryEvent.Disconnected -> transportFailure(Outcome.DISCONNECTED, commands)
            else -> Unit
        }
    }

    private fun handleReadNonce(
        event: BatteryEvent,
        commands: MutableList<BatteryCommand>,
    ) {
        when (event) {
            is BatteryEvent.ReadResponse -> {
                val value = event.value
                if (value == null) {
                    // A read answered with an error where the nonce message was expected.
                    finish(Outcome.PROTOCOL, commands)
                    return
                }
                val deviceId = peerId
                val broadcastKey = deviceId?.let { config.keys.broadcastKeyOf(it) }
                if (deviceId == null || broadcastKey == null) {
                    finish(Outcome.UNKNOWN_DEVICE, commands)
                    return
                }
                when (val checked = NonceMessage.validate(value, deviceId, broadcastKey)) {
                    is Validation.Refused -> {
                        finish(checked.outcome, commands)
                        return
                    }
                    is Validation.Accepted -> {
                        val message = checked.message
                        val payload = pendingPayload
                        if (payload == null) {
                            finish(Outcome.PROTOCOL, commands)
                            return
                        }
                        val pair = config.keys.keysFor(deviceId)
                        if (pair == null) {
                            finish(Outcome.UNKNOWN_DEVICE, commands)
                            return
                        }
                        val b = random.randomValue(Constants.NONCE_LEN)
                        if (b == null) {
                            // REQ-N-15, REQ-C-12: no data message, outcome PROTOCOL.
                            finish(Outcome.PROTOCOL, commands)
                            return
                        }
                        val sealed =
                            Aead.sealData(
                                pair.kBW,
                                b,
                                config.ownId,
                                config.keys.registryVersion(),
                                deviceId,
                                message.challenge,
                                payload,
                            )
                        val encoded =
                            when (sealed) {
                                is Decoded.Ok -> sealed.value.encode()
                                is Decoded.Err -> null
                            }
                        if (encoded !is Decoded.Ok) {
                            finish(Outcome.PROTOCOL, commands)
                            return
                        }
                        dataNonce = b
                        dataChallenge = message.challenge.copyOf()
                        dataPieces = Pieces.cut(encoded.value, Constants.maxPiece(mtuValue))
                        dataIndex = 0
                        cancelTimer(commands)
                        state = BatteryState.SENDING
                        commands.add(BatteryCommand.WriteDataPiece(dataPieces[0]))
                        commands.add(BatteryCommand.StartTimer(BatteryTimer.WRITE, config.params.writeTimeoutMs))
                    }
                }
            }
            is BatteryEvent.TimerFired -> {
                if (event.timer == BatteryTimer.READ) {
                    transportFailure(Outcome.TIMEOUT, commands)
                }
            }
            BatteryEvent.Disconnected -> transportFailure(Outcome.DISCONNECTED, commands)
            else -> Unit
        }
    }

    private fun handleSending(
        event: BatteryEvent,
        commands: MutableList<BatteryCommand>,
    ) {
        when (event) {
            is BatteryEvent.WriteResult -> {
                if (event.ok) {
                    dataIndex += 1
                    cancelTimer(commands)
                    if (dataIndex < dataPieces.size) {
                        commands.add(BatteryCommand.WriteDataPiece(dataPieces[dataIndex]))
                        commands.add(BatteryCommand.StartTimer(BatteryTimer.WRITE, config.params.writeTimeoutMs))
                    } else {
                        state = BatteryState.WAIT_ACK
                        commands.add(BatteryCommand.StartTimer(BatteryTimer.ACK, config.params.ackTimeoutMs))
                    }
                } else {
                    // An ATT_ERROR_RSP to a write of a piece: the message was issued; PROTOCOL.
                    finish(Outcome.PROTOCOL, commands)
                }
            }
            BatteryEvent.WriteRefused -> {
                if (dataIndex == 0) {
                    // REQ-S-6: the first piece was not issued — no octet on the air; a retry is allowed.
                    transportFailure(Outcome.DISCONNECTED, commands)
                } else {
                    finish(Outcome.DISCONNECTED, commands)
                }
            }
            is BatteryEvent.TimerFired -> {
                if (event.timer == BatteryTimer.WRITE) {
                    // REQ-S-6: a piece was issued; a timeout is final: delivery unknown.
                    finish(Outcome.TIMEOUT, commands)
                }
            }
            BatteryEvent.Disconnected -> finish(Outcome.DISCONNECTED, commands)
            else -> Unit
        }
    }

    private fun handleWaitAck(
        event: BatteryEvent,
        commands: MutableList<BatteryCommand>,
    ) {
        when (event) {
            is BatteryEvent.Notification -> handleAckOrRefusal(event.value, commands)
            is BatteryEvent.TimerFired -> {
                if (event.timer == BatteryTimer.ACK) {
                    finish(Outcome.TIMEOUT, commands)
                }
            }
            BatteryEvent.Disconnected -> finish(Outcome.DISCONNECTED, commands)
            else -> Unit
        }
    }

    /** REQ-M-34, REQ-M-39: the 18-octet ACK or the 1-octet refusal byte in `WAIT_ACK`. */
    private fun handleAckOrRefusal(
        value: ByteArray,
        commands: MutableList<BatteryCommand>,
    ) {
        if (state == BatteryState.SENDING && value.size != AckMessage.LENGTH && value.size != Refusal.LENGTH) {
            // REQ-S-12: a message of a kind other than ACK or a refusal byte in SENDING is dropped
            // and counted; no timer restarts.
            droppedRepeats += 1
            return
        }
        when (value.size) {
            AckMessage.LENGTH -> {
                val deviceId = peerId
                val key = deviceId?.let { config.keys.keysFor(it)?.kWB }
                val nonce = dataNonce
                val challenge = dataChallenge
                val payload = pendingPayload
                if (deviceId == null || key == null || nonce == null || challenge == null || payload == null) {
                    finish(Outcome.PROTOCOL, commands)
                    return
                }
                val decoded = AckMessage.decode(value)
                val ack =
                    if (decoded is Decoded.Ok) {
                        decoded.value
                    } else {
                        finish(Outcome.PROTOCOL, commands)
                        return
                    }
                if (!Aead.verifyAck(key, nonce, deviceId, challenge, payload, ack)) {
                    finish(Outcome.BAD_TAG, commands)
                    return
                }
                ackMessageNumber = ack.messageNumber
                if (ack.messageNumber == 0) {
                    // REQ-A-25: an ACK with the number 0 — nothing to fetch: outcome OK, no read.
                    finish(Outcome.OK, commands)
                } else if (!wanted(ack.messageNumber)) {
                    // REQ-A-25, REQ-M-65: the application has received this payload already. No
                    // read; the ACK without a download (DEF-M-10) once; the outcome of the push
                    // stays OK whatever becomes of it.
                    sendHeldAck(ack.messageNumber, b = nonce, commands)
                    finish(Outcome.OK, commands)
                } else {
                    // REQ-S-4: outcome OK; send the read (message 6); start the read timer.
                    reportPushOk(commands)
                    state = BatteryState.READ_FETCH
                    fetchedAssembly = FetchedDataAssembly()
                    notReadyCount = 0
                    commands.add(BatteryCommand.ReadFetched)
                    commands.add(BatteryCommand.StartTimer(BatteryTimer.READ, config.params.readTimeoutMs))
                }
            }
            Refusal.LENGTH -> finish(Outcome.fromRefusalOctet(value[0].toInt() and 0xFF), commands)
            else -> finish(Outcome.PROTOCOL, commands)
        }
    }

    /**
     * REQ-A-25: whether the payload the ACK announces is fetched. A message number of `1` to
     * `65 534` is asked of the application with that number; `65 535` (a registry update) is
     * always fetched and the application is not asked. An application that sets no decision
     * wants every number. `false` means exactly "received already" (REQ-A-25).
     */
    private fun wanted(messageNumber: Int): Boolean {
        if (messageNumber == Constants.REGISTRY_UPDATE_MESSAGE_NUMBER) {
            return true
        }
        val decision = fetchDecision ?: return true
        return decision.wants(messageNumber)
    }

    /**
     * REQ-M-65, REQ-N-17: the ACK without a download (DEF-M-10) for [messageNumber], `K_BW` with
     * the `B` of the exchange ([b]) and a new random `H` drawn for this one message. Nothing is
     * sent when the generator fails or returns all zeros (REQ-C-12): the exchange ends all the
     * same and the outcome of the push stays `OK`.
     */
    private fun sendHeldAck(
        messageNumber: Int,
        b: ByteArray,
        commands: MutableList<BatteryCommand>,
    ) {
        val deviceId = peerId ?: return
        val key = config.keys.keysFor(deviceId)?.kBW ?: return
        val h = random.randomValue(HeldAck.NONCE_LENGTH) ?: return
        val held = HeldAck.seal(key, h, config.ownId, b, messageNumber)
        if (held is Decoded.Ok) {
            commands.add(BatteryCommand.SendHeldAck(held.value))
        }
    }

    private fun handleReadFetch(
        event: BatteryEvent,
        commands: MutableList<BatteryCommand>,
    ) {
        when (event) {
            is BatteryEvent.ReadResponse -> {
                val value = event.value
                if (value == null) {
                    endFetch(Outcome.PROTOCOL, null, commands)
                    return
                }
                when (val result = fetchedAssembly.append(value)) {
                    is AssemblyResult.NeedMore -> commands.add(BatteryCommand.ReadFetched)
                    is AssemblyResult.Overrun -> endFetch(Outcome.PROTOCOL, null, commands)
                    is AssemblyResult.Complete -> handleCompleteFetch(result.value, commands)
                }
            }
            is BatteryEvent.TimerFired -> {
                when (event.timer) {
                    BatteryTimer.READ -> endFetch(Outcome.TIMEOUT, null, commands)
                    BatteryTimer.NOT_READY -> {
                        cancelTimer(commands)
                        commands.add(BatteryCommand.ReadFetched)
                        commands.add(BatteryCommand.StartTimer(BatteryTimer.READ, config.params.readTimeoutMs))
                    }
                    else -> Unit
                }
            }
            BatteryEvent.Disconnected -> endFetch(Outcome.DISCONNECTED, null, commands)
            else -> Unit
        }
    }

    /** REQ-M-55, REQ-M-56: the fetched-data message is complete; check it once. */
    private fun handleCompleteFetch(
        fetched: FetchedData,
        commands: MutableList<BatteryCommand>,
    ) {
        fetchedAssembly = FetchedDataAssembly()
        val deviceId = peerId
        val key = deviceId?.let { config.keys.keysFor(it)?.kWB }
        val b = dataNonce
        if (deviceId == null || key == null || b == null) {
            endFetch(Outcome.PROTOCOL, null, commands)
            return
        }
        val opened = Aead.openFetched(key, fetched, deviceId, config.ownId, b, ackMessageNumber)
        if (opened !is Decoded.Ok) {
            // REQ-M-55: tag fails — BAD_TAG, nothing delivered, no last ACK.
            endFetch(Outcome.BAD_TAG, null, commands)
            return
        }
        if (fetched.notReady) {
            // REQ-M-54, REQ-M-56: "not ready"; read again while the application allows it.
            notReadyCount += 1
            if (notReadyCount <= config.params.notReadyMax) {
                cancelTimer(commands)
                suppressRestart = true
                commands.add(BatteryCommand.StartTimer(BatteryTimer.NOT_READY, config.params.notReadyWaitMs))
            } else {
                endFetch(Outcome.NOT_READY, null, commands)
            }
            return
        }
        val payload = opened.value
        if (ackMessageNumber == Constants.REGISTRY_UPDATE_MESSAGE_NUMBER) {
            // REQ-M-64, REQ-R-17: a registry update; not delivered to the application.
            val list = SignedChange.parseList(payload)
            if (list is Decoded.Ok) {
                RegistryUpdates.apply(config.keys.registry(), list.value, config.platformPublicKey, config.keys)
            }
        } else {
            deliverFetch(Outcome.OK, payload, commands)
        }
        val lastAckKey = config.keys.keysFor(deviceId)?.kBW
        val lastAck = lastAckKey?.let { LastAck.seal(it, fetched.nonce, config.ownId, b, payload) }
        if (lastAck is Decoded.Ok) {
            commands.add(BatteryCommand.SendLastAck(lastAck.value))
        }
        state = BatteryState.END_EXCHANGE
        cancelTimer(commands)
        commands.add(BatteryCommand.Disconnect)
    }

    private fun handleEndExchange(
        event: BatteryEvent,
        commands: MutableList<BatteryCommand>,
    ) {
        if (event !is BatteryEvent.Closed) {
            return
        }
        state = BatteryState.COOLDOWN
        commands.add(BatteryCommand.StartTimer(BatteryTimer.COOLDOWN, nextCooldownMs))
    }

    private fun handleCooldown(
        event: BatteryEvent,
        commands: MutableList<BatteryCommand>,
    ) {
        if (event is BatteryEvent.TimerFired && event.timer == BatteryTimer.COOLDOWN) {
            state = BatteryState.LISTENING
            bleState = null
            nextCooldownMs = config.params.cooldownMs
        }
    }

    /**
     * REQ-S-6: a transport outcome before the data message was issued: retry when
     * `retry[d] < retryMax` (the payload stays pending, the device waits `backoffMs[retry[d] − 1]`),
     * otherwise report the outcome and go to `COOLDOWN`.
     */
    private fun transportFailure(
        outcome: Outcome,
        commands: MutableList<BatteryCommand>,
    ) {
        val deviceId = peerId
        val retries = deviceId?.let { retryCounts[it] } ?: 0
        if (deviceId != null && retries < config.params.retryMax) {
            retryCounts[deviceId] = retries + 1
            cancelTimer(commands)
            nextCooldownMs = config.params.backoffMs[retries]
            state = BatteryState.END_EXCHANGE
            commands.add(BatteryCommand.Disconnect)
        } else {
            finish(outcome, commands)
        }
    }

    /** Reports [outcome] and enters END_EXCHANGE (REQ-S-4, REQ-S-7). */
    private fun finish(
        outcome: Outcome,
        commands: MutableList<BatteryCommand>,
    ) {
        cancelTimer(commands)
        peerId?.let { retryCounts[it] = 0 }
        lastOutcome = outcome
        pendingPayload = null
        nextCooldownMs = config.params.cooldownMs
        commands.add(BatteryCommand.ReportOutcome(outcome))
        state = BatteryState.END_EXCHANGE
        commands.add(BatteryCommand.Disconnect)
        lock.notifyAll()
    }

    /** REQ-S-4: an ACK verified with a message number other than 0 — report `OK` and go on to the fetch. */
    private fun reportPushOk(commands: MutableList<BatteryCommand>) {
        peerId?.let { retryCounts[it] = 0 }
        lastOutcome = Outcome.OK
        pendingPayload = null
        commands.add(BatteryCommand.ReportOutcome(Outcome.OK))
        lock.notifyAll()
    }

    /** REQ-A-26: the fetch's report to the application. */
    private fun deliverFetch(
        outcome: Outcome,
        payload: ByteArray?,
        commands: MutableList<BatteryCommand>,
    ) {
        fetchHandler?.onFetch(outcome, ackMessageNumber, payload)
        commands.add(BatteryCommand.FetchReport(outcome, ackMessageNumber, payload))
    }

    /** Ends the fetch with [outcome] (the push outcome is unchanged), reports it, disconnects. */
    private fun endFetch(
        outcome: Outcome,
        payload: ByteArray?,
        commands: MutableList<BatteryCommand>,
    ) {
        deliverFetch(outcome, payload, commands)
        cancelTimer(commands)
        nextCooldownMs = config.params.cooldownMs
        state = BatteryState.END_EXCHANGE
        commands.add(BatteryCommand.Disconnect)
    }

    /** REQ-S-9: cancels the timer of the state being left. */
    private fun cancelTimer(commands: MutableList<BatteryCommand>) {
        val timer = timerOf(state, bleState) ?: return
        commands.add(BatteryCommand.CancelTimer(timer))
    }

    /** The timer that runs in [batteryState], or null in a state without one. */
    private fun timerOf(
        batteryState: BatteryState,
        ble: BleState?,
    ): BatteryTimer? =
        when (batteryState) {
            BatteryState.CANDIDATE -> if (ble == BleState.DISCOVERING) BatteryTimer.DISCOVER else BatteryTimer.CONNECT
            BatteryState.READ_NONCE, BatteryState.READ_FETCH -> BatteryTimer.READ
            BatteryState.SENDING -> BatteryTimer.WRITE
            BatteryState.WAIT_ACK -> BatteryTimer.ACK
            BatteryState.COOLDOWN -> BatteryTimer.COOLDOWN
            else -> null
        }

    /** The duration of [timer]: the value the application supplies (REQ-A-21, REQ-S-9). */
    private fun timerDurationMs(timer: BatteryTimer): Long? =
        when (timer) {
            BatteryTimer.CONNECT -> config.ble.connectTimeoutMs
            BatteryTimer.DISCOVER -> config.ble.discoverTimeoutMs
            BatteryTimer.READ -> config.params.readTimeoutMs
            BatteryTimer.WRITE -> config.params.writeTimeoutMs
            BatteryTimer.ACK -> config.params.ackTimeoutMs
            BatteryTimer.NOT_READY -> config.params.notReadyWaitMs
            BatteryTimer.COOLDOWN -> null
        }

    /** Whether [event] is an ATT response or a notification received from the wired device. */
    private fun isAttResponse(event: BatteryEvent): Boolean =
        when (event) {
            is BatteryEvent.MtuNegotiated,
            is BatteryEvent.WriteResult,
            is BatteryEvent.ReadResponse,
            is BatteryEvent.Notification,
            BatteryEvent.AttResponse,
            -> true
            else -> false
        }

    /**
     * REQ-S-9: restarts the timer of the current state on every ATT response or notification
     * received in it, when the event does not leave the state.
     */
    private fun restartTimer(
        event: BatteryEvent,
        commands: MutableList<BatteryCommand>,
    ) {
        if (!isAttResponse(event)) {
            return
        }
        val timer = timerOf(state, bleState) ?: return
        val duration = timerDurationMs(timer) ?: return
        commands.add(BatteryCommand.StartTimer(timer, duration))
    }
}
