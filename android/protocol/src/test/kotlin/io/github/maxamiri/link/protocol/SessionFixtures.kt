// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

/**
 * A random source for the tests: the values it is given, in order, then a deterministic value
 * that is never all zero. [fail] makes every draw fail; a value of another length is a failure
 * (a partly filled value is never handed out, REQ-C-12).
 *
 * @param values the values to hand out first, in order
 */
internal class FakeRandom(
    private val values: List<ByteArray> = emptyList(),
) : RandomSource {
    private var index = 0

    /** When true, every draw fails. */
    var fail: Boolean = false

    /** The number of successful draws. */
    var draws: Int = 0
        private set

    override fun fill(out: ByteArray): Boolean {
        if (fail) {
            return false
        }
        if (index < values.size) {
            val value = values[index]
            index += 1
            if (value.size != out.size) {
                return false
            }
            System.arraycopy(value, 0, out, 0, out.size)
        } else {
            index += 1
            val draw = index
            for (position in out.indices) {
                val shift = 8 * (out.size - 1 - position)
                out[position] = if (shift < 32) ((draw shr shift) and 0xFF).toByte() else 0
            }
        }
        draws += 1
        return true
    }

    companion object {
        /** A source of the given values. */
        fun of(vararg values: ByteArray): FakeRandom = FakeRandom(values.toList())
    }
}

/** A transport that records the commands the battery session emits. */
internal class RecordingTransport : Transport {
    /** The commands, in order. */
    val commands: MutableList<BatteryCommand> = ArrayList()

    /** The commands of the last event only. */
    val last: List<BatteryCommand>
        get() = commands.takeLast(lastCount)

    private var lastCount: Int = 0

    override fun execute(command: BatteryCommand) {
        commands.add(command)
        lastCount += 1
    }

    /** Forgets the recorded commands. */
    fun clear() {
        commands.clear()
        lastCount = 0
    }

    /** Marks the start of one event's commands. */
    fun mark() {
        lastCount = 0
    }

    /** The outcome reported by the last [BatteryCommand.ReportOutcome], or null. */
    fun reportedOutcome(): Outcome? = commands.filterIsInstance<BatteryCommand.ReportOutcome>().lastOrNull()?.outcome

    /** The fetch reports emitted. */
    fun fetchReports(): List<BatteryCommand.FetchReport> = commands.filterIsInstance<BatteryCommand.FetchReport>()

    /** The broadcast reports emitted. */
    fun broadcastReports(): List<BatteryCommand.BroadcastReport> = commands.filterIsInstance<BatteryCommand.BroadcastReport>()

    /** The pieces written. */
    fun writtenPieces(): List<BatteryCommand.WriteDataPiece> = commands.filterIsInstance<BatteryCommand.WriteDataPiece>()

    /** Whether a command of the type [T] was emitted. */
    inline fun <reified T : BatteryCommand> has(): Boolean = commands.any { it is T }
}

/** A clock the tests advance by hand. */
internal class FakeClock(
    private var now: Long = 0,
) : Clock {
    override fun nowMs(): Long = now

    /** Sets the time. */
    fun set(value: Long) {
        now = value
    }
}

/**
 * The demo registry of `conformance.md` §3 with the keys of the vectors: the wired device 101
 * (the demo service UUID, `broadcastKey` = `K_bc`) and the battery device 202, at [version].
 *
 * @param version the registry version, 5 by default
 * @return the registry
 */
internal fun demoRegistry(version: Int = 5): RegistryV2 =
    RegistryV2(
        version,
        listOf(
            RegistryEntry(
                101u,
                Role.WIRED,
                Vectors.wiredPublicKey,
                hex("00112233445566778899aabbccddeeff"),
                Vectors.kBc,
            ),
            RegistryEntry(202u, Role.BATTERY, Vectors.batteryPublicKey, ByteArray(16)),
        ),
    )

/** A [SessionKeys] over a registry the test can replace, with the key agreement of the demo keys. */
internal class DemoKeys(
    version: Int = 5,
    private val ownPrivate: ByteArray = Vectors.wiredPrivate,
) : SessionKeys {
    private var current: RegistryV2 = demoRegistry(version)

    /** When true, [replace] fails (REQ-R-18: a store that cannot write). */
    var commitFails: Boolean = false

    /** How many commits were made. */
    var commits: Int = 0
        private set

    override fun registry(): RegistryV2 = current

    override fun replace(registry: RegistryV2): Boolean {
        if (commitFails) {
            return false
        }
        current = registry
        commits += 1
        return true
    }

    override fun roleOf(deviceId: UInt): Role? = current.entries.firstOrNull { it.deviceId == deviceId }?.role

    override fun keysFor(deviceId: UInt): DirectionalKeys? {
        val entry = current.entries.firstOrNull { it.deviceId == deviceId } ?: return null
        val peer = KeyDerivation.publicKeyFromCompressed(entry.publicKey)
        if (peer !is Decoded.Ok) {
            return null
        }
        val z = KeyDerivation.agree(privateKeyOf(ownPrivate), peer.value)
        if (z !is Decoded.Ok) {
            return null
        }
        val keys = KeyDerivation.directionalKeys(z.value)
        return if (keys is Decoded.Ok) keys.value else null
    }

    override fun broadcastKeyOf(deviceId: UInt): ByteArray? = current.lookup(deviceId, Role.WIRED)?.broadcastKey
}

/** A wired session with the demo keys and test parameters. */
internal class WiredFixture(
    val keys: DemoKeys = DemoKeys(),
    val random: FakeRandom = FakeRandom(),
    val position: PositionInput = PositionInput().also { it.setPosition(Vectors.latitudeE4, Vectors.longitudeE4) },
    val config: NtlWiredConfig =
        NtlWiredConfig(
            broadcastPeriodMs = 1000,
            broadcastRestartAfterExchangeMs = 2000,
        ),
    val platformKey: ByteArray? = Vectors.platformPublicKey,
) {
    val clock = FakeClock()
    val session: WiredSession =
        WiredSession(
            ownId = Vectors.wiredId,
            keys = keys,
            clock = clock,
            timeSource = EpochClock { Vectors.time.toULong() },
            position = position,
            params = config,
            random = random,
            platformPublicKey = platformKey,
        ).also { it.setMtu(247) }
}

/** The battery controller: the session and its recording transport. */
internal class BatteryFixture(
    val random: FakeRandom = FakeRandom(),
    val keys: DemoKeys = DemoKeys(ownPrivate = Vectors.batteryPrivate),
    val config: NtlBatteryConfig = testBatteryConfig(),
    val ble: NtlBleConfig = NtlBleConfig(10_000, 10_000, 247),
    val platformKey: ByteArray? = Vectors.platformPublicKey,
) {
    val clock = FakeClock()
    val transport = RecordingTransport()

    /** The nonce message the wired device answers the read with (set by the test). */
    var nonceMessage: ByteArray = nonceMessageOfV1()

    val session: BatterySession =
        BatterySession(
            config = BatteryConfig(Vectors.batteryId, keys, config, ble, platformKey),
            transport = transport,
            clock = clock,
            random = random,
        )
}

/** The parameters of REQ-A-21 the tests supply. */
internal fun testBatteryConfig(
    readTimeoutMs: Long = 5000,
    writeTimeoutMs: Long = 5000,
    ackTimeoutMs: Long = 5000,
    cooldownMs: Long = 8000,
    retryMax: Int = 2,
    backoffMs: LongArray = longArrayOf(2000, 4000),
    notReadyMax: Int = 2,
    notReadyWaitMs: Long = 2000,
): NtlBatteryConfig =
    NtlBatteryConfig(
        scanWindowMs = 1000,
        scanPeriodMs = 10000,
        readTimeoutMs = readTimeoutMs,
        writeTimeoutMs = writeTimeoutMs,
        ackTimeoutMs = ackTimeoutMs,
        cooldownMs = cooldownMs,
        retryMax = retryMax,
        backoffMs = backoffMs,
        notReadyMax = notReadyMax,
        notReadyWaitMs = notReadyWaitMs,
    )

/** The broadcast of the vectors (V2 `broadcast`), verdict ACCEPT, from [address]. */
internal fun acceptedBroadcast(
    address: String = "AA:BB:CC:DD:EE:FF",
    record: LocationRecord =
        LocationRecord(Vectors.wiredId, Vectors.time, Vectors.latitudeE4, Vectors.longitudeE4),
): BatteryEvent.Broadcast = BatteryEvent.Broadcast(record, Verdict.ACCEPT, address, -50)

/** The 21-octet nonce message of the vectors (V1/V2), with the demo `W`. */
internal fun nonceMessageOfV1(): ByteArray = Vectors.vector("V1").nonceMessage

/** The `W` of the vectors. */
internal fun challengeOfV1(): ByteArray = Vectors.vector("V1").w

/** The `B` of V1. */
internal fun nonceBOfV1(): ByteArray = Vectors.vector("V1").b
