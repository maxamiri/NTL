// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import io.github.maxamiri.link.common.NtlLog
import io.github.maxamiri.link.protocol.Advert
import io.github.maxamiri.link.protocol.Decoded
import io.github.maxamiri.link.protocol.LocationRecord

/**
 * REQ-M-2, REQ-G-16: the legacy advertising data of the wired device, 31 octets exactly — the
 * Flags AD `02 01 06` (general discoverable, BR/EDR not supported) followed by one Manufacturer
 * Specific Data AD structure, `1B FF FF FF` (length `1B`, type `0xFF`, company identifier
 * `0xFFFF` little-endian) and the 24-octet payload of the protocol core. No name, no service UUID
 * list, no TX power, no scan response (REQ-G-16); the 31 octets are the legacy limit (Core v5.4
 * Vol 3 Part C §11, the same octets the Nordic reference builds in `ntl_ad_encode`).
 *
 * The payload itself is the core's encoder ([Advert.encodeWithKey]: the 16-octet record and its
 * `MAC8`) and the manufacturer AD structure is the core's [Advert.adStructure] (REQ-A-17): this object only adds the Flags AD in front of it, and the unit test
 * compares the 31 octets with the bytes of `core/ntl/ntl_ble_adv.c`.
 */
object AdvertAd {
    /** The length of the 31-octet legacy advertising data of REQ-M-2. */
    const val LENGTH: Int = 31

    /** REQ-M-2: the company identifier of the NTL broadcast, `0xFFFF`. */
    const val COMPANY_ID: Int = 0xFFFF

    /** The Flags AD: length 2, type `0x01`, flags `0x06` (general discoverable, BR/EDR not supported). */
    val FLAGS: ByteArray = byteArrayOf(0x02, 0x01, 0x06)

    /** The header of the manufacturer AD: length `0x1B`, type `0xFF`, company `0xFFFF`. */
    val MANUFACTURER_HEADER: ByteArray = byteArrayOf(0x1B, 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte())

    /** The offset of the 24-octet payload in the 31 octets. */
    const val PAYLOAD_OFFSET: Int = 7

    /**
     * The 31 octets handed to the controller, built from the core's 24-octet [payload]: the Flags
     * AD and the 28-octet manufacturer AD structure of [Advert.adStructure] (REQ-M-2).
     *
     * @param payload the 24-octet broadcast payload of [Advert.encodeWithKey]
     * @return the 31 octets of REQ-M-2
     */
    fun build(payload: ByteArray): ByteArray {
        require(payload.size == Advert.LENGTH) { "the broadcast payload is ${Advert.LENGTH} octets, not ${payload.size}" }
        val structure =
            when (val encoded = Advert.adStructure(payload)) {
                is Decoded.Ok -> encoded.value
                is Decoded.Err -> error("the broadcast payload is ${payload.size} octets, not ${Advert.LENGTH}")
            }
        return FLAGS + structure
    }

    /**
     * The payload of 31 octets of advertising data.
     *
     * @param ad the 31 octets
     * @return the 24-octet payload
     */
    fun payloadOf(ad: ByteArray): ByteArray {
        require(ad.size == LENGTH) { "the advertising data is $LENGTH octets, not ${ad.size}" }
        return ad.copyOfRange(PAYLOAD_OFFSET, LENGTH)
    }
}

/**
 * The content of one advertisement: the record from the position and the clock, the 24-octet
 * payload of the core's encoder and the age of the position fix.
 *
 * @property record the record that was encoded (DEF-M-1)
 * @property payload the 24-octet payload (REQ-M-3)
 * @property fixAgeMs the age of the fix that supplied the position, in milliseconds, or
 *     [WiredPosition.NO_FIX_TIME] when the app has no fix time — a diagnostic of the app's own
 *     location source only; the protocol judges no age (REQ-A-20)
 */
class AdvertContent(
    val record: LocationRecord,
    val payload: ByteArray,
    val fixAgeMs: Long,
)

/** The source of the advertisement of one epoch second (the position and the core's encoder). */
fun interface AdvertSource {
    /**
     * @param epochSeconds the epoch second the advertisement is built for (DEF-4)
     * @return the content, or null when no advertisement can be built
     */
    fun content(epochSeconds: ULong): AdvertContent?
}

/** The advertising calls of the platform: `NtlAdvertiser` on the phone, a fake in the tests. */
interface AdvertPlatform {
    /**
     * Start advertising the 24-octet [payload] (the platform wraps it in its own AD elements and
     * reports the start through `onStarted` / `onFailed`).
     *
     * @param payload the 24-octet payload
     * @return false when the platform refused the call at once (no advertiser, a revoked permission)
     */
    fun start(payload: ByteArray): Boolean

    /**
     * Replace the data of the running advertisement (REQ-K-2: no stop and restart per position fix).
     *
     * @param payload the 24-octet payload
     * @return false when the platform refused the update
     */
    fun update(payload: ByteArray): Boolean

    /** Stop advertising. */
    fun stop()
}

/**
 * REQ-K-2: the advertising scheduler of the wired device as a state machine.
 *
 * * The payload is rebuilt **once per second**, at the second boundary of the epoch (DEF-4,
 *   `doc/implementing.md` §2.1b), and only the data changes: the advertisement is never stopped and
 *   restarted for a position fix (REQ-K-2).
 * * While a session is open the device does not advertise (REQ-G-7): the core's `StopAdvertising`
 *   stops the set at the connection and `StartAdvertisingAfter` restarts it the delay the
 *   application supplies after the disconnect (REQ-A-21, [WiredConfig]).
 * * A failed start is retried after the delays the core asks for (`RetryAdvertisingAfter`, the
 *   implementation note of `doc/implementing.md` §2.1b); a retry is not issued before its due time by
 *   the tick.
 * * REQ-A-20, REQ-M-6: before the application has supplied a position the source gives no content
 *   ([WiredPosition.content] is null) and the scheduler starts and updates nothing.
 *
 * Pure: the time is [nowMs], the delayed tasks a [Scheduler], the platform two calls
 * ([AdvertPlatform]) and the payload the core's encoder ([AdvertSource]). [NtlAdvertiser] passes
 * the Android ones; `AdvertSchedulerTest` passes a virtual clock and a fake platform.
 *
 * @param platform the advertising platform
 * @param scheduler the delayed tasks, keyed by tag ([TAG_TICK], [TAG_START], [TAG_RETRY])
 * @param nowMs the wall clock in milliseconds (the epoch of DEF-4)
 * @param source the position and the core's encoder
 * @param log the `NTL` log
 * @param onResult the result of a start attempt for the core: true (started), false (failed)
 */
class AdvertScheduler(
    private val platform: AdvertPlatform,
    private val scheduler: Scheduler,
    private val nowMs: () -> Long,
    private val source: AdvertSource,
    private val log: (String) -> Unit,
    private val onResult: (Boolean) -> Unit,
) {
    /** The delayed tasks of [AdvertScheduler]; a task posted under a [tag] replaces the pending one. */
    interface Scheduler {
        /**
         * Runs [action] after [delayMs], replacing any task already pending under [tag].
         *
         * @param tag the task name
         * @param delayMs the delay in milliseconds
         * @param action the work
         */
        fun post(
            tag: String,
            delayMs: Long,
            action: () -> Unit,
        )

        /**
         * Drops the pending task of [tag], if any.
         *
         * @param tag the task name
         */
        fun cancel(tag: String)
    }

    private var enabled: Boolean = false
    private var advertising: Boolean = false
    private var startPending: Boolean = false
    private var lastPayload: ByteArray? = null
    private var nextStartAtMs: Long = 0L

    /** Whether the scheduler wants to advertise (not stopped by a session). */
    fun isEnabled(): Boolean = enabled

    /** Whether the platform reported the advertising set started. */
    fun isAdvertising(): Boolean = advertising

    /** How many times the payload was handed to the platform (a start or an update); diagnostics. */
    var handed: Int = 0
        private set

    /** Starts advertising at once and then rebuilds the payload at each second boundary. */
    fun start() {
        enabled = true
        nextStartAtMs = 0L
        scheduler.cancel(TAG_START)
        scheduler.cancel(TAG_RETRY)
        attemptStart()
        scheduleTick()
    }

    /**
     * REQ-K-2: the payload changed or a session is over — rebuild now (used by [startAfter]).
     *
     * @param delayMs the delay before advertising starts again (the `StartAdvertisingAfter` of the
     *     core: the application's `advRestartAfterDisconnectMs`, REQ-A-21)
     */
    fun startAfter(delayMs: Long) {
        enabled = true
        nextStartAtMs = nowMs() + delayMs
        scheduler.cancel(TAG_RETRY)
        scheduler.post(TAG_START, delayMs) {
            nextStartAtMs = 0L
            attemptStart()
            scheduleTick()
        }
    }

    /**
     * doc/implementing.md §2.1b: retry a failed start after [delayMs] (the `RetryAdvertisingAfter` of the core).
     *
     * @param delayMs the delay in milliseconds
     */
    fun retryAfter(delayMs: Long) {
        if (!enabled) {
            return
        }
        nextStartAtMs = nowMs() + delayMs
        scheduler.post(TAG_RETRY, delayMs) {
            if (enabled) {
                attemptStart()
            }
        }
    }

    /** REQ-G-7: a session is open — stop advertising and the tick with it. */
    fun stop() {
        enabled = false
        scheduler.cancel(TAG_TICK)
        scheduler.cancel(TAG_START)
        scheduler.cancel(TAG_RETRY)
        val wasStarting = startPending
        startPending = false
        lastPayload = null
        if (advertising || wasStarting) {
            platform.stop()
            advertising = false
            log(NtlLog.note("advertising stopped"))
        }
    }

    /** `AdvertisingSetCallback.onAdvertisingSetStarted` with status 0. */
    fun onStarted() {
        startPending = false
        advertising = true
        log(NtlLog.note("advertising started"))
        onResult(true)
    }

    /**
     * `AdvertisingSetCallback.onAdvertisingSetStarted` with a failure status.
     *
     * @param status the platform status code
     */
    fun onFailed(status: Int) {
        startPending = false
        advertising = false
        lastPayload = null
        nextStartAtMs = Long.MAX_VALUE
        log(NtlLog.note("advertising failed status=$status"))
        onResult(false)
    }

    private fun scheduleTick() {
        if (!enabled) {
            return
        }
        // doc/implementing.md §2.1b: the payload is rebuilt at each second boundary of the epoch.
        val delay = MILLIS_PER_SECOND - (nowMs() % MILLIS_PER_SECOND)
        scheduler.post(TAG_TICK, delay) { onTick() }
    }

    private fun onTick() {
        if (!enabled) {
            return
        }
        val epoch = (nowMs() / MILLIS_PER_SECOND).toULong()
        val content = source.content(epoch)
        if (content != null) {
            if (advertising) {
                update(content)
            } else if (!startPending && nowMs() >= nextStartAtMs) {
                attemptStart()
            }
        }
        scheduleTick()
    }

    private fun update(content: AdvertContent) {
        val previous = lastPayload
        if (previous != null && previous.contentEquals(content.payload)) {
            return
        }
        if (!platform.update(content.payload)) {
            log(NtlLog.note("advertising update refused"))
            return
        }
        lastPayload = content.payload.copyOf()
        handed += 1
        log(advertLine(content))
    }

    private fun attemptStart() {
        if (advertising || startPending) {
            return
        }
        val epoch = (nowMs() / MILLIS_PER_SECOND).toULong()
        val content = source.content(epoch) ?: return
        startPending = true
        if (!platform.start(content.payload)) {
            startPending = false
            nextStartAtMs = Long.MAX_VALUE
            log(NtlLog.note("advertising start refused by the platform"))
            onResult(false)
            return
        }
        lastPayload = content.payload.copyOf()
        handed += 1
        log(advertLine(content))
    }

    private fun advertLine(content: AdvertContent): String =
        NtlLog.advert(
            epoch = content.record.time.toULong(),
            latitudeE4 = content.record.latitude,
            longitudeE4 = content.record.longitude,
            fixAgeMs = content.fixAgeMs,
            octets = AdvertAd.LENGTH,
            changed = true,
        )

    companion object {
        /** The tag of the 1 Hz rebuild. */
        const val TAG_TICK = "adv-tick"

        /** The tag of the restart after a disconnect (`StartAdvertisingAfter`). */
        const val TAG_START = "adv-start"

        /** The tag of a retry of a failed start (`RetryAdvertisingAfter`). */
        const val TAG_RETRY = "adv-retry"

        private const val MILLIS_PER_SECOND = 1000L
    }
}
