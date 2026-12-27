// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import io.github.maxamiri.link.protocol.Advert
import io.github.maxamiri.link.protocol.Coordinates
import io.github.maxamiri.link.protocol.Decoded
import io.github.maxamiri.link.protocol.PositionInput

/**
 * REQ-A-20 (`doc/implementing.md` §2.1): the position the wired device's
 * application supplies, and the 24-octet advertisement the core builds from it.
 *
 * The position and the time are **inputs**: the protocol does not choose or compute
 * either value, sets no rule on their age and has no fallback position (REQ-A-20). The core's
 * [PositionInput] holds the E4 coordinates last supplied (`setPosition(latitudeE4, longitudeE4)`,
 * the `NtlWired.setPosition` of `api.md` §7.4) and builds the record at the epoch its time source
 * gives. This class adds what the app owns and the core does not:
 *
 * * the conversion of a location fix in degrees to the E4 encoding of DEF-5 ([Coordinates.toE4],
 *   round to nearest, halves away from zero) — [onFix], the call of the app's location source
 *   ([PositionSource]);
 * * the age of that fix (`fix_age_ms` of the `NTL` log line): a diagnostic of the app's own
 *   location source only, never a rule — the protocol judges no age (REQ-A-20);
 * * the 24-octet payload of [Advert.encodeWithKey] (REQ-A-17 `encodeAdvert`).
 *
 * **No advertisement before the first position.** While the application has supplied no position
 * [content] returns null, so [AdvertScheduler] starts nothing and updates nothing (REQ-A-20,
 * REQ-M-6, REQ-K-2). There is no demo position and no placeholder for an unknown position.
 *
 * Pure: the time is [nowMs] (the wall clock of the device, in milliseconds). [PositionSource] feeds
 * the fixes from Android's `LocationManager`; how often it does is an app setting
 * ([WiredConfig.positionUpdateIntervalMs]), not a protocol rule.
 *
 * @param ownId the wired device's own device ID
 * @param broadcastKey `K_bc` of the own registry entry (REQ-M-1)
 * @param nowMs the wall clock in milliseconds since 1970-01-01T00:00:00Z (the wall clock of the
 *     device; the epoch itself is the core's [PositionInput] argument)
 */
class WiredPosition(
    private val ownId: UInt,
    private val broadcastKey: ByteArray,
    private val nowMs: () -> Long,
) : AdvertSource {
    private val input = PositionInput()
    private var fixAtMs: Long? = null

    /** Whether the application has supplied a position: no advertisement is built before it has. */
    val hasPosition: Boolean
        get() = input.hasPosition

    /**
     * REQ-A-20, `NtlWired.setPosition`: the position the next advertisement carries, in the E4
     * encoding of DEF-5 (the core's [PositionInput.setPosition]).
     *
     * A value outside the ranges of DEF-5 (latitude −900 000…900 000, longitude −1 800 000…
     * 1 800 000) is refused: the call has no effect and the previous position stays.
     *
     * @param latitudeE4 the latitude, E4
     * @param longitudeE4 the longitude, E4
     * @return true when the position is taken
     */
    fun setPosition(
        latitudeE4: Int,
        longitudeE4: Int,
    ): Boolean = input.setPosition(latitudeE4, longitudeE4)

    /**
     * A location fix in degrees, from the app's location source ([PositionSource]): the
     * coordinates are rounded to E4 by the core's rule ([Coordinates.toE4], halves away from zero)
     * and handed to [setPosition]; the fix time is kept for the `fix_age_ms` of the log line only
     * (REQ-A-20: no age rule, no age check).
     *
     * @param latitude the latitude in degrees
     * @param longitude the longitude in degrees
     * @param timeMs the time of the fix, wall clock milliseconds
     * @return true when the fix was taken
     */
    fun onFix(
        latitude: Double,
        longitude: Double,
        timeMs: Long,
    ): Boolean {
        if (!latitude.isFinite() || !longitude.isFinite()) {
            return false
        }
        if (!input.setPosition(Coordinates.toE4(latitude), Coordinates.toE4(longitude))) {
            return false
        }
        fixAtMs = timeMs
        return true
    }

    /**
     * The record and the payload of the advertisement of [epochSeconds], or null while no position
     * has been supplied (REQ-M-6, REQ-A-20: no advertisement before the first position).
     *
     * @param epochSeconds the epoch second the advertisement is built for (DEF-4; REQ-K-4: the
     *     core never lets it go backwards)
     * @return the content, or null
     */
    override fun content(epochSeconds: ULong): AdvertContent? {
        val record = input.record(ownId, epochSeconds) ?: return null
        val payload =
            when (val encoded = Advert.encodeWithKey(record, broadcastKey)) {
                is Decoded.Ok -> encoded.value
                is Decoded.Err -> return null
            }
        val fixAgeMs = fixAtMs?.let { maxOf(0L, nowMs() - it) } ?: NO_FIX_TIME
        return AdvertContent(record, payload, fixAgeMs)
    }

    companion object {
        /** The `fix_age_ms` of a position the app gave without a fix time. */
        const val NO_FIX_TIME: Long = -1L
    }
}
