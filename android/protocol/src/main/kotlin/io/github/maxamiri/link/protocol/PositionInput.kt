// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

/**
 * REQ-A-20: the position the wired device's application supplies, and the broadcast the core
 * builds from it.
 *
 * * A wired device MUST NOT broadcast before its application has supplied a position (REQ-M-6,
 *   REQ-K-2): [record] and [broadcastPayload] return null until [setPosition] has been called once.
 * * A value outside the ranges of DEF-5 is refused: the call has no effect and the previous
 *   position stays.
 * * There is no age rule and no fallback position; the time is the value the clock gives at the
 *   moment the broadcast is built (REQ-A-20).
 */
class PositionInput {
    private var latitudeE4: Int? = null
    private var longitudeE4: Int? = null

    /** Whether a position has been supplied: no broadcast is built before it has (REQ-M-6). */
    val hasPosition: Boolean
        get() = latitudeE4 != null

    /**
     * REQ-A-20: the wired device's `setPosition(latitudeE4, longitudeE4)`.
     *
     * @param latitudeE4 the latitude in the E4 encoding of DEF-5
     * @param longitudeE4 the longitude in the E4 encoding of DEF-5
     * @return true when the position is taken; false (and no effect) when a value is out of range
     */
    fun setPosition(
        latitudeE4: Int,
        longitudeE4: Int,
    ): Boolean {
        if (!Coordinates.isLatitudeE4(latitudeE4) || !Coordinates.isLongitudeE4(longitudeE4)) {
            return false
        }
        this.latitudeE4 = latitudeE4
        this.longitudeE4 = longitudeE4
        return true
    }

    /**
     * REQ-M-4: the 16-octet location block of the broadcast [deviceId] builds at [timeSeconds].
     *
     * @param deviceId the wired device's own ID (DEF-3)
     * @param timeSeconds the time the device's clock gives at the moment the broadcast is built
     * @return the record, or null while no position has been supplied (REQ-M-6)
     */
    fun record(
        deviceId: UInt,
        timeSeconds: ULong,
    ): LocationRecord? {
        val latitude = latitudeE4 ?: return null
        val longitude = longitudeE4 ?: return null
        return LocationRecord(deviceId, timeSeconds.toUInt(), latitude, longitude)
    }

    /**
     * REQ-A-17 `encodeBroadcast`, REQ-M-1: the 24-octet broadcast payload with its code.
     *
     * @param deviceId the wired device's own ID
     * @param timeSeconds the time of the broadcast (DEF-4)
     * @param broadcastKey `K_bc` of the device's registry entry
     * @return the 24 octets, or null while no position has been supplied (REQ-M-6)
     */
    fun broadcastPayload(
        deviceId: UInt,
        timeSeconds: ULong,
        broadcastKey: ByteArray,
    ): Decoded<ByteArray>? {
        val record = record(deviceId, timeSeconds) ?: return null
        return Advert.encodeWithKey(record, broadcastKey)
    }
}
