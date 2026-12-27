// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

/**
 * The broadcast already reported for one wired device at one time value: skipped, so one
 * advertisement seen twice is one count and one broadcast report (REQ-A-24). Spec 1.0.0 has no
 * stored time and no verdict STALE, so the memory is the adapter's alone.
 */
class SeenBroadcasts(
    private val capacity: Int = 8,
) {
    private val deviceIds = LongArray(capacity)
    private val epochs = LongArray(capacity)
    private val used = BooleanArray(capacity)
    private var next = 0

    /**
     * Whether the pair has been accepted before.
     *
     * @param deviceId the wired device ID of the record
     * @param epoch the epoch of the record
     * @return true if the pair is remembered
     */
    fun seen(
        deviceId: UInt,
        epoch: UInt,
    ): Boolean {
        for (index in 0 until capacity) {
            if (used[index] && deviceIds[index] == deviceId.toLong() && epochs[index] == epoch.toLong()) {
                return true
            }
        }
        return false
    }

    /**
     * Remembers an accepted pair.
     *
     * @param deviceId the wired device ID of the record
     * @param epoch the epoch of the record
     */
    fun remember(
        deviceId: UInt,
        epoch: UInt,
    ) {
        deviceIds[next] = deviceId.toLong()
        epochs[next] = epoch.toLong()
        used[next] = true
        next = (next + 1) % capacity
    }
}
