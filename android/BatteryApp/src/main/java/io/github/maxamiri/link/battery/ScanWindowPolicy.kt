// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

/**
 * REQ-K-3, REQ-S-5: the listening policy of the battery device — a scan window of [windowMs] in
 * every period of [periodMs] (the prototype values of `doc/implementing.md` §6: 1000 ms in 10 000 ms,
 * 10 % duty; the application supplies them, REQ-A-21, [NtlConfig]), no scan while a session runs
 * and no scan in `COOLDOWN`.
 *
 * the protocol sets no scan window and no scan period (REQ-K-3, REQ-A-21: they
 * are the application's), so this class has no default for either: [NtlConfig] is the one place
 * the app sets them.
 *
 * The pure arithmetic of the policy: when the next window may open, and how many scan starts it can
 * produce in the 30 s in which Android counts them.
 *
 * **Android's limit.** Since Android 7.0 an app may start a BLE scan at most **5 times in 30 s**;
 * further `startScan` calls are dropped (the platform logs "starting a scan too often" and reports
 * `SCAN_FAILED_APPLICATION_REGISTRATION_FAILED`, 2). The policy starts a window only when
 * `now − lastStart ≥ periodMs`, so in any 30 s it starts at most `ceil(30000 / periodMs)` windows:
 * 3 at the prototype 10 s period (starts at t, t+10 s, t+20 s; the fourth is at t+30 s, outside
 * the window), which is inside the limit of 5 with 2 to spare. A window that a session or a
 * `COOLDOWN` interrupts does not shorten the period: [nextStartDelayMs] measures from the last
 * start, not from the stop, so a session that ends inside a 10 s period waits out the rest of it
 * before the next start. [maxStartsPer30s] is the count the configuration allows and is asserted by
 * the unit tests; the constructor refuses a period that would exceed the platform limit.
 *
 * @param windowMs the scan window: the application's value (REQ-A-21; [NtlConfig.scanWindowMs])
 * @param periodMs the scan period: the application's value (REQ-A-21; [NtlConfig.scanPeriodMs])
 */
class ScanWindowPolicy(
    val windowMs: Long,
    val periodMs: Long,
) {
    init {
        require(windowMs >= 1) { "the scan window is a positive count of milliseconds, not $windowMs" }
        require(windowMs < periodMs) {
            "the scan window $windowMs must be below the scan period $periodMs: REQ-K-3 forbids a continuous scan"
        }
        require(maxStartsPer30s() <= ANDROID_SCAN_START_LIMIT) {
            "the scan period $periodMs would start more than $ANDROID_SCAN_START_LIMIT scans in " +
                "${ANDROID_SCAN_START_WINDOW_MS / 1000} s, which Android refuses (REQ-K-3)"
        }
    }

    /**
     * How long to wait before the next window may open.
     *
     * @param lastStartMs the start of the last window, or null if none has been started
     * @param nowMs the current time, on the same clock as [lastStartMs]
     * @return 0 when a window may start now, otherwise the milliseconds still to wait
     */
    fun nextStartDelayMs(
        lastStartMs: Long?,
        nowMs: Long,
    ): Long {
        if (lastStartMs == null) {
            return 0L
        }
        val due = lastStartMs + periodMs
        return if (nowMs >= due) 0L else due - nowMs
    }

    /**
     * The number of scan starts the policy can produce in the 30 s Android counts: the worst case
     * is one start per [periodMs].
     *
     * @return the number of starts in 30 s
     */
    fun maxStartsPer30s(): Int = ((ANDROID_SCAN_START_WINDOW_MS + periodMs - 1) / periodMs).toInt()

    companion object {
        /** The window in which Android counts the scan starts of an app. */
        const val ANDROID_SCAN_START_WINDOW_MS: Long = 30_000L

        /** The scan starts Android permits an app in [ANDROID_SCAN_START_WINDOW_MS]. */
        const val ANDROID_SCAN_START_LIMIT: Int = 5

        /**
         * The shortest scan period that stays inside [ANDROID_SCAN_START_LIMIT].
         */
        const val MIN_PERIOD_MS: Long = ANDROID_SCAN_START_WINDOW_MS / ANDROID_SCAN_START_LIMIT
    }
}
