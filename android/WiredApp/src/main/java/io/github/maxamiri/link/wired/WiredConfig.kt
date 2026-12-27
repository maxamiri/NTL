// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import io.github.maxamiri.link.protocol.NtlWiredConfig

/**
 * The one place of the wired app where the parameters of REQ-A-21 are set , with the prototype values of `doc/implementing.md` §6 (informative).
 *
 * the protocol has **no default** for the advertising period or the restart delay
 * (REQ-A-21, REQ-K-2): they are the application's, and [protocolConfig] is the one object the core
 * is given (`WiredSession.params`). [positionUpdateIntervalMs] is an app setting too, not a
 * protocol rule: how often the location source is asked for a fix (REQ-A-20 leaves the position
 * and the time to the application and sets no rule on their age).
 *
 * @property advPeriodMs the advertising period of REQ-K-2 and the controller's advertising
 *     interval, `doc/implementing.md` §6: 1000 ms
 * @property advRestartAfterDisconnectMs the delay before the advertisement resumes after a
 *     connection has ended, `doc/implementing.md` §6: 2000 ms (REQ-S-1, REQ-G-7)
 * @property positionUpdateIntervalMs how often the location source is asked for a fix, 1000 ms —
 *     an app setting, not a protocol rule (REQ-A-20)
 */
data class WiredConfig(
    val advPeriodMs: Long = ADV_PERIOD_MS,
    val advRestartAfterDisconnectMs: Long = ADV_RESTART_AFTER_DISCONNECT_MS,
    val positionUpdateIntervalMs: Long = POSITION_UPDATE_INTERVAL_MS,
) {
    /** REQ-A-21: the same values as the protocol's [NtlWiredConfig], the one object the core is given. */
    val protocolConfig: NtlWiredConfig
        get() =
            NtlWiredConfig(
                broadcastPeriodMs = advPeriodMs,
                broadcastRestartAfterExchangeMs = advRestartAfterDisconnectMs,
            )

    /** REQ-K-2: the advertising interval of the controller, in units of 0.625 ms. */
    val advIntervalUnits: Int
        get() = intervalUnits(advPeriodMs)

    companion object {
        /** `doc/implementing.md` §6: the prototype advertising period, 1000 ms. */
        const val ADV_PERIOD_MS: Long = 1000

        /** `doc/implementing.md` §6: the prototype restart delay after a disconnect, 2000 ms. */
        const val ADV_RESTART_AFTER_DISCONNECT_MS: Long = 2000

        /** The prototype's location update interval, 1000 ms (an app setting, REQ-A-20). */
        const val POSITION_UPDATE_INTERVAL_MS: Long = 1000

        /** The advertising interval unit of the controller: 0.625 ms (Core v5.4 Vol 4 Part E §7.8.5). */
        private const val UNIT_MS_DENOMINATOR = 625L

        /** The shortest advertising interval the controller accepts: 0x0020 units (20 ms). */
        const val MIN_INTERVAL_UNITS: Int = 0x0020

        /** The longest advertising interval of a legacy advertising set: 0x4000 units (10.24 s). */
        const val MAX_INTERVAL_UNITS: Int = 0x4000

        /**
         * REQ-K-2: the advertising interval in units of 0.625 ms for a period of [advPeriodMs].
         *
         * @param advPeriodMs the advertising period (REQ-A-21)
         * @return the interval in units of 0.625 ms
         */
        fun intervalUnits(advPeriodMs: Long): Int {
            val units = (advPeriodMs * 1000L / UNIT_MS_DENOMINATOR).toInt()
            require(units in MIN_INTERVAL_UNITS..MAX_INTERVAL_UNITS) {
                "the advertising period $advPeriodMs ms is $units units of 0.625 ms, outside " +
                    "$MIN_INTERVAL_UNITS..$MAX_INTERVAL_UNITS (20 ms to 10.24 s; REQ-K-2)"
            }
            return units
        }
    }
}
