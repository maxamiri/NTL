// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

/** The constants the session tests share (the demo pair). */
internal const val SESS_WIRED_ID: UInt = 101u

internal const val SESS_BATTERY_ID: UInt = 202u

internal const val SESS_ADDRESS: String = "AA:BB:CC:DD:EE:FF"

internal const val SESS_EPOCH: UInt = 1767225600u

internal val SESS_PAYLOAD: ByteArray = hex("000102030405060708090a0b")

internal val SESS_W: ByteArray = hex("0102030405060708")

internal val SESS_B: ByteArray = hex("112233445566778899aabbcc")

internal val SESS_RECORD: LocationRecord = LocationRecord(101u, SESS_EPOCH, -393176, 173840)

internal const val TEST_DISCOVER_TIMEOUT_MS: Long = 10_000

/** Whether a command list reports an outcome (REQ-A-1: one outcome per submission). */
internal fun hasReportOutcome(commands: List<BatteryCommand>): Boolean = commands.any { it is BatteryCommand.ReportOutcome }

/**
 * A wheel of the battery's timers over a fake clock: the commands `StartTimer` and `CancelTimer`
 * arm and drop the timers, [advanceTo] fires what is due through the session.
 */
internal class BatteryTimerWheel(
    private val clock: FakeClock,
    private val session: BatterySession,
) {
    private val due = HashMap<BatteryTimer, Long>()
    private var now = 0L

    /** Arms the timers of [commands] and records what is due. */
    fun arm(commands: List<BatteryCommand>) {
        for (command in commands) {
            when (command) {
                is BatteryCommand.StartTimer -> due[command.timer] = now + command.durationMs
                is BatteryCommand.CancelTimer -> due.remove(command.timer)
                else -> Unit
            }
        }
    }

    /** When the timer [timer] is due, or -1 when it is not armed. */
    fun dueAt(timer: BatteryTimer): Long = due[timer] ?: -1L

    /** Whether the timer [timer] is armed. */
    fun isArmed(timer: BatteryTimer): Boolean = due.containsKey(timer)

    /** Moves the clock to [t], fires what is due, and returns the commands of the firing. */
    fun advanceTo(t: Long): List<BatteryCommand> {
        now = t
        clock.set(t)
        val commands = ArrayList<BatteryCommand>()
        for (timer in due.filterValues { it <= t }.keys.toList()) {
            due.remove(timer)
            commands.addAll(session.handle(BatteryEvent.TimerFired(timer)))
        }
        return commands
    }
}
