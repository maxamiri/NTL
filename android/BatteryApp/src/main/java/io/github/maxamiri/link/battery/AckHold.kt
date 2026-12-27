// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import io.github.maxamiri.link.protocol.BatteryEvent

/**
 * the battery adapter holds a notification of the ack characteristic that arrives **while the DATA write is
 * outstanding** and hands it to the core straight after the write result.
 *
 * The wired device sends the `ATT_WRITE_RSP` before the notification (REQ-M-36), but the phone's
 * stack delivered the two callbacks of that exchange in the other order. The core was still in
 * `SENDING`, so it ignored the ACK (REQ-M-37) and the ACK timer expired as `TIMEOUT` for data the
 * wired device had accepted and acknowledged. This class re-orders the two events of one exchange on the session
 * handler.
 *
 * The hold is **only** for the DATA write. [arm] is called when the core's `WriteData` command is
 * carried out; the CCC, the nonce writes and every other event never arm it, and a notification
 * that arrives while it is not armed is passed on unchanged.
 *
 * [route] is the one decision function — the events to feed to the core for an event of the GATT
 * client, in order:
 *
 * * a notification while armed → held: nothing to feed now (the first one held wins);
 * * a write result → the write result, then the held notification after it, when the write
 *   succeeded; a failed write discards what is held;
 * * a disconnect, a close or a new connection → the event, and what is held is discarded: a hold
 *   never crosses into the next session.
 *
 * No Android type: `AckHoldTest` drives the real `BatterySession` through [route].
 */
class AckHold {
    private var armed = false
    private var held: ByteArray? = null

    /** The DATA write is being handed to the platform: a notification is held from now on. */
    fun arm() {
        armed = true
        held = null
    }

    /** True while the DATA write is outstanding and a notification has been held. */
    fun hasHeld(): Boolean = held != null

    /**
     * The events to feed to the core for [event], in order.
     *
     * @param event an event of the GATT client
     * @return the events for `BatterySession.handle`, in order; empty for a notification that was
     *   held
     */
    fun route(event: BatteryEvent): List<BatteryEvent> =
        when (event) {
            is BatteryEvent.Notification -> holdNotification(event)
            is BatteryEvent.WriteResult -> writeResult(event)
            BatteryEvent.Connected, BatteryEvent.Disconnected, BatteryEvent.Closed -> {
                discard()
                listOf(event)
            }
            else -> listOf(event)
        }

    /** Drops whatever is held: the link dropped, the session closed, or a new one starts. */
    fun discard() {
        armed = false
        held = null
    }

    private fun holdNotification(event: BatteryEvent.Notification): List<BatteryEvent> {
        if (!armed) {
            return listOf(event)
        }
        if (held == null) {
            held = event.value.copyOf()
        }
        return emptyList()
    }

    private fun writeResult(event: BatteryEvent.WriteResult): List<BatteryEvent> {
        val pending = held
        val wasArmed = armed
        armed = false
        held = null
        if (!wasArmed || pending == null || !event.ok) {
            return listOf(event)
        }
        return listOf(event, BatteryEvent.Notification(pending))
    }
}
