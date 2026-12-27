// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import io.github.maxamiri.link.protocol.BatteryEvent
import io.github.maxamiri.link.protocol.BatteryState
import io.github.maxamiri.link.protocol.Outcome

/**
 * REQ-S-6, REQ-A-8: **a refused write is not a lost write**. The battery app shows the two cases
 * around the DATA write apart, from the state the outcome was reported in and the event that ended
 * the session — the core reports the outcome list of REQ-S-4 and nothing more, so the adapter is
 * where the two cases can be told apart.
 *
 * * [Case.UNKNOWN] — the DATA write **was issued** (the state before the event was `SENDING`, and
 *   the event was not the platform's refusal — or the state was `WAIT_ACK`) and a `TIMEOUT` or
 *   `DISCONNECTED` ended the session. The wired device may or may not have the payload; the outcome
 *   is final and MUST NOT be retried (REQ-S-6).
 * * [Case.NOT_SENT] — a `TIMEOUT` or `DISCONNECTED` that ends any other state, or a session in
 *   `SENDING` whose write the platform refused at once (`BatteryEvent.WriteRefused`: the write
 *   call returned failure and no ATT write request was sent). Nothing was on the air, so the
 *   payload was not delivered: the core may retry it (REQ-S-6), and the outcome it reports when the
 *   retries are used up says so.
 * * [Case.NONE] — the outcome says nothing of a lost payload: `OK`, a status code, `PROTOCOL`,
 *   `TOO_LARGE`, `BAD_NONCE`, `UNSUPPORTED_VERSION`, `RADIO`, `CANCELLED`.
 *
 * Pure: no Android type, unit-tested ([DeliveryTest]).
 */
object Delivery {
    /** What an outcome of REQ-S-8 says about the payload (REQ-S-6). */
    enum class Case {
        /** The outcome says nothing about a delivery. */
        NONE,

        /** The DATA write was never issued (refused at once, or the session ended before it). */
        NOT_SENT,

        /** The DATA write was issued and a `TIMEOUT` or `DISCONNECTED` followed: delivery unknown. */
        UNKNOWN,
    }

    /**
     * The case of [outcome], given the state of the core before the event was handled and the
     * event that ended the session.
     *
     * @param before the state of the core before the event
     * @param event the event that ended the session
     * @param outcome the outcome reported to the caller
     * @return the case
     */
    fun of(
        before: BatteryState,
        event: BatteryEvent,
        outcome: Outcome,
    ): Case =
        when {
            outcome != Outcome.TIMEOUT && outcome != Outcome.DISCONNECTED -> Case.NONE
            // REQ-S-6: the platform refused the write at once — no ATT write request was sent.
            event is BatteryEvent.WriteRefused -> Case.NOT_SENT
            // REQ-S-6: the DATA write was issued: a TIMEOUT or DISCONNECTED is final and the
            // payload may or may not have reached the wired device.
            before == BatteryState.SENDING || before == BatteryState.WAIT_ACK -> Case.UNKNOWN
            // Before the DATA write: nothing of this attempt was on the air.
            else -> Case.NOT_SENT
        }

    /**
     * The word the screen shows for [case]: `unknown`, `not sent`, or `-`.
     *
     * @param case the case
     * @return the label
     */
    fun label(case: Case): String =
        when (case) {
            Case.UNKNOWN -> "unknown"
            Case.NOT_SENT -> "not sent"
            Case.NONE -> "-"
        }
}
