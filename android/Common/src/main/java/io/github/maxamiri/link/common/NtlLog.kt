// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import io.github.maxamiri.link.protocol.BatteryState
import io.github.maxamiri.link.protocol.Constants
import io.github.maxamiri.link.protocol.Outcome
import io.github.maxamiri.link.protocol.Verdict
import io.github.maxamiri.link.protocol.WiredState

/**
 * The one `logcat` tag of both apps (`NTL`) and the text of every line they print : one line per state change, timer event and outcome, with sizes and counters, and
 * the machine-readable `NTL-RESULT` line of each battery submission and of each wired session.
 *
 * **No secret ever passes through here** (A2, REQ-A-19). The functions take names, counts,
 * lengths and device IDs only: there is no parameter that could carry a key, a nonce, a plaintext,
 * a ciphertext or a payload, and no value is written in hex. The device ID of a peer is in the
 * clear in the broadcast and in the DATA header (SEC-10) and is the `peer=` field of the bench
 * line; the field values of a broadcast (epoch, coordinates) are not printed by the battery
 * (REQ-M-8: counts only). The wired device prints the epoch, the E4 coordinates and the age of the
 * fix of its own advertisement (those are the octets it puts on the air in the clear, REQ-M-2) and
 * never the 24-octet payload or its `MAC8` in hex.
 *
 * Shared by both apps (`Common`); pure: no Android type, the unit tests check the text of each line.
 */
object NtlLog {
    /** The `logcat` tag of every line. */
    const val TAG = "NTL"

    /** The prefix of the machine-readable result line. */
    const val RESULT_PREFIX = "NTL-RESULT"

    /**
     * One line per state change of DEF-S-2 (battery).
     *
     * @param from the state before the event
     * @param to the state after it
     * @param peer the wired device of the session, or null before a candidate was chosen
     * @return the line
     */
    fun stateChange(
        from: BatteryState,
        to: BatteryState,
        peer: UInt?,
    ): String = "state $from->$to" + (peer?.let { " peer=$it" } ?: "")

    /**
     * One line per state change of DEF-S-1 (wired). The peer is the link-layer address of the
     * client (the key of the session record, REQ-S-2); the battery device ID is known only once a
     * DATA write has been decoded and is the `peer=` field of [wiredResult].
     *
     * @param from the state before the event
     * @param to the state after it
     * @param peer the client's address, or null when there is no connection
     * @return the line
     */
    fun wiredStateChange(
        from: WiredState,
        to: WiredState,
        peer: String?,
    ): String = "state $from->$to" + (peer?.let { " peer=$it" } ?: "")

    /**
     * A timer of REQ-S-9 (battery) or of REQ-S-3 (wired) was started or restarted.
     *
     * @param timer the timer name (`CONNECT`, `DISCOVER`, `READ`, `WRITE`, `ACK`, `COOLDOWN`,
     *     `SETUP`, `IDLE`)
     * @param durationMs the duration: the value the application supplies (REQ-A-21, REQ-S-9) for
     *     the battery's timers, the constant of REQ-K-1 (`SETUP_TIMEOUT_MS`, `IDLE_TIMEOUT_MS`) for
     *     the wired ones
     * @param restart true when the timer was already pending
     * @return the line
     */
    fun timer(
        timer: String,
        durationMs: Long,
        restart: Boolean,
    ): String = "timer $timer ${if (restart) "restart" else "start"} $durationMs ms"

    /**
     * A timer of REQ-S-9 or REQ-S-3 expired.
     *
     * @param timer the timer name
     * @return the line
     */
    fun timerExpired(timer: String): String = "timer $timer expired"

    /**
     * A timer of REQ-S-9 or REQ-S-3 was cancelled.
     *
     * @param timer the timer name
     * @return the line
     */
    fun timerCancelled(timer: String): String = "timer $timer cancel"

    /**
     * An event that drives no state change of its own: a connection, a write or read result, a
     * notification, a disconnect.
     *
     * @param name the event name
     * @param octets the size of the value it carried, or null when it carried none
     * @return the line
     */
    fun event(
        name: String,
        octets: Int? = null,
    ): String = "event $name" + (octets?.let { " octets=$it" } ?: "")

    /**
     * REQ-S-9: an ATT response received in [state] restarted the state's timer.
     *
     * @param state the state it was received in
     * @return the line
     */
    fun attResponse(state: BatteryState): String = "att response in $state"

    /**
     * A submission was accepted by the core (`beginSubmit`).
     *
     * @param bytes the payload length
     * @return the line
     */
    fun submitted(bytes: Int): String = "submitted bytes=$bytes"

    /**
     * REQ-M-8: a broadcast was counted with [verdict]; the counters follow.
     *
     * @param verdict the verdict
     * @param counts the counts line of [counts]
     * @return the line
     */
    fun verdict(
        verdict: Verdict,
        counts: String,
    ): String = "verdict $verdict $counts"

    /**
     * A scan report that repeats an already accepted `(device ID, epoch)` pair: it is not a new
     * verdict, the local filter drops it and counts it apart.
     *
     * @param counts the counts line of [counts]
     * @return the line
     */
    fun duplicate(counts: String): String = "verdict duplicate $counts"

    /**
     * REQ-M-8: the counters. Counts only, no field value (REQ-M-8).
     *
     * @param accept ACCEPT verdicts
     * @param duplicate reports of an already accepted (device, epoch) pair (the local filter)
     * @param badLength BAD_LENGTH verdicts
     * @param unknownDevice UNKNOWN_DEVICE verdicts
     * @param badMac BAD_MAC verdicts
     * @param ignoredAcks ACKs received outside `WAIT_ACK` (REQ-M-37)
     * @return the line
     */
    fun counts(
        accept: Int,
        duplicate: Int,
        badLength: Int,
        unknownDevice: Int,
        badMac: Int,
        ignoredAcks: Int,
    ): String =
        "counts accept=$accept duplicate=$duplicate bad_length=$badLength unknown_device=$unknownDevice " +
            "bad_mac=$badMac ignored_acks=$ignoredAcks"

    /**
     * REQ-A-26: the fetch's report to the application — the message number, the size and the
     * SHA-256 of the payload (or "not ready").
     *
     * @param outcome the outcome of the fetch
     * @param messageNumber the message number the ACK carried
     * @param bytes the payload size
     * @param sha256 the SHA-256 of the payload, hex, or "-"
     * @return the line
     */
    fun fetch(
        outcome: Outcome,
        messageNumber: Int,
        bytes: Int,
        sha256: String,
    ): String = "fetch outcome=${outcome.name} number=$messageNumber bytes=$bytes sha256=$sha256"

    /**
     * REQ-A-27: the wired device's report of the last ACK.
     *
     * @param batteryId the battery device ID
     * @param messageNumber the message number
     * @param delivered true when the last ACK verified
     * @return the line
     */
    fun delivered(
        batteryId: UInt,
        messageNumber: Int,
        delivered: Boolean,
    ): String = "delivered battery=$batteryId number=$messageNumber delivered=$delivered"

    /**
     * REQ-S-10: the one outcome of a submission.
     *
     * @param outcome the outcome
     * @param bytes the payload length
     * @param ms the time from the submission to the outcome
     * @return the line
     */
    fun outcome(
        outcome: Outcome,
        bytes: Int,
        ms: Long,
    ): String = "outcome ${outcome.name} bytes=$bytes ms=$ms"

    /**
     * REQ-S-6, REQ-A-8: the outcome of a submission whose DATA write **was issued** — a `TIMEOUT`
     * or `DISCONNECTED` from `SENDING` (the write issued) or from `WAIT_ACK`. The wired device may
     * or may not have accepted the payload; the outcome is final and is not retried (REQ-S-6). Its
     * own line, so that the bench and the screen show this case apart from a failed exchange.
     *
     * @param outcome the outcome (`TIMEOUT` or `DISCONNECTED`)
     * @return the line
     */
    fun deliveryUnknown(outcome: Outcome): String = "delivery unknown outcome=${outcome.name}"

    /**
     * REQ-S-6: the outcome of a submission whose DATA write the platform **refused at once** — the
     * write call returned failure and no ATT write request was sent. Nothing was on the air, so the
     * payload was not delivered: a refused write is not a lost write, and the core may retry it
     * (REQ-S-6). When the retries are used up (or `retryMax` is 0) the outcome is reported and this
     * line says that the payload was never sent.
     *
     * @param outcome the outcome (`DISCONNECTED`)
     * @return the line
     */
    fun deliveryNotSent(outcome: Outcome): String = "delivery not sent outcome=${outcome.name}"

    /**
     * REQ-S-6: the platform refused a write call at once (its `writeCharacteristic` returned
     * failure); no ATT write request was sent and the core is given `WriteRefused`.
     *
     * @param octets the size of the value that was not written
     * @return the line
     */
    fun writeRefused(octets: Int): String = "write refused octets=$octets"

    /**
     * The machine-readable final line of one submission:
     * `NTL-RESULT role=battery id=<own> peer=<d> outcome=<name> bytes=<n> ms=<t>`.
     *
     * @param ownId the own battery device ID
     * @param peer the wired device ID of the session, or 0 when no candidate was chosen (0 is never
     *     a device ID, REQ-R-3)
     * @param outcome the outcome
     * @param bytes the payload length
     * @param ms the time from the submission to the outcome
     * @return the line
     */
    fun result(
        ownId: UInt,
        peer: UInt,
        outcome: Outcome,
        bytes: Int,
        ms: Long,
    ): String = "$RESULT_PREFIX role=battery id=$ownId peer=$peer outcome=${outcome.name} bytes=$bytes ms=$ms"

    /**
     * The machine-readable final line of one finished wired session :
     * `NTL-RESULT role=wired id=<own> peer=<battery or 0> outcome=<ACCEPTED|status name|IDLE|SETUP|DISCONNECTED> bytes=<n> ms=<t>`.
     *
     * @param ownId the own wired device ID
     * @param peer the battery device ID of the session when one was seen, otherwise 0 (0 is never a
     *     device ID, REQ-R-3)
     * @param outcome the name of the session outcome (`ACCEPTED`, a status name of REQ-S-8,
     *     `IDLE`, `SETUP` or `DISCONNECTED`)
     * @param bytes the payload length delivered in the session, or 0
     * @param ms the duration of the session from the connection to its end
     * @return the line
     */
    fun wiredResult(
        ownId: UInt,
        peer: UInt,
        outcome: String,
        bytes: Int,
        ms: Long,
    ): String = "$RESULT_PREFIX role=wired id=$ownId peer=$peer outcome=$outcome bytes=$bytes ms=$ms"

    /**
     * an accepted DATA message was delivered to the application.
     *
     * @param senderId the battery device ID of the DATA header
     * @param bytes the payload length
     * @return the line
     */
    fun dataDelivered(
        senderId: UInt,
        bytes: Int,
    ): String = "data delivered sender=$senderId bytes=$bytes"

    /**
     * a 1-octet status notification was sent after a rejected DATA write.
     *
     * @param status the status name of REQ-S-8 (`BAD_TAG`, `UNKNOWN_DEVICE`, `BAD_STATE`)
     * @return the line
     */
    fun status(status: String): String = "status $status octets=1"

    /**
     * one rebuilt advertisement of the wired device (REQ-K-2). The epoch, the E4
     * coordinates and the age of the position are the octets on the air in the clear (REQ-M-2,
     * SEC-10); the 24-octet payload and its `MAC8` are never printed.
     *
     * @param epoch the epoch field, seconds since 1970-01-01T00:00:00Z
     * @param latitudeE4 the latitude field, E4 (the value the application supplied, REQ-A-20)
     * @param longitudeE4 the longitude field, E4 (the value the application supplied, REQ-A-20)
     * @param fixAgeMs the age of the fix that supplied the position, in milliseconds, or -1 when
     *     the application gave no fix time; a diagnostic of the app's own location source only —
     *     the protocol judges no age (REQ-A-20)
     * @param octets the length of the advertising data (`31` on Android, REQ-M-2)
     * @param changed true when the payload differs from the one advertised before
     * @return the line
     */
    fun advert(
        epoch: ULong,
        latitudeE4: Int,
        longitudeE4: Int,
        fixAgeMs: Long,
        octets: Int,
        changed: Boolean,
    ): String =
        "adv time=$epoch lat_e4=$latitudeE4 lon_e4=$longitudeE4 " +
            "fix_age_ms=$fixAgeMs octets=$octets changed=$changed"

    /**
     * A scan window was opened or closed. The count of windows started so far is the number that
     * must stay within Android's 5 per 30 s (REQ-K-3).
     *
     * @param opened true for the start of a window, false for its end
     * @param starts how many windows have been started since the service started
     * @param windowMs the window length
     * @param periodMs the period
     * @return the line
     */
    fun scanWindow(
        opened: Boolean,
        starts: Int,
        windowMs: Long,
        periodMs: Long,
    ): String =
        if (opened) {
            "scan window start $windowMs/$periodMs ms starts=$starts"
        } else {
            "scan window stop starts=$starts"
        }

    /**
     * The scan was refused by the platform (`onScanFailed`).
     *
     * @param errorCode the `ScanCallback` error code (2 is the too-many-starts refusal)
     * @return the line
     */
    fun scanFailed(errorCode: Int): String = "scan failed code=$errorCode"

    /**
     * the start line of a service — the spec version, the role, the own device ID and the
     * registry version the device holds now (DEF-R-3). Printed at each start, so that the bench
     * reads the registry version of a device without an exchange.
     *
     * @param role `battery` or `wired`
     * @param deviceId the own device ID of DEF-3
     * @param registryVersion the version of the registry the device holds now
     * @return the line
     */
    fun start(
        role: String,
        deviceId: String,
        registryVersion: Int,
    ): String = "spec=${Constants.SPEC_VERSION} role=$role device=$deviceId registryVersion=$registryVersion"

    /**
     * A note of the configuration or of the radio.
     *
     * @param text the text; a name or a count, never a value of the protocol
     * @return the line
     */
    fun note(text: String): String = text
}
