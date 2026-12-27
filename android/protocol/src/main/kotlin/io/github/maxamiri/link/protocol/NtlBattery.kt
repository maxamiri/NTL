// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

/**
 * REQ-A-26: the outcome of the fetch — `OK` with the message number and the payload;
 * `NOT_READY`; or the failure of the fetch.
 */
fun interface NtlFetchHandler {
    /**
     * @param outcome `OK`, `NOT_READY`, `BAD_TAG`, `TIMEOUT` or `PROTOCOL` (REQ-A-26)
     * @param messageNumber the message number the ACK carried (`1` to `65 534`)
     * @param payload the fetched payload, or null
     */
    fun onFetch(
        outcome: Outcome,
        messageNumber: Int,
        payload: ByteArray?,
    )
}

/**
 * REQ-A-25: whether the application wants the payload the ACK announces, asked with the message
 * number of the ACK before the battery device sends the read.
 *
 * "Not wanted" means exactly "received already": no read is sent, nothing is fetched, the battery
 * device tells the wired device that it has the payload (REQ-M-65, the ACK without a download) and
 * the wired device reports the payload as delivered — so an application MUST NOT answer false for
 * any other reason. The application keeps only the message number of the payload it received last
 * (a fetch reported with `OK`, REQ-A-26) and does not want exactly that one: a payload is then not
 * fetched twice when the last ACK was lost, and a lower number is fetched. The number `65 535` (a
 * registry update) is always fetched and the application is not asked. An application that sets no
 * such handler wants every number.
 */
fun interface NtlFetchDecision {
    /**
     * @param messageNumber the message number the ACK carried (`1` to `65 534`)
     * @return true to fetch the payload; false ONLY when the payload of this number was received
     *     already
     */
    fun wants(messageNumber: Int): Boolean
}

/**
 * REQ-A-22: the time and the position of an accepted broadcast, unchanged.
 */
fun interface NtlBroadcastHandler {
    /**
     * @param time seconds since 1970-01-01T00:00:00Z (DEF-4)
     * @param latitudeE4 the E4 latitude (DEF-5)
     * @param longitudeE4 the E4 longitude (DEF-5)
     */
    fun onBroadcast(
        time: Int,
        latitudeE4: Int,
        longitudeE4: Int,
    )
}

/**
 * The battery device's operation of REQ-A-2 (spec §7.2): submit a payload for the next exchange
 * and return its outcome; cancel a pending submission. The fetch and the broadcast reports are
 * the two handlers of REQ-A-26 and REQ-A-22; the decision of REQ-A-25 is asked before the read.
 */
interface NtlBattery {
    /**
     * REQ-A-2, REQ-A-3, REQ-A-4: hand [payload] to the protocol for the next exchange; returns
     * when the exchange is over. `OK` only when an ACK has been verified for the data message of
     * this payload (REQ-M-34). A payload of 0 to 65 535 octets is accepted (REQ-A-5).
     *
     * @param payload the application payload (opaque; REQ-M-24)
     * @return the outcome of the submission
     */
    fun submit(payload: ByteArray): Outcome

    /** REQ-A-6: cancel the pending submission, which then returns `CANCELLED`. */
    fun cancel()

    /** REQ-A-26: the fetched payload of the exchange, "not ready", or the fetch's failure. */
    fun setFetchHandler(handler: NtlFetchHandler)

    /** REQ-A-25: asked with the number of the ACK, before the read; false = this payload was received already. */
    fun setFetchDecision(decision: NtlFetchDecision)

    /** REQ-A-22: the time of every accepted broadcast (DEF-4), for the application to judge. */
    fun setBroadcastHandler(handler: NtlBroadcastHandler)
}

/**
 * REQ-A-11: the wired device's operation is the delivery of an accepted data message to the
 * application: `(senderId, payload, registryVersion)`, the payload unchanged (REQ-M-24).
 */
fun interface NtlDataHandler {
    /**
     * @param senderId the battery device's ID
     * @param payload the payload octets, unchanged
     * @param registryVersion the battery device's registry version (DEF-M-4)
     */
    fun onData(
        senderId: Int,
        payload: ByteArray,
        registryVersion: Int,
    )
}

/** REQ-A-27: the wired device's "delivered" of a fetched payload. */
fun interface NtlDeliveryHandler {
    /**
     * @param batteryId the battery device's ID
     * @param messageNumber the message number of the fetched payload
     * @param delivered true when the last ACK verified (REQ-M-60) or the ACK without a download
     *     verified (REQ-M-66), false when it did not
     */
    fun onDelivery(
        batteryId: Int,
        messageNumber: Int,
        delivered: Boolean,
    )
}

/**
 * The wired device's API surface of §7.4 (REQ-A-11 … REQ-A-24).
 */
interface NtlWired {
    /** REQ-A-11: the handler of an accepted data message. */
    fun setDataHandler(handler: NtlDataHandler)

    /** REQ-A-27: the handler of the battery's verified last ACK. */
    fun setDeliveryHandler(handler: NtlDeliveryHandler)

    /**
     * REQ-A-23: the payload waiting for [batteryId], with its message number (`1` to `65 534`).
     * A second offer for the same battery device replaces the first.
     */
    fun offer(
        batteryId: Int,
        messageNumber: Int,
        payload: ByteArray,
    )

    /** REQ-A-23: withdraw the offer; the payload is not offered again. */
    fun withdrawOffer(batteryId: Int)

    /**
     * REQ-A-24: the signed registry changes the platform gives this wired device.
     *
     * @param signedChanges the list of changes (REQ-R-20)
     * @return `OK`, or the outcome of the first change that failed
     */
    fun giveRegistryChanges(signedChanges: ByteArray): Outcome

    /**
     * REQ-A-20: supply the position the next broadcast carries, in the E4 encoding of DEF-5.
     *
     * @return false, and leaves the previous value in place, when a value is outside the ranges
     */
    fun setPosition(
        latitudeE4: Int,
        longitudeE4: Int,
    ): Boolean
}
