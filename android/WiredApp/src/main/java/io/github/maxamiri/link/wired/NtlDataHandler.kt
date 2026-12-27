// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

/**
 * REQ-A-11 (api.md §7.4): the wired device's operation — the delivery of an accepted DATA message
 * to the application: `(senderId, payload)`, the payload unchanged (REQ-M-24).
 *
 * REQ-A-12 … REQ-A-15: called exactly once per accepted DATA message, after the ACK has been sent
 * (REQ-A-13); the payload buffer is valid for the duration of the call only (REQ-A-14).
 */
fun interface NtlDeliveryHandler {
    /**
     * REQ-A-27: the battery's last ACK, verified (`delivered = true`) or not.
     *
     * @param batteryId the battery device ID
     * @param messageNumber the message number of the fetched payload
     * @param delivered true when the check of REQ-M-60 verifies
     */
    fun onDelivery(
        batteryId: Int,
        messageNumber: Int,
        delivered: Boolean,
    )
}

fun interface NtlDataHandler {
    /**
     * @param senderId the battery device ID of the data message header
     * @param payload the payload octets, unchanged
     * @param registryVersion the battery device's registry version (DEF-M-4)
     */
    fun onData(
        senderId: Int,
        payload: ByteArray,
        registryVersion: Int,
    )
}
