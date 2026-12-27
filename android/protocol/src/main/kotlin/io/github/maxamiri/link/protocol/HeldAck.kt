// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * The ACK without a download, "already have it" (DEF-M-10, §3.9): 28 octets, `H(12) || tag(16)`.
 * The tag is the GCM tag of an empty plaintext under `K_BW` with the nonce `H` — a new random
 * nonce of its own (REQ-N-17), never the `B` of the data message — and the 19-octet associated
 * data `0x06 || u32le(batteryId) || B || message number(2)` (REQ-M-65, REQ-M-66).
 *
 * It takes the place of the read, the fetched data and the last ACK in an exchange in which the
 * battery device has the offered payload already.
 */
object HeldAck {
    /** The length of the ACK without a download, 28 octets (DEF-M-10). */
    const val LENGTH = 28

    /** The message type octet of the associated data, `0x06` (REQ-C-7). */
    const val TYPE: Byte = 0x06

    /** The length of the nonce `H`, 12 octets (REQ-N-17, DEF-N-1). */
    const val NONCE_LENGTH = 12

    /** The length of the associated data of the ACK without a download: 19 octets (REQ-C-7). */
    const val AAD_LENGTH = 19

    /**
     * REQ-C-7: the 19-octet associated data of the ACK without a download, `0x06 ||
     * u32le(batteryId) || B(12) || message number(2)`.
     *
     * @param batteryId the battery device's ID
     * @param batteryNonce the `B` of the data message of the exchange
     * @param messageNumber the message number the ACK carried (`1` to `65 534`)
     * @return the 19 octets
     */
    fun aad(
        batteryId: UInt,
        batteryNonce: ByteArray,
        messageNumber: Int,
    ): ByteArray {
        require(batteryNonce.size == Constants.NONCE_LEN) {
            "B is ${Constants.NONCE_LEN} octets, not ${batteryNonce.size}"
        }
        require(messageNumber in 0..0xFFFF) { "the message number is a u16, not $messageNumber" }
        return ByteBuffer
            .allocate(AAD_LENGTH)
            .order(ByteOrder.LITTLE_ENDIAN)
            .put(TYPE)
            .putInt(batteryId.toInt())
            .put(batteryNonce)
            .putShort(messageNumber.toShort())
            .array()
    }

    /**
     * REQ-M-65: the 28-octet ACK without a download, `H(12) || tag(16)`, under [key] with the
     * new nonce [h].
     *
     * @param key `K_BW` of the battery device
     * @param h the new random nonce `H` of this message (REQ-N-17)
     * @param batteryId the battery device's ID
     * @param batteryNonce the `B` of the data message of the exchange
     * @param messageNumber the message number the ACK carried
     * @return the 28 octets, or a refusal of the AEAD
     */
    fun seal(
        key: ByteArray,
        h: ByteArray,
        batteryId: UInt,
        batteryNonce: ByteArray,
        messageNumber: Int,
    ): Decoded<ByteArray> {
        require(h.size == NONCE_LENGTH) { "H is $NONCE_LENGTH octets, not ${h.size}" }
        val aad = aad(batteryId, batteryNonce, messageNumber)
        val sealed = Aead.seal(key, h, aad, ByteArray(0)).valueOr { return it }
        if (sealed.size != LENGTH - NONCE_LENGTH) {
            return Decoded.Err(DecodeError.BAD_LENGTH, "the tag is ${sealed.size} octets")
        }
        return Decoded.Ok(h + sealed)
    }

    /**
     * REQ-M-66: whether [value] is the ACK without a download of [messageNumber] under [key],
     * with the `H` it carries as its nonce (REQ-N-17).
     *
     * @param key `K_BW` of the battery device
     * @param batteryId the battery device's ID
     * @param batteryNonce the `B` of the exchange
     * @param messageNumber the message number the ACK of the exchange carried
     * @param value the 28 octets received
     * @return true when the tag verifies
     */
    fun verify(
        key: ByteArray,
        batteryId: UInt,
        batteryNonce: ByteArray,
        messageNumber: Int,
        value: ByteArray,
    ): Boolean {
        if (value.size != LENGTH) {
            return false
        }
        val h = value.copyOfRange(0, NONCE_LENGTH)
        val tag = value.copyOfRange(NONCE_LENGTH, LENGTH)
        return when (Aead.open(key, h, aad(batteryId, batteryNonce, messageNumber), tag)) {
            is Decoded.Ok -> true
            is Decoded.Err -> false
        }
    }
}
