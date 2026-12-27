// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * The last ACK (DEF-M-9, §3.9): 16 octets, the GCM tag of an empty plaintext under `K_BW` with the
 * nonce `N` of the fetched data. Its 49-octet associated data is `0x05 || u32le(batteryId) ||
 * B || SHA-256(fetched data)` (REQ-M-59).
 */
object LastAck {
    /** The length of the last ACK, 16 octets (DEF-M-9). */
    const val LENGTH = 16

    /** The message type octet of the associated data, `0x05` (REQ-C-7). */
    const val TYPE: Byte = 0x05

    /** The length of the associated data of the last ACK: 49 octets (REQ-M-59). */
    const val AAD_LENGTH = 49

    /**
     * REQ-M-59: the 49-octet associated data of the last ACK, `0x05 || u32le(batteryId) ||
     * B(12) || SHA-256(fetched data)`.
     *
     * @param batteryId the battery device's ID
     * @param batteryNonce the `B` of the data message of the exchange
     * @param fetchedHash `SHA-256(fetched data)` over the fetched payload
     * @return the 49 octets
     */
    fun aad(
        batteryId: UInt,
        batteryNonce: ByteArray,
        fetchedHash: ByteArray,
    ): ByteArray {
        require(batteryNonce.size == Constants.NONCE_LEN) {
            "B is ${Constants.NONCE_LEN} octets, not ${batteryNonce.size}"
        }
        require(fetchedHash.size == 32) { "the hash is 32 octets, not ${fetchedHash.size}" }
        return ByteBuffer
            .allocate(AAD_LENGTH)
            .order(ByteOrder.LITTLE_ENDIAN)
            .put(TYPE)
            .putInt(batteryId.toInt())
            .put(batteryNonce)
            .put(fetchedHash)
            .array()
    }

    /**
     * REQ-M-59: the 16-octet last ACK of [fetchedPayload].
     *
     * @param key `K_BW` of the battery device
     * @param nonce the `N` of the fetched-data message
     * @param batteryId the battery device's ID
     * @param batteryNonce the `B` of the data message of the exchange
     * @param fetchedPayload the fetched payload
     * @return the 16 octets, or a refusal of the AEAD
     */
    fun seal(
        key: ByteArray,
        nonce: ByteArray,
        batteryId: UInt,
        batteryNonce: ByteArray,
        fetchedPayload: ByteArray,
    ): Decoded<ByteArray> {
        val aad = aad(batteryId, batteryNonce, Aead.sha256(fetchedPayload))
        val sealed = Aead.seal(key, nonce, aad, ByteArray(0)).valueOr { return it }
        return if (sealed.size == LENGTH) {
            Decoded.Ok(sealed)
        } else {
            Decoded.Err(DecodeError.BAD_LENGTH, "last ACK is ${sealed.size} octets")
        }
    }

    /**
     * REQ-M-60: whether [value] is the last ACK of [fetchedPayload] under [key].
     *
     * @param key `K_BW` of the battery device
     * @param nonce the `N` the wired device used for the fetched data
     * @param batteryId the battery device's ID
     * @param batteryNonce the `B` of the exchange
     * @param fetchedPayload the fetched payload the wired device sent
     * @param value the 16 octets received
     * @return true when the tag verifies
     */
    fun verify(
        key: ByteArray,
        nonce: ByteArray,
        batteryId: UInt,
        batteryNonce: ByteArray,
        fetchedPayload: ByteArray,
        value: ByteArray,
    ): Boolean {
        if (value.size != LENGTH) {
            return false
        }
        val aad = aad(batteryId, batteryNonce, Aead.sha256(fetchedPayload))
        return when (Aead.open(key, nonce, aad, value)) {
            is Decoded.Ok -> true
            is Decoded.Err -> false
        }
    }
}
