// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * The ACK of a data message (DEF-M-5, §3.7): 18 octets, `message number(2) || tag(16)`. The tag
 * is the GCM tag of an empty plaintext under `K_WB`, with the nonce `B` of the data message and
 * the 47-octet associated data of REQ-M-32.
 *
 * @property messageNumber `0`, `1`…`65 534` or `65 535`, u16le (DEF-16)
 * @property tag the 16-octet GCM tag
 */
class AckMessage(
    val messageNumber: Int,
    tag: ByteArray,
) {
    val tag: ByteArray = tag.copyOf()

    /**
     * Encodes the ACK.
     *
     * @return the 18 octets, or [DecodeError.BAD_LENGTH] if the tag is not 16 octets
     */
    fun encode(): Decoded<ByteArray> {
        if (messageNumber !in 0..0xFFFF) {
            return Decoded.Err(DecodeError.BAD_VALUE, "message number is a u16, not $messageNumber")
        }
        if (tag.size != TAG_LENGTH) {
            return Decoded.Err(DecodeError.BAD_LENGTH, "tag is $TAG_LENGTH octets, not ${tag.size}")
        }
        return Decoded.Ok(
            ByteBuffer
                .allocate(LENGTH)
                .order(ByteOrder.LITTLE_ENDIAN)
                .putShort(messageNumber.toShort())
                .put(tag)
                .array(),
        )
    }

    override fun equals(other: Any?): Boolean = other is AckMessage && messageNumber == other.messageNumber && tag.contentEquals(other.tag)

    override fun hashCode(): Int = 31 * messageNumber + tag.contentHashCode()

    override fun toString(): String = "AckMessage(messageNumber=$messageNumber, tag=${tag.size} octets)"

    companion object {
        /** The length of an ACK message: 2 + 16 = 18 octets (DEF-M-5). */
        const val LENGTH = 18

        /** The length of the message number field, 2 octets. */
        const val NUMBER_FIELD = 2

        /** The length of the GCM tag, 16 octets. */
        const val TAG_LENGTH = 16

        /** The message type octet of the associated data, `0x02` (REQ-C-7). */
        const val TYPE: Byte = 0x02

        /** The length of the associated data of an ACK: 47 octets (REQ-M-32). */
        const val AAD_LENGTH = 47

        /**
         * Decodes a 18-octet ACK (TC-72).
         *
         * @param value the notification value
         * @return the message, or [DecodeError.BAD_LENGTH] if the length is not exactly 18
         */
        fun decode(value: ByteArray): Decoded<AckMessage> {
            if (value.size != LENGTH) {
                return Decoded.Err(
                    DecodeError.BAD_LENGTH,
                    "ACK is $LENGTH octets, not ${value.size}",
                )
            }
            val messageNumber =
                ByteBuffer
                    .wrap(value, 0, NUMBER_FIELD)
                    .order(ByteOrder.LITTLE_ENDIAN)
                    .short
                    .toInt() and 0xFFFF
            val tag = value.copyOfRange(NUMBER_FIELD, LENGTH)
            return Decoded.Ok(AckMessage(messageNumber, tag))
        }

        /**
         * REQ-M-32: the 47-octet associated data of an ACK, `0x02 || u32le(wiredId) || W ||
         * SHA-256(data) || message number(2)`.
         *
         * @param wiredId the wired device's ID
         * @param challenge the challenge `W` of the exchange
         * @param dataHash `SHA-256(payload)` of the data message
         * @param messageNumber the message number of the ACK
         * @return the 47 octets
         */
        fun aad(
            wiredId: UInt,
            challenge: ByteArray,
            dataHash: ByteArray,
            messageNumber: Int,
        ): ByteArray {
            require(challenge.size == Constants.CHALLENGE_LEN) {
                "the challenge W is ${Constants.CHALLENGE_LEN} octets, not ${challenge.size}"
            }
            require(dataHash.size == 32) { "the hash is 32 octets, not ${dataHash.size}" }
            return ByteBuffer
                .allocate(AAD_LENGTH)
                .order(ByteOrder.LITTLE_ENDIAN)
                .put(TYPE)
                .putInt(wiredId.toInt())
                .put(challenge)
                .put(dataHash)
                .putShort(messageNumber.toShort())
                .array()
        }
    }
}
