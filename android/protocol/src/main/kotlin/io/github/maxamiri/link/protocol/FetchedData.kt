// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * The fetched-data message of spec 1.0.0 (DEF-M-8, §3.6): `N(12) || length(2) || ciphertext(n) ||
 * tag(16)`, `30 + n` octets. A length of `0` is "not ready": `N || 0x0000 || tag(16)`, 30 octets.
 *
 * @property nonce the 12-octet nonce `N` of this message (offsets 0–11)
 * @property ciphertext the `n` octets of ciphertext (offsets 14 .. 14 + n)
 * @property tag the 16-octet GCM tag
 */
class FetchedData(
    nonce: ByteArray,
    ciphertext: ByteArray,
    tag: ByteArray,
) {
    val nonce: ByteArray = nonce.copyOf()
    val ciphertext: ByteArray = ciphertext.copyOf()
    val tag: ByteArray = tag.copyOf()

    init {
        require(nonce.size == NONCE_LENGTH) { "N is $NONCE_LENGTH octets, not ${nonce.size}" }
    }

    /** The payload length `n` (REQ-M-55); `0` is "not ready" (REQ-M-54). */
    val payloadLength: Int get() = ciphertext.size

    /** Whether this message is "not ready": length 0 (REQ-M-54). */
    val notReady: Boolean get() = ciphertext.isEmpty()

    /** The octets of the whole message, `30 + n`. */
    val length: Int get() = OVERHEAD + ciphertext.size

    /**
     * Encodes the message.
     *
     * @return the `30 + n` octets, or [DecodeError.BAD_LENGTH] if a length is wrong
     */
    fun encode(): Decoded<ByteArray> {
        if (tag.size != TAG_LENGTH) {
            return Decoded.Err(DecodeError.BAD_LENGTH, "tag is $TAG_LENGTH octets, not ${tag.size}")
        }
        if (ciphertext.size > Constants.MAX_PAYLOAD) {
            return Decoded.Err(
                DecodeError.BAD_LENGTH,
                "fetched payload is ${ciphertext.size} octets, over ${Constants.MAX_PAYLOAD}",
            )
        }
        return Decoded.Ok(
            ByteBuffer
                .allocate(OVERHEAD + ciphertext.size)
                .order(ByteOrder.LITTLE_ENDIAN)
                .put(nonce)
                .putShort(ciphertext.size.toShort())
                .put(ciphertext)
                .put(tag)
                .array(),
        )
    }

    override fun equals(other: Any?): Boolean =
        other is FetchedData &&
            nonce.contentEquals(other.nonce) &&
            ciphertext.contentEquals(other.ciphertext) &&
            tag.contentEquals(other.tag)

    override fun hashCode(): Int {
        var result = nonce.contentHashCode()
        result = 31 * result + ciphertext.contentHashCode()
        result = 31 * result + tag.contentHashCode()
        return result
    }

    override fun toString(): String = "FetchedData(payloadLength=$payloadLength, notReady=$notReady)"

    companion object {
        /** The length of the nonce field `N`, 12 octets (DEF-N-1). */
        const val NONCE_LENGTH = 12

        /** The offset and length of the length field `n`, offsets 12–13. */
        const val LENGTH_OFFSET = 12

        /** The length of the length field, 2 octets. */
        const val LENGTH_FIELD = 2

        /** The length of the header, 14 octets: `N` and the length. */
        const val HEADER_LENGTH = NONCE_LENGTH + LENGTH_FIELD

        /** The offset of the ciphertext, 14. */
        const val CIPHERTEXT_OFFSET = HEADER_LENGTH

        /** The length of the GCM tag, 16 octets. */
        const val TAG_LENGTH = 16

        /** The octets of a fetched-data message that are not payload: 30 (REQ-K-1, DEF-M-8). */
        const val OVERHEAD = Constants.FETCH_OVERHEAD

        /** The shortest fetched-data message, 30 octets: "not ready" (REQ-M-54). */
        const val MIN_LENGTH = OVERHEAD

        /** The longest fetched-data message, 30 + 65 535 (REQ-M-55). */
        const val MAX_LENGTH = OVERHEAD + Constants.MAX_PAYLOAD

        /** The message type octet of the associated data, `0x03` (REQ-C-7). */
        const val TYPE: Byte = 0x03

        /** The length of the associated data of a fetched-data message: 25 octets (REQ-M-53). */
        const val AAD_LENGTH = 25

        /**
         * Decodes a complete fetched-data message: the length test of REQ-M-55, then the fields.
         *
         * @param value the octets of the message
         * @return the message, or [DecodeError.BAD_LENGTH] when the octets do not add up to `30 + n`
         */
        fun decode(value: ByteArray): Decoded<FetchedData> {
            if (value.size < HEADER_LENGTH) {
                return Decoded.Err(
                    DecodeError.BAD_LENGTH,
                    "fetched data is ${value.size} octets, under the $HEADER_LENGTH-octet header",
                )
            }
            val declared =
                ByteBuffer
                    .wrap(value, LENGTH_OFFSET, LENGTH_FIELD)
                    .order(ByteOrder.LITTLE_ENDIAN)
                    .short
                    .toInt() and 0xFFFF
            if (value.size != OVERHEAD + declared) {
                return Decoded.Err(
                    DecodeError.BAD_LENGTH,
                    "fetched data is ${value.size} octets, not 30 + $declared = ${OVERHEAD + declared}",
                )
            }
            val nonce = value.copyOfRange(0, NONCE_LENGTH)
            val ciphertext = value.copyOfRange(CIPHERTEXT_OFFSET, value.size - TAG_LENGTH)
            val tag = value.copyOfRange(value.size - TAG_LENGTH, value.size)
            return Decoded.Ok(FetchedData(nonce, ciphertext, tag))
        }

        /**
         * REQ-M-53: the 25-octet associated data of a fetched-data message, `0x03 || u32le(wiredId)
         * || u32le(batteryId) || B || message number(2) || length(2)`.
         *
         * @param wiredId the wired device's own ID
         * @param batteryId the sender ID of the data message of the exchange
         * @param batteryNonce the `B` of that data message
         * @param messageNumber the message number the ACK carried
         * @param length the `n` of the message
         * @return the 25 octets
         */
        fun aad(
            wiredId: UInt,
            batteryId: UInt,
            batteryNonce: ByteArray,
            messageNumber: Int,
            length: Int,
        ): ByteArray {
            require(batteryNonce.size == NONCE_LENGTH) {
                "B is $NONCE_LENGTH octets, not ${batteryNonce.size}"
            }
            return ByteBuffer
                .allocate(AAD_LENGTH)
                .order(ByteOrder.LITTLE_ENDIAN)
                .put(TYPE)
                .putInt(wiredId.toInt())
                .putInt(batteryId.toInt())
                .put(batteryNonce)
                .putShort(messageNumber.toShort())
                .putShort(length.toShort())
                .array()
        }
    }
}

/**
 * The fetched-data message in pieces (REQ-M-55, REQ-M-58): the length is in the first piece that
 * carries offset 12; the message is complete at `30 + n`.
 */
class FetchedDataAssembly {
    private val buffer = ArrayList<Byte>()
    private var expected: Int? = null

    /** The octets collected so far. */
    val size: Int get() = buffer.size

    /** The length `n` of the whole message once 14 octets are present, or null. */
    val payloadLength: Int? get() = expected?.let { it - FetchedData.OVERHEAD }

    /**
     * Appends one piece.
     *
     * @param piece the octets of the piece
     * @return [AssemblyResult.NeedMore], [AssemblyResult.Complete] or [AssemblyResult.Overrun]
     */
    fun append(piece: ByteArray): AssemblyResult<FetchedData> {
        for (octet in piece) {
            buffer.add(octet)
            if (buffer.size == FetchedData.HEADER_LENGTH) {
                val low = buffer[FetchedData.LENGTH_OFFSET].toInt() and 0xFF
                val high = buffer[FetchedData.LENGTH_OFFSET + 1].toInt() and 0xFF
                expected = FetchedData.OVERHEAD + (low or (high shl 8))
            }
            val total = expected
            if (total != null && buffer.size > total) {
                return AssemblyResult.Overrun
            }
        }
        val total = expected ?: return AssemblyResult.NeedMore(buffer.size, null)
        if (buffer.size < total) {
            return AssemblyResult.NeedMore(buffer.size, total)
        }
        val bytes = ByteArray(buffer.size) { index -> buffer[index] }
        val message = FetchedData.decode(bytes)
        return when (message) {
            is Decoded.Ok -> AssemblyResult.Complete(message.value)
            is Decoded.Err -> AssemblyResult.Overrun
        }
    }
}
