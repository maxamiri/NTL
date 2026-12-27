// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * The data message of spec 1.0.0 (DEF-M-4, §3.5):
 * `u32le(sender) || u16le(registry version) || B(12) || u16le(length) || ciphertext(n) || tag(16)`,
 * `36 + n` octets.
 *
 * @property senderId the battery device's ID, u32le (offsets 0–3)
 * @property registryVersion the battery device's registry version, u16le (offsets 4–5)
 * @property nonce the 12-octet nonce `B` of this message (offsets 6–17)
 * @property ciphertext the `n` octets of ciphertext (offsets 20 .. 20 + n)
 * @property tag the 16-octet GCM tag (the last 16 octets)
 */
class DataMessage(
    val senderId: UInt,
    val registryVersion: Int,
    nonce: ByteArray,
    ciphertext: ByteArray,
    tag: ByteArray,
) {
    val nonce: ByteArray = nonce.copyOf()
    val ciphertext: ByteArray = ciphertext.copyOf()
    val tag: ByteArray = tag.copyOf()

    init {
        require(nonce.size == NONCE_LENGTH) { "B of a data message is $NONCE_LENGTH octets, not ${nonce.size}" }
        require(registryVersion in 0..0xFFFF) { "registry version is a u16, not $registryVersion" }
    }

    /** The payload length `n = len(message) − 36` (REQ-M-42). */
    val payloadLength: Int get() = ciphertext.size

    /** The octets of the whole message, `36 + n`. */
    val length: Int get() = OVERHEAD + ciphertext.size

    /**
     * Encodes the message.
     *
     * @return the `36 + n` octets, or [DecodeError.BAD_LENGTH] if the tag is not 16 octets or the
     *     payload is over 65 535 octets (REQ-M-42)
     */
    fun encode(): Decoded<ByteArray> {
        if (tag.size != TAG_LENGTH) {
            return Decoded.Err(DecodeError.BAD_LENGTH, "tag is $TAG_LENGTH octets, not ${tag.size}")
        }
        if (ciphertext.size > Constants.MAX_PAYLOAD) {
            return Decoded.Err(
                DecodeError.BAD_LENGTH,
                "payload is ${ciphertext.size} octets, over ${Constants.MAX_PAYLOAD} (REQ-M-42)",
            )
        }
        val value =
            ByteBuffer
                .allocate(OVERHEAD + ciphertext.size)
                .order(ByteOrder.LITTLE_ENDIAN)
                .putInt(senderId.toInt())
                .putShort(registryVersion.toShort())
                .put(nonce)
                .putShort(ciphertext.size.toShort())
                .put(ciphertext)
                .put(tag)
                .array()
        return Decoded.Ok(value)
    }

    override fun equals(other: Any?): Boolean =
        other is DataMessage &&
            senderId == other.senderId &&
            registryVersion == other.registryVersion &&
            nonce.contentEquals(other.nonce) &&
            ciphertext.contentEquals(other.ciphertext) &&
            tag.contentEquals(other.tag)

    override fun hashCode(): Int {
        var result = senderId.hashCode()
        result = 31 * result + registryVersion
        result = 31 * result + nonce.contentHashCode()
        result = 31 * result + ciphertext.contentHashCode()
        result = 31 * result + tag.contentHashCode()
        return result
    }

    override fun toString(): String = "DataMessage(senderId=$senderId, registryVersion=$registryVersion, payloadLength=$payloadLength)"

    companion object {
        /** The length of the sender field, offsets 0–3. */
        const val SENDER_LENGTH = 4

        /** The length of the registry version field, offsets 4–5. */
        const val REGISTRY_VERSION_LENGTH = 2

        /** The length of the nonce field `B`, offsets 6–17 (DEF-N-1). */
        const val NONCE_LENGTH = 12

        /** The offset and length of the length field `n`, offsets 18–19. */
        const val LENGTH_OFFSET = 18

        /** The length of the length field, 2 octets. */
        const val LENGTH_FIELD = 2

        /** The length of the header, 20 octets. */
        const val HEADER_LENGTH = SENDER_LENGTH + REGISTRY_VERSION_LENGTH + NONCE_LENGTH + LENGTH_FIELD

        /** The offset of the ciphertext, 20. */
        const val CIPHERTEXT_OFFSET = HEADER_LENGTH

        /** The length of the GCM tag, 16 octets. */
        const val TAG_LENGTH = 16

        /** The octets of a data message that are not payload: 36 (REQ-K-1, DEF-M-4). */
        const val OVERHEAD = Constants.DATA_OVERHEAD

        /** The shortest data message, 36 octets: an empty payload (REQ-M-25). */
        const val MIN_LENGTH = OVERHEAD

        /** The longest data message, 36 + 65 535 (REQ-M-42). */
        const val MAX_LENGTH = OVERHEAD + Constants.MAX_PAYLOAD

        /** The message type octet of the associated data, `0x01` (REQ-C-7). */
        const val TYPE: Byte = 0x01

        /** The length of the associated data of a data message: 21 octets (REQ-M-19). */
        const val AAD_LENGTH = 21

        /**
         * Decodes a complete data message: the length test of REQ-M-42, then the fields.
         *
         * @param value the octets of the message
         * @return the message, or [DecodeError.BAD_LENGTH] when the octets do not add up to
         *     `36 + n` (REQ-M-42, REQ-M-48, REQ-M-49)
         */
        fun decode(value: ByteArray): Decoded<DataMessage> {
            if (value.size < HEADER_LENGTH) {
                return Decoded.Err(
                    DecodeError.BAD_LENGTH,
                    "data message is ${value.size} octets, under the $HEADER_LENGTH-octet header",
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
                    "data message is ${value.size} octets, not 36 + $declared = ${OVERHEAD + declared}",
                )
            }
            val header = ByteBuffer.wrap(value, 0, HEADER_LENGTH).order(ByteOrder.LITTLE_ENDIAN)
            val senderId = header.int.toUInt()
            val registryVersion = header.short.toInt() and 0xFFFF
            val nonce = ByteArray(NONCE_LENGTH).also { header.get(it) }
            header.short
            val ciphertext = value.copyOfRange(CIPHERTEXT_OFFSET, value.size - TAG_LENGTH)
            val tag = value.copyOfRange(value.size - TAG_LENGTH, value.size)
            return Decoded.Ok(DataMessage(senderId, registryVersion, nonce, ciphertext, tag))
        }

        /**
         * REQ-M-19: the 21-octet associated data of a data message, `0x01 || u32le(batteryId) ||
         * registry version(2) || u32be(wiredId) || W || length(2)`.
         *
         * @param batteryId the battery device's ID
         * @param registryVersion the battery's registry version (u16le)
         * @param wiredId the wired device's ID of the exchange (u32be)
         * @param challenge the challenge `W` of the nonce message of the exchange
         * @param length the payload length `n` (u16le)
         * @return the 21 octets
         */
        fun aad(
            batteryId: UInt,
            registryVersion: Int,
            wiredId: UInt,
            challenge: ByteArray,
            length: Int,
        ): ByteArray {
            require(challenge.size == Constants.CHALLENGE_LEN) {
                "the challenge W is ${Constants.CHALLENGE_LEN} octets, not ${challenge.size}"
            }
            return ByteBuffer
                .allocate(AAD_LENGTH)
                .order(ByteOrder.BIG_ENDIAN)
                .put(TYPE)
                .order(ByteOrder.LITTLE_ENDIAN)
                .putInt(batteryId.toInt())
                .putShort(registryVersion.toShort())
                .order(ByteOrder.BIG_ENDIAN)
                .putInt(wiredId.toInt())
                .put(challenge)
                .order(ByteOrder.LITTLE_ENDIAN)
                .putShort(length.toShort())
                .array()
        }
    }
}

/**
 * The data message in pieces (REQ-B-10, REQ-M-47): the receiver appends each piece to the octets
 * it has and counts them. The message is complete when its octets add up to `36 + n`, `n` read
 * from offset 18 once 20 octets are present.
 */
class DataMessageAssembly {
    private val buffer = ArrayList<Byte>()
    private var expected: Int? = null

    /** The octets collected so far. */
    val size: Int get() = buffer.size

    /** The number of octets the whole message has, or null while it is under 20 octets. */
    val expectedLength: Int? get() = expected

    /**
     * Appends one piece.
     *
     * @param piece the octets of the piece
     * @return [AssemblyResult.NeedMore], [AssemblyResult.Complete] or [AssemblyResult.Overrun]
     */
    fun append(piece: ByteArray): AssemblyResult<DataMessage> {
        for (octet in piece) {
            buffer.add(octet)
            if (buffer.size == DataMessage.HEADER_LENGTH) {
                val low = buffer[DataMessage.LENGTH_OFFSET].toInt() and 0xFF
                val high = buffer[DataMessage.LENGTH_OFFSET + 1].toInt() and 0xFF
                expected = DataMessage.OVERHEAD + (low or (high shl 8))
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
        val message = DataMessage.decode(bytes)
        return when (message) {
            is Decoded.Ok -> AssemblyResult.Complete(message.value)
            is Decoded.Err -> AssemblyResult.Overrun
        }
    }
}
