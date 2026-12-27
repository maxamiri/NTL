// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * The nonce message of spec 1.0.0 (DEF-M-2, §3.3): 21 octets, `u8(protocol version) ||
 * u32be(wiredId) || W(8) || code(8)`. There is no length prefix, no epoch and no battery ID.
 *
 * The code is the first 8 octets of `AES-128-CMAC(K_bc, 0x04 || first 13 octets)` under the
 * broadcast key `K_bc` of the wired device (REQ-M-41).
 *
 * @property version the protocol version octet, `0x01` (DEF-14, REQ-B-4)
 * @property wiredId the wired device's ID, u32be (DEF-3)
 * @property challenge the challenge `W` of this exchange, 8 octets (DEF-N-2)
 * @property code the 8 octets of the code (REQ-M-41)
 */
class NonceMessage(
    val version: Int,
    val wiredId: UInt,
    challenge: ByteArray,
    code: ByteArray,
) {
    /** The 8 octets of the challenge `W`. */
    val challenge: ByteArray = challenge.copyOf()

    /** The 8 octets of the code. */
    val code: ByteArray = code.copyOf()

    init {
        require(challenge.size == CHALLENGE_LENGTH) {
            "the challenge W of a nonce message is $CHALLENGE_LENGTH octets, not ${challenge.size}"
        }
        require(code.size == CODE_LENGTH) { "the code of a nonce message is $CODE_LENGTH octets, not ${code.size}" }
    }

    /**
     * Encodes the nonce message as its 21 octets.
     *
     * @return the 21 octets
     */
    fun encode(): ByteArray =
        ByteBuffer
            .allocate(LENGTH)
            .order(ByteOrder.BIG_ENDIAN)
            .put(version.toByte())
            .putInt(wiredId.toInt())
            .put(challenge)
            .put(code)
            .array()

    override fun equals(other: Any?): Boolean {
        if (other !is NonceMessage) {
            return false
        }
        return version == other.version &&
            wiredId == other.wiredId &&
            challenge.contentEquals(other.challenge) &&
            code.contentEquals(other.code)
    }

    override fun hashCode(): Int {
        var result = version
        result = 31 * result + wiredId.hashCode()
        result = 31 * result + challenge.contentHashCode()
        result = 31 * result + code.contentHashCode()
        return result
    }

    /** No octet of the code is printed: it is a MAC and is not logged either (REQ-A-19). */
    override fun toString(): String =
        "NonceMessage(version=$version, wiredId=$wiredId, challenge=${challenge.size} octets, code=${code.size} octets)"

    companion object {
        /** The length of a nonce message (DEF-M-2). */
        const val LENGTH = 21

        /** The length of the challenge `W`, 8 octets (DEF-N-2). */
        const val CHALLENGE_LENGTH = 8

        /** The length of the code, 8 octets (REQ-M-41). */
        const val CODE_LENGTH = 8

        /** The message type octet of the code input, `0x04`; it is not transmitted. */
        const val CODE_INPUT_TYPE: Byte = 0x04

        /** The length of the code input, 14 octets (REQ-M-41). */
        const val CODE_INPUT_LENGTH = 14

        /** The offset of the version octet, 0. */
        const val VERSION_OFFSET = 0

        /** The offset of the wired ID, 1. */
        const val WIRED_ID_OFFSET = 1

        /** The offset of the challenge `W`, 5. */
        const val CHALLENGE_OFFSET = 5

        /** The offset of the code, 13. */
        const val CODE_OFFSET = 13

        /**
         * Decodes a nonce message from exactly 21 octets.
         *
         * @param bytes the octets read from the nonce / fetch characteristic
         * @return the message, or [DecodeError.BAD_LENGTH] if the length is not exactly 21
         */
        fun decode(bytes: ByteArray): Decoded<NonceMessage> {
            if (bytes.size != LENGTH) {
                return Decoded.Err(
                    DecodeError.BAD_LENGTH,
                    "nonce message is $LENGTH octets, not ${bytes.size}",
                )
            }
            val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
            val version = buffer.get().toInt() and 0xFF
            val wiredId = buffer.int.toUInt()
            val challenge = ByteArray(CHALLENGE_LENGTH).also { buffer.get(it) }
            val code = ByteArray(CODE_LENGTH).also { buffer.get(it) }
            return Decoded.Ok(NonceMessage(version, wiredId, challenge, code))
        }

        /**
         * REQ-M-13: the checks the battery device makes on a nonce message, in the order of the
         * requirement; the first failing test is the outcome.
         *
         * 1. length 21 octets → otherwise `PROTOCOL`;
         * 2. the version octet `0x01` → otherwise `UNSUPPORTED_VERSION`;
         * 3. the wired ID = [expectedWiredId] → otherwise `BAD_NONCE`;
         * 4. the code of REQ-M-41 under [broadcastKey], all 8 octets in constant time →
         *    otherwise `BAD_NONCE`.
         *
         * @param bytes the octets read
         * @param expectedWiredId the device ID of the wired device of the exchange
         * @param broadcastKey the `K_bc` of that wired device's registry entry
         * @return the message, or the outcome of the first failing test
         */
        fun validate(
            bytes: ByteArray,
            expectedWiredId: UInt,
            broadcastKey: ByteArray,
        ): Validation {
            if (bytes.size != LENGTH) {
                return Validation.Refused(Outcome.PROTOCOL)
            }
            val message = (decode(bytes) as Decoded.Ok).value
            if (message.version != Constants.PROTOCOL_VERSION) {
                return Validation.Refused(Outcome.UNSUPPORTED_VERSION)
            }
            if (message.wiredId != expectedWiredId) {
                return Validation.Refused(Outcome.BAD_NONCE)
            }
            val expected = code(broadcastKey, expectedWiredId, message.challenge)
            if (expected !is Decoded.Ok || !Aead.constantTimeEquals(expected.value, message.code)) {
                return Validation.Refused(Outcome.BAD_NONCE)
            }
            return Validation.Accepted(message)
        }

        /**
         * REQ-M-41: the 14-octet code input, `0x04 || u8(0x01) || u32be(wiredId) || W(8)`.
         *
         * @param wiredId the wired device's own ID, u32be
         * @param challenge the challenge `W` of this message
         * @return the 14 octets
         */
        fun codeInput(
            wiredId: UInt,
            challenge: ByteArray,
        ): ByteArray {
            require(challenge.size == CHALLENGE_LENGTH) {
                "the challenge W is $CHALLENGE_LENGTH octets, not ${challenge.size}"
            }
            return ByteBuffer
                .allocate(CODE_INPUT_LENGTH)
                .order(ByteOrder.BIG_ENDIAN)
                .put(CODE_INPUT_TYPE)
                .put(Constants.PROTOCOL_VERSION.toByte())
                .putInt(wiredId.toInt())
                .put(challenge)
                .array()
        }

        /**
         * REQ-M-41: `code = AES-128-CMAC(K_bc, codeInput)[0..7]`.
         *
         * @param broadcastKey `K_bc` of the wired device's registry entry
         * @param wiredId the wired device's own ID
         * @param challenge the challenge `W` of the message
         * @return the 8 octets of the code, or the refusal of the CMAC
         */
        fun code(
            broadcastKey: ByteArray,
            wiredId: UInt,
            challenge: ByteArray,
        ): Decoded<ByteArray> = Cmac.mac8(broadcastKey, codeInput(wiredId, challenge))
    }
}

/** The result of the checks of REQ-M-13 on a nonce message. */
sealed interface Validation {
    /** The message passed every check. */
    data class Accepted(
        val message: NonceMessage,
    ) : Validation

    /** The first check that failed, with its outcome. */
    data class Refused(
        val outcome: Outcome,
    ) : Validation
}
