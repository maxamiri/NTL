// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

/**
 * The refusal byte (DEF-M-6, §3.8): one octet, a status code of §6.3, sent by the wired device
 * when it refuses a data message. It has no tag, no nonce and no type octet (REQ-M-38).
 */
object Refusal {
    /** The length of the refusal byte, 1 octet (DEF-M-6). */
    const val LENGTH = 1

    /** `0x01` `BAD_TAG`: the check failed (REQ-M-21 step 1, step 4; REQ-M-48). */
    const val BAD_TAG = 0x01

    /** `0x02` `UNKNOWN_DEVICE`: the battery ID is not a battery entry of the registry. */
    const val UNKNOWN_DEVICE = 0x02

    /** `0x03` `BAD_STATE`: no open random value (REQ-M-21 step 3). */
    const val BAD_STATE = 0x03

    /**
     * Encodes the refusal byte of [outcome]; only `0x01`, `0x02` and `0x03` are sent.
     *
     * @param outcome one of `BAD_TAG`, `UNKNOWN_DEVICE`, `BAD_STATE`
     * @return the single octet
     */
    fun encode(outcome: Outcome): ByteArray =
        when (outcome) {
            Outcome.BAD_TAG -> byteArrayOf(BAD_TAG.toByte())
            Outcome.UNKNOWN_DEVICE -> byteArrayOf(UNKNOWN_DEVICE.toByte())
            Outcome.BAD_STATE -> byteArrayOf(BAD_STATE.toByte())
            else -> throw IllegalArgumentException("$outcome is not a refusal byte (REQ-M-38)")
        }

    /**
     * REQ-M-39: the outcome of a 1-octet refusal byte. `0x00` or a value not in the table is the
     * local outcome [Outcome.PROTOCOL].
     *
     * @param value the octet received
     * @return the outcome
     */
    fun decode(value: ByteArray): Outcome {
        if (value.size != LENGTH) {
            return Outcome.PROTOCOL
        }
        return Outcome.fromRefusalOctet(value[0].toInt() and 0xFF)
    }
}
