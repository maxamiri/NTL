// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

/**
 * The outcome values of §6.3 and §7.3 (REQ-S-8, REQ-A-9, REQ-A-10). The values are the
 * wire-level identities of §6.3 and MUST NOT be renumbered.
 *
 * `0x00`–`0x07` are the status codes; `0x0100`–`0x0104` are local outcomes that never appear in
 * a message (OI-4). `0x05` is reserved and is not produced.
 *
 * @property value the numeric value of §6.3
 */
enum class Outcome(
    val value: Int,
) {
    /** `0x00`: the ACK verified (REQ-M-34); the push is delivered. */
    OK(0x00),

    /** `0x01`: a tag fails, or a length does not fit (data message, ACK, fetched data). */
    BAD_TAG(0x01),

    /** `0x02`: the sender ID is not a registry entry of the role required. */
    UNKNOWN_DEVICE(0x02),

    /** `0x03`: no open random value: no `W` outstanding or the `W` was used (REQ-M-21 step 3). */
    BAD_STATE(0x03),

    /** `0x04`: the nonce message is not acceptable: the wired ID or the code (REQ-M-13). */
    BAD_NONCE(0x04),

    /** `0x06`: the protocol version octet of the nonce message is not `0x01` (REQ-M-16). */
    UNSUPPORTED_VERSION(0x06),

    /** `0x07`: the wired device answered "not ready" on every read the application allows (REQ-M-56). */
    NOT_READY(0x07),

    /** `0x0100`: a timer of REQ-S-9 expired. */
    TIMEOUT(0x0100),

    /** `0x0101`: the message could not be delivered; the exchange was lost. */
    DISCONNECTED(0x0101),

    /** `0x0102`: the caller cancelled the pending submission. */
    CANCELLED(0x0102),

    /** `0x0103`: the radio is unavailable: no permission, adapter error. */
    RADIO(0x0103),

    /** `0x0104`: the peer violated the spec, or the battery's own random generator failed. */
    PROTOCOL(0x0104),
    ;

    companion object {
        private val byValue: Map<Int, Outcome> = entries.associateBy { it.value }

        /**
         * The outcome with numeric value [value], or null if there is none.
         *
         * @param value the numeric value
         * @return the outcome, or null
         */
        fun fromValue(value: Int): Outcome? = byValue[value]

        /**
         * REQ-M-39: the outcome of a 1-octet refusal byte in `WAIT_ACK`. The octet is the outcome
         * (`0x01`, `0x02`, `0x03`); `0x00` or a value not in the table is the local outcome
         * [PROTOCOL].
         *
         * @param octet the octet, 0..255
         * @return the outcome
         */
        fun fromRefusalOctet(octet: Int): Outcome =
            when (octet) {
                0x01 -> BAD_TAG
                0x02 -> UNKNOWN_DEVICE
                0x03 -> BAD_STATE
                else -> PROTOCOL
            }
    }
}
