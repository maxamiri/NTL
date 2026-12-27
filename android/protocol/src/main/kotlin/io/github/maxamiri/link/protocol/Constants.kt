// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

/**
 * The constants of REQ-K-1 (spec §6.4), in one place of the protocol core, with the names of the
 * specification, and the constants of the BLE binding (REQ-G-19, `gatt.md` §5.3).
 *
 * Spec 1.0.0: the protocol version octet is `0x01` (DEF-14); the challenge `W` is 8 octets, a
 * nonce `B`, `N` 12 octets; a data message carries 36 octets that are not payload (DEF-M-4) and a
 * fetched-data message 30 (DEF-M-8); the largest payload is 65 535 octets on every binding
 * (REQ-M-42).
 */
object Constants {
    /** The specification version this code implements (doc/implementing.md §2.6). */
    const val SPEC_VERSION: String = "1.0.0"

    /** Exchanges a wired device serves at a time (REQ-K-1, REQ-B-7). */
    const val MAX_SESSIONS: Int = 1

    /** Nonce messages a wired device issues in one exchange (REQ-K-1, REQ-N-13). */
    const val MAX_NONCE_ISSUES_PER_EXCHANGE: Int = 1

    /** Octets of the challenge `W` (REQ-K-1, DEF-N-2). */
    const val CHALLENGE_LEN: Int = 8

    /** Octets of a nonce `B`, `N` (REQ-K-1, DEF-N-1). */
    const val NONCE_LEN: Int = 12

    /** Octets of a data message that are not payload: 36 (REQ-K-1, DEF-M-4). */
    const val DATA_OVERHEAD: Int = 36

    /** Octets of a fetched-data message that are not payload: 30 (REQ-K-1, DEF-M-8). */
    const val FETCH_OVERHEAD: Int = 30

    /** The largest payload of the push and of the fetch (REQ-K-1, REQ-M-42). */
    const val MAX_PAYLOAD: Int = 65535

    /** The largest message number of an application payload (REQ-K-1, DEF-16). */
    const val MAX_APP_MESSAGE_NUMBER: Int = 65534

    /** The message number of a registry update (REQ-K-1, DEF-16). */
    const val REGISTRY_UPDATE_MESSAGE_NUMBER: Int = 65535

    /** The protocol version octet of the nonce message, `0x01` (REQ-K-1, DEF-14). */
    const val PROTOCOL_VERSION: Int = 0x01

    /** The required minimum ATT MTU (REQ-G-19, REQ-M-28). */
    const val MIN_MTU: Int = 67

    /** The ATT attribute value limit (REQ-G-19, REQ-M-29). */
    const val MAX_ATTRIBUTE_VALUE: Int = 512

    /** The largest piece at the largest MTU: `maxPiece(515)` (REQ-G-19, REQ-BC-6). */
    const val MAX_PIECE: Int = 512

    /** The largest piece at the smallest MTU: `maxPiece(67)` (REQ-G-19, REQ-M-29). */
    const val MAX_PIECE_AT_MIN_MTU: Int = 64

    /**
     * REQ-M-27: the largest piece of the BLE binding: `maxPiece(MTU) = min(MTU − 3, 512)`.
     *
     * @param mtu the negotiated ATT MTU
     * @return the largest number of octets of a message in one piece
     */
    fun maxPiece(mtu: Int): Int = minOf(mtu - 3, MAX_PIECE)

    /**
     * doc/implementing.md §2.6: the start-up line of an implementation of this version — the
     * specification version and the numbers of REQ-K-1 by which a reader tells two versions apart.
     */
    fun startupLine(): String =
        (
            "spec $SPEC_VERSION NTL_PROTOCOL_VERSION 0x%02x NTL_CHALLENGE_LEN %d NTL_NONCE_LEN %d " +
                "NTL_DATA_OVERHEAD %d NTL_FETCH_OVERHEAD %d NTL_MAX_PAYLOAD %d"
        ).format(
            PROTOCOL_VERSION,
            CHALLENGE_LEN,
            NONCE_LEN,
            DATA_OVERHEAD,
            FETCH_OVERHEAD,
            MAX_PAYLOAD,
        )
}
