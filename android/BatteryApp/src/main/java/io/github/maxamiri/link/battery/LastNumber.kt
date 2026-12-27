// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import io.github.maxamiri.link.protocol.Outcome

/**
 * REQ-A-25: the application keeps only the message number it received last and does not want
 * that one, so a payload is not taken twice when the last ACK was lost; a lower number, for
 * example after the numbers have started again at 1, is wanted. A payload counts as received
 * only when its fetch was `OK` (REQ-A-26).
 *
 * Pure: no Android type, unit-tested ([LastNumberTest]). Held in memory while the service lives.
 */
class LastNumber {
    private var last = 0

    /**
     * REQ-A-25: whether the payload the ACK announces is wanted; asked before the read. Exactly
     * the number received last is not.
     *
     * @param number the message number the ACK carries (`1` to `65 534`)
     * @return false for the payload the application received last
     */
    fun wants(number: Int): Boolean = number != last

    /**
     * REQ-A-25, REQ-A-26: the application received the payload of [number], or not: a payload
     * counts as received only when its fetch was `OK`.
     *
     * @param outcome the outcome of the fetch
     * @param number the message number of the fetch
     */
    fun received(
        outcome: Outcome,
        number: Int,
    ) {
        if (outcome != Outcome.OK || number !in 1..MAX_APPLICATION_NUMBER) return
        last = number
    }

    private companion object {
        const val MAX_APPLICATION_NUMBER = 65_534
    }
}
