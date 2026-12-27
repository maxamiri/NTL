// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

/**
 * what one `am start` of the wired app asks of the running service.
 *
 * The activity hands every extra of `NtlExtras.ALL` to the service on each start (`doc/bench-commands.md`). The identity extras (`ntl.deviceId`, `ntl.registry`,
 * `ntl.privateKey`, `ntl.platformKey`) are read once, at the start of the session; the command
 * extras are the offer (`ntl.offerNumber`, `ntl.offerSize`) and the list of changes
 * (`ntl.changes`, `ntl.changesFile`). This class takes that decision over the four texts and
 * nothing else: it has no Android type, so that `BenchCommandTest` checks it.
 *
 * Every offer the extras name has an answer: [Offer.Given] (a negative size withdraws the offer,
 * as `WiredService.offerFor` does) or [Offer.Refused] when the texts cannot be an offer at all.
 * A refused offer is an answer too: a bench that waits for the line of its command is never
 * left without one.
 *
 * @param offer the offer the start names, or null when it names none
 * @param changes the signed list of changes, hex, or null when the start names none
 */
class BenchCommand(
    val offer: Offer?,
    val changes: String?,
) {
    /** True when the start names no command: the start line of the service is then its answer. */
    val isIdle: Boolean
        get() = offer == null && changes == null

    /**
     * One offer command of the extras (`ntl.offerNumber`, `ntl.offerSize`).
     */
    sealed class Offer {
        /**
         * An offer for the battery device `WiredService.OWN_BATTERY_ID`: the message number
         * [number] (1 to 65 534, REQ-A-23) and [size] octets (0 = "not ready"; a negative size
         * withdraws the offer).
         */
        data class Given(
            val number: Int,
            val size: Int,
        ) : Offer()

        /**
         * The extras name an offer that cannot be given. [reason] is a word of the log (`number`,
         * `size`, `state`), never the text of an extra.
         */
        data class Refused(
            val reason: String,
        ) : Offer()
    }

    companion object {
        /** REQ-K-1: the largest payload, 65 535 octets. */
        const val MAX_PAYLOAD = 65_535

        /** REQ-A-23: a message number is 1 to 65 534. */
        const val MIN_NUMBER = 1
        const val MAX_NUMBER = 65_534

        /**
         * The command of one start, from the four texts of the command extras.
         *
         * @param offerNumber the text of `ntl.offerNumber`, or null when the extra is absent
         * @param offerSize the text of `ntl.offerSize`, or null when the extra is absent
         * @param changes the text of `ntl.changes`, or null when the extra is absent
         * @param changesFile the path of `ntl.changesFile`, or null when the extra is absent
         * @param readFile the text of a file of changes (hex with blanks and lines), or null when
         *   the file cannot be read
         * @return the command
         */
        fun of(
            offerNumber: String?,
            offerSize: String?,
            changes: String?,
            changesFile: String?,
            readFile: (String) -> String?,
        ): BenchCommand =
            BenchCommand(
                offer = offerOf(offerNumber, offerSize),
                changes = textOf(changes) ?: textOf(changesFile?.let(readFile)),
            )

        /** A text that is present and not blank, or null. */
        private fun textOf(text: String?): String? = text?.takeIf { it.isNotBlank() }

        /**
         * The offer the two texts name: null when neither extra is given; a negative size
         * withdraws (the number is not used then); otherwise the number must be one of REQ-A-23
         * and the size 0 to 65 535. A size that is absent is 0 ("not ready", as `WiredService`
         * has always read it).
         */
        private fun offerOf(
            offerNumber: String?,
            offerSize: String?,
        ): Offer? {
            if (offerNumber == null && offerSize == null) {
                return null
            }
            val size =
                when (val text = offerSize?.trim()) {
                    null -> 0
                    else -> text.toIntOrNull() ?: return Offer.Refused("size")
                }
            val number = offerNumber?.trim()?.toIntOrNull()
            if (size < 0) {
                return Offer.Given(number ?: 0, size)
            }
            if (number == null || number !in MIN_NUMBER..MAX_NUMBER) {
                return Offer.Refused("number")
            }
            if (size > MAX_PAYLOAD) {
                return Offer.Refused("size")
            }
            return Offer.Given(number, size)
        }
    }
}
