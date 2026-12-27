// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * the decision over the command extras of one `am start` of the wired app
 * ([BenchCommand]) — the offer (`ntl.offerNumber`, `ntl.offerSize`), its withdrawal
 * (a negative size, as `WiredService.offerFor` does), the refusal of an offer that the extras
 * cannot name, and the list of changes (`ntl.changes`, `ntl.changesFile`).
 */
class BenchCommandTest {
    private fun command(
        number: String? = null,
        size: String? = null,
        changes: String? = null,
        file: String? = null,
        fileText: String? = null,
    ): BenchCommand =
        BenchCommand.of(
            offerNumber = number,
            offerSize = size,
            changes = changes,
            changesFile = file,
            readFile = { fileText },
        )

    @Test
    fun aStartWithNoneOfTheCommandExtrasIsIdle() {
        val command = command()
        assertTrue(command.isIdle)
        assertNull(command.offer)
        assertNull(command.changes)
    }

    @Test
    fun anOfferOfNumberAndSizeIsGiven() {
        val offer = command(number = "7", size = "12").offer
        assertEquals(BenchCommand.Offer.Given(7, 12), offer)
        assertFalse(command(number = "7", size = "12").isIdle)
    }

    @Test
    fun theLimitsOfAnOfferAreTheOnesOfTheSpec() {
        assertEquals(BenchCommand.Offer.Given(1, 0), command(number = "1", size = "0").offer)
        assertEquals(
            BenchCommand.Offer.Given(65_534, 65_535),
            command(number = "65534", size = "65535").offer,
        )
        // REQ-A-23: a number is 1 to 65 534.
        assertEquals(BenchCommand.Offer.Refused("number"), command(number = "0", size = "12").offer)
        assertEquals(BenchCommand.Offer.Refused("number"), command(number = "65535", size = "12").offer)
        assertEquals(BenchCommand.Offer.Refused("number"), command(number = "seven", size = "12").offer)
        assertEquals(BenchCommand.Offer.Refused("number"), command(size = "12").offer)
        // REQ-K-1: a payload is 0 to 65 535 octets.
        assertEquals(BenchCommand.Offer.Refused("size"), command(number = "7", size = "65536").offer)
        assertEquals(BenchCommand.Offer.Refused("size"), command(number = "7", size = "12x").offer)
        assertEquals(BenchCommand.Offer.Refused("size"), command(number = "7", size = "").offer)
    }

    @Test
    fun anOfferWithoutASizeIsTheNotReadyOffer() {
        // WiredService has always read an absent size as 0 ("not ready", REQ-A-23)
        assertEquals(BenchCommand.Offer.Given(7, 0), command(number = "7").offer)
    }

    @Test
    fun aNegativeSizeWithdrawsTheOfferWithoutANumber() {
        assertEquals(BenchCommand.Offer.Given(7, -1), command(number = "7", size = "-1").offer)
        assertEquals(BenchCommand.Offer.Given(0, -1), command(size = "-1").offer)
        assertEquals(BenchCommand.Offer.Given(0, -65535), command(size = "-65535").offer)
        // a withdrawal names no payload, so the number is not judged
        assertEquals(BenchCommand.Offer.Given(99_999, -1), command(number = "99999", size = "-1").offer)
        assertEquals(BenchCommand.Offer.Given(0, -1), command(number = "seven", size = "-1").offer)
    }

    @Test
    fun theChangesComeFromTheExtraOrFromItsFile() {
        assertEquals("a0b1", command(changes = "a0b1").changes)
        assertEquals("a0b1", command(file = "/tmp/changes.hex", fileText = "a0b1").changes)
        // the extra wins over the file
        assertEquals("ffff", command(changes = "ffff", file = "/tmp/changes.hex", fileText = "a0b1").changes)
        // blank texts name no command
        assertNull(command(changes = "  ").changes)
        assertNull(command(file = "/tmp/changes.hex", fileText = "  ").changes)
        // a file that cannot be read names no command and no refusal either
        assertNull(command(file = "/tmp/changes.hex", fileText = null).changes)
        assertTrue(command(file = "/tmp/changes.hex", fileText = null).isIdle)
    }

    @Test
    fun anOfferAndAChangesListAreTwoCommandsOfOneStart() {
        val command = command(number = "7", size = "12", changes = "a0b1")
        assertEquals(BenchCommand.Offer.Given(7, 12), command.offer)
        assertEquals("a0b1", command.changes)
        assertFalse(command.isIdle)
    }
}
