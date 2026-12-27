// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-35 at spec 1.0.0: one nonce message per exchange (REQ-N-13): the first read of the nonce
 * characteristic is answered with the 21-octet nonce message of the drawn `W`; a second read in
 * the same exchange is `ATT_ERROR_RSP` `0x80`, issues no message and draws no second `W`. The
 * count is the constant `MAX_NONCE_ISSUES_PER_EXCHANGE = 1`.
 *
 * A read after an exchange has ended is a new exchange with a new `W`.
 */
class Tc35OneNoncePerConnectionTest {
    private val peer = "AA:BB:CC:DD:EE:FF"
    private val second = "BB:BB:BB:BB:BB:BB"
    private val v1 = Vectors.vector("V1")
    private val v2 = Vectors.vector("V2")

    private fun wiredFixture(vararg w: ByteArray): WiredFixture = WiredFixture(random = FakeRandom.of(*w))

    @Test
    fun tc35_theFirstReadIssuesTheFrameAndTheSecondReadIsRefused() {
        val fixture = wiredFixture(v1.w)
        val wired = fixture.session
        wired.handle(WiredEvent.ExchangeOpened(peer))
        val first = wired.handle(WiredEvent.Requested(peer))
        val message = first.filterIsInstance<WiredCommand.RespondRead>().single().value
        assertArrayEquals(v1.nonceMessage, message)
        assertArrayEquals(v1.w, NonceMessage.decode(message).ok().challenge)
        assertEquals(21, message.size)
        assertEquals(WiredState.NONCE_ISSUED, wired.state)
        assertEquals(1, fixture.random.draws)

        val secondRead = wired.handle(WiredEvent.Requested(peer))
        assertEquals(
            listOf<WiredCommand>(WiredCommand.AttErrorResponse(peer, 0x80)),
            secondRead.filterNot { it is WiredCommand.StartTimer || it is WiredCommand.CancelTimer },
        )
        assertTrue(secondRead.none { it is WiredCommand.RespondRead })
        assertEquals(1, fixture.random.draws)
        assertArrayEquals(v1.w, wired.record(peer)?.outstandingW)
        assertEquals(WiredState.NONCE_ISSUED, wired.state)
    }

    @Test
    fun tc35_aReadWithNoRequesterOnASecondConnectionIsRefused() {
        // 1.0.0: the exchange of the first connection is closed (ExchangeClosed) and a new
        // connection is a new exchange: its first read draws a new W and is served, and its
        // second read is 0x80 again.
        val fixture = wiredFixture(v1.w, v2.w)
        val wired = fixture.session
        wired.handle(WiredEvent.ExchangeOpened(peer))
        wired.handle(WiredEvent.Requested(peer))
        wired.handle(WiredEvent.ExchangeClosed(peer))
        assertEquals(WiredState.BROADCASTING, wired.state)
        wired.handle(WiredEvent.ExchangeOpened(second))
        val commands = wired.handle(WiredEvent.Requested(second))
        val message = commands.filterIsInstance<WiredCommand.RespondRead>().single().value
        assertEquals(21, message.size)
        assertArrayEquals(v2.w, NonceMessage.decode(message).ok().challenge)
        assertEquals(2, fixture.random.draws)
        val again = wired.handle(WiredEvent.Requested(second))
        assertEquals(
            listOf<WiredCommand>(WiredCommand.AttErrorResponse(second, 0x80)),
            again.filterNot { it is WiredCommand.StartTimer || it is WiredCommand.CancelTimer },
        )
    }

    @Test
    fun tc35_theCapIsTheConstantOfReqK9() {
        // REQ-N-13: one nonce message per exchange; the constant.
        assertEquals(1, Constants.MAX_NONCE_ISSUES_PER_EXCHANGE)
        val fixture = wiredFixture(v1.w)
        val wired = fixture.session
        wired.handle(WiredEvent.ExchangeOpened(peer))
        assertEquals(1, wired.handle(WiredEvent.Requested(peer)).filterIsInstance<WiredCommand.RespondRead>().size)
        assertEquals(0, wired.handle(WiredEvent.Requested(peer)).filterIsInstance<WiredCommand.RespondRead>().size)
        assertEquals(1, fixture.random.draws)
    }
}
