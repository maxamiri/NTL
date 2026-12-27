// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TC-33 at spec 1.0.0: the nonce messages the battery refuses (REQ-M-13):
 * (a) the message of V1 with the last code octet flipped → `BAD_NONCE`;
 * (b) the message of V1 with version octet `0x05` → `UNSUPPORTED_VERSION`;
 * (c) the message of V1 with the wired ID field 102 → `BAD_NONCE`;
 * (d) a 12-octet message → `PROTOCOL`;
 * (e) the message of V1 with the code of another challenge → `BAD_NONCE`;
 * (f) a 28-octet message → `PROTOCOL`.
 * In every case the session ends the exchange, sends no data message, keeps the payload no longer
 * pending and stores nothing (nothing of an exchange is stored).
 */
class Tc33NonceFrameRefusalTest {
    private val v1 = Vectors.vector("V1")
    private val kbc = Vectors.kBc

    private val refused =
        listOf(
            "a" to (hex("0100000065010203040506070803e26e8cd230b3b1") to Outcome.BAD_NONCE),
            "b" to (hex("0500000065010203040506070803e26e8cd230b3b0") to Outcome.UNSUPPORTED_VERSION),
            "c" to (hex("0100000066010203040506070803e26e8cd230b3b0") to Outcome.BAD_NONCE),
            "d" to (hex("0100000065a1b2c3d4e5f607") to Outcome.PROTOCOL),
            "e" to (hex("01000000650102030405060708941a1f575c92dd22") to Outcome.BAD_NONCE),
            "f" to (hex("0100000065010203040506070803e26e8cd230b3b0d29a03ad1e01cc13") to Outcome.PROTOCOL),
        )

    private fun validate(bytes: ByteArray): Validation = NonceMessage.validate(bytes, Vectors.wiredId, kbc)

    /** A battery session driven from a submission to READ_NONCE (REQ-S-4). */
    private fun inReadNonce(): BatteryFixture {
        val fixture = BatteryFixture()
        fixture.session.beginSubmit(Vectors.vector("V2").pushPayload)
        fixture.session.onEvent(acceptedBroadcast())
        fixture.session.onEvent(BatteryEvent.Connected)
        fixture.session.onEvent(BatteryEvent.MtuNegotiated(247))
        fixture.session.onEvent(BatteryEvent.ServicesDiscovered(true))
        assertEquals(BatteryState.READ_NONCE, fixture.session.state)
        return fixture
    }

    @Test
    fun tc33_everyMessageOfTheRowIsRefusedWithItsOutcome() {
        for ((name, pair) in refused) {
            val (bytes, expected) = pair
            val validation = validate(bytes)
            assertTrue("case $name", validation is Validation.Refused)
            assertEquals("case $name", expected, (validation as Validation.Refused).outcome)
            val fixture = inReadNonce()
            val commands = fixture.session.handle(BatteryEvent.ReadResponse(bytes))
            val outcomes = commands.filterIsInstance<BatteryCommand.ReportOutcome>()
            assertEquals("case $name", 1, outcomes.size)
            assertEquals("case $name", expected, outcomes.single().outcome)
            assertEquals("case $name", BatteryState.END_EXCHANGE, fixture.session.state)
            assertTrue("case $name", commands.none { it is BatteryCommand.WriteDataPiece })
            assertFalse("case $name", fixture.session.pending)
            assertEquals("case $name", 0, fixture.session.retryCount(Vectors.wiredId))
        }
    }

    @Test
    fun tc33_nothingIsStoredOfARefusedMessage() {
        // 1.0.0: the battery stores nothing of an exchange; a refused nonce
        // message leaves no stored value and the next submission of the same size goes through.
        for ((name, pair) in refused) {
            val (bytes, _) = pair
            val fixture = inReadNonce()
            fixture.session.handle(BatteryEvent.ReadResponse(bytes))
            assertTrue("case $name: an outcome was reported", fixture.session.outcome != null)
            assertEquals("case $name", BatteryState.END_EXCHANGE, fixture.session.state)
            assertFalse("case $name", fixture.session.pending)
        }
    }

    @Test
    fun tc33_aMessageOfAnotherLengthIsProtocolAndNotBadNonce() {
        assertEquals(Validation.Refused(Outcome.PROTOCOL), validate(ByteArray(20)))
        assertEquals(Validation.Refused(Outcome.PROTOCOL), validate(ByteArray(22)))
        assertEquals(Validation.Refused(Outcome.PROTOCOL), validate(v1.nonceMessage + byteArrayOf(0)))
        assertEquals(Validation.Refused(Outcome.PROTOCOL), validate(v1.nonceMessage.copyOf(20)))
    }

    @Test
    fun tc33_anAllZeroWIsNotSpecialOnTheBatterySide() {
        // The message is valid under K_bc: an all-zero W is a challenge like any other (the check
        // of an all-zero W from the generator is the wired device's, REQ-C-12).
        val zeroW = ByteArray(8)
        val message = NonceMessage(0x01, Vectors.wiredId, zeroW, NonceMessage.code(kbc, Vectors.wiredId, zeroW).ok())
        val accepted = validate(message.encode())
        assertTrue(accepted is Validation.Accepted)
        assertArrayEquals(zeroW, (accepted as Validation.Accepted).message.challenge)
        assertEquals("01000000650000000000000000dad9a6da9609eea8", message.encode().toHex())
    }
}
