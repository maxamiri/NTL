// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The vectors V1 … V6 of `conformance.md` §2.1, read from the JSON file, the keys of §2.1, the
 * negatives of §2.3 and the pieces of V3.
 */
class NtlVectorsTest {
    @Test
    fun theVectorFileIsSpec700() {
        assertEquals("1.0.0", Vectors.spec)
        assertEquals("01", Vectors.protocolVersion)
        assertEquals(listOf("V1", "V2", "V3", "V4", "V5", "V6", "V7"), Vectors.names)
    }

    @Test
    fun theKeysOfTheDemoPairAreTheKeysOfTheFile() {
        val z =
            KeyDerivation
                .agree(
                    privateKeyOf(Vectors.batteryPrivate),
                    KeyDerivation.publicKeyFromCompressed(Vectors.wiredPublicKey).ok(),
                ).ok()
        assertArrayEquals(Vectors.z, z)
        assertArrayEquals(Vectors.prk, KeyDerivation.hkdfExtract(ByteArray(32), z))
        val keys = KeyDerivation.directionalKeys(z).ok()
        assertArrayEquals(Vectors.kBw, keys.kBW)
        assertArrayEquals(Vectors.kWb, keys.kWB)
        assertArrayEquals(
            Vectors.z,
            KeyDerivation
                .agree(
                    privateKeyOf(Vectors.wiredPrivate),
                    KeyDerivation.publicKeyFromCompressed(Vectors.batteryPublicKey).ok(),
                ).ok(),
        )
    }

    @Test
    fun theInfoStringsAre13OctetsAndReadNtlV7() {
        assertEquals("NTL-v1 B-to-W", KeyDerivation.INFO_BW_TEXT)
        assertEquals("NTL-v1 W-to-B", KeyDerivation.INFO_WB_TEXT)
        assertEquals(13, KeyDerivation.INFO_BW_TEXT.toByteArray(Charsets.US_ASCII).size)
        assertEquals(13, KeyDerivation.INFO_WB_TEXT.toByteArray(Charsets.US_ASCII).size)
    }

    @Test
    fun theBroadcastAndTheNonceMessageOfEveryVector() {
        for (name in Vectors.names) {
            val v = Vectors.vector(name)
            val record = LocationRecord(Vectors.wiredId, Vectors.time, Vectors.latitudeE4, Vectors.longitudeE4)
            assertArrayEquals(name, v.broadcast, Advert.encodeWithKey(record, Vectors.kBc).ok())
            assertArrayEquals(name, v.nonceCodeInput, NonceMessage.codeInput(Vectors.wiredId, v.w))
            val code = NonceMessage.code(Vectors.kBc, Vectors.wiredId, v.w).ok()
            val message = NonceMessage(Constants.PROTOCOL_VERSION, Vectors.wiredId, v.w, code)
            assertArrayEquals(name, v.nonceMessage, message.encode())
        }
    }

    @Test
    fun theDataMessageAndTheAckOfEveryVector() {
        for (name in Vectors.names) {
            val v = Vectors.vector(name)
            val aad = DataMessage.aad(Vectors.batteryId, v.registryVersion, Vectors.wiredId, v.w, v.pushPayload.size)
            assertArrayEquals(name, v.dataAad, aad)
            val sealed = Aead.sealData(Vectors.kBw, v.b, Vectors.batteryId, v.registryVersion, Vectors.wiredId, v.w, v.pushPayload).ok()
            assertArrayEquals(name, v.data, sealed.encode().ok())
            val decoded = DataMessage.decode(v.data).ok()
            assertEquals(name, v.pushPayload.size, decoded.payloadLength)
            assertArrayEquals(name, v.pushPayload, Aead.openData(Vectors.kBw, decoded, Vectors.wiredId, v.w).ok())
            assertArrayEquals(name, v.ackAad, AckMessage.aad(Vectors.wiredId, v.w, Aead.sha256(v.pushPayload), v.messageNumber))
            val ack = Aead.sealAck(Vectors.kWb, v.b, Vectors.wiredId, v.w, v.pushPayload, v.messageNumber).ok()
            assertArrayEquals(name, v.ack, ack.encode().ok())
            assertTrue(name, Aead.verifyAck(Vectors.kWb, v.b, Vectors.wiredId, v.w, v.pushPayload, AckMessage.decode(v.ack).ok()))
        }
    }

    @Test
    fun theFetchedDataAndTheLastAckOfV4AndV5() {
        for (name in listOf("V4", "V5")) {
            val v = Vectors.vector(name)
            val n = v.n ?: throw AssertionError("$name has no N")
            val fetchedAad = FetchedData.aad(Vectors.wiredId, Vectors.batteryId, v.b, v.messageNumber, v.fetchedPayload.size)
            assertArrayEquals(name, v.fetchedAad, fetchedAad)
            val fetched =
                Aead
                    .sealFetched(
                        Vectors.kWb,
                        n,
                        Vectors.wiredId,
                        Vectors.batteryId,
                        v.b,
                        v.messageNumber,
                        v.fetchedPayload,
                    ).ok()
            assertArrayEquals(name, v.fetchedMessage, fetched.encode().ok())
            val decoded = FetchedData.decode(v.fetchedMessage ?: ByteArray(0)).ok()
            assertArrayEquals(
                name,
                v.fetchedPayload,
                Aead.openFetched(Vectors.kWb, decoded, Vectors.wiredId, Vectors.batteryId, v.b, v.messageNumber).ok(),
            )
            assertEquals(name, v.fetchedPayload.isEmpty(), decoded.notReady)
            assertArrayEquals(name, v.ack8Aad, LastAck.aad(Vectors.batteryId, v.b, Aead.sha256(v.fetchedPayload)))
            val lastAck = LastAck.seal(Vectors.kBw, n, Vectors.batteryId, v.b, v.fetchedPayload).ok()
            assertArrayEquals(name, v.ack8, lastAck)
            assertTrue(name, LastAck.verify(Vectors.kBw, n, Vectors.batteryId, v.b, v.fetchedPayload, lastAck))
        }
    }

    @Test
    fun thePiecesOfV3AreTheDataMessageCutAt64() {
        val v = Vectors.vector("V3")
        assertEquals(64, v.pieceSize)
        val pieces = Pieces.cut(v.data, 64)
        assertEquals(3, pieces.size)
        for (index in pieces.indices) {
            assertArrayEquals("piece $index", v.pieces[index], pieces[index])
        }
        assertEquals(64, pieces[0].size)
        assertEquals(64, pieces[1].size)
        assertEquals(58, pieces[2].size)
        assertArrayEquals(v.data, Pieces.join(pieces))
    }

    @Test
    fun everyVectorMessageLengthIsTheSizeTable() {
        for (name in Vectors.names) {
            val v = Vectors.vector(name)
            assertEquals(24, v.broadcast.size)
            assertEquals(21, v.nonceMessage.size)
            assertEquals(36 + v.pushPayload.size, v.data.size)
            assertEquals(18, v.ack.size)
        }
    }

    @Test
    fun theNegativesOfTheBroadcastFailTheCodeCheck() {
        val cases = Vectors.negatives.filter { it.message == "broadcast" }
        assertEquals(5, cases.size)
        for (case in cases) {
            val verdict = Advert.accept(case.changed, BroadcastKeys(Vectors.kBc))
            assertNotEquals(case.case, Verdict.ACCEPT, verdict)
            assertTrue(case.case, verdict == Verdict.BAD_MAC || verdict == Verdict.UNKNOWN_DEVICE)
        }
    }

    @Test
    fun theNegativesOfTheNonceMessageAreRefused() {
        val cases = Vectors.negatives.filter { it.message == "nonceMessage" }
        assertEquals(4, cases.size)
        for (case in cases) {
            val checked = NonceMessage.validate(case.changed, Vectors.wiredId, Vectors.kBc)
            assertTrue(case.case, checked is Validation.Refused)
        }
    }

    @Test
    fun theNegativesOfTheDataMessageFailTheTagCheck() {
        val v = Vectors.vector("V2")
        val cases = Vectors.negatives.filter { it.message == "data" }
        assertEquals(6, cases.size)
        for (case in cases) {
            val decoded = DataMessage.decode(case.changed)
            val failed =
                decoded is Decoded.Err ||
                    Aead.openData(Vectors.kBw, (decoded as Decoded.Ok).value, Vectors.wiredId, v.w) is Decoded.Err
            assertTrue(case.case, failed)
        }
    }

    @Test
    fun theNegativesOfTheAckFailTheTagCheck() {
        val v = Vectors.vector("V2")
        val cases = Vectors.negatives.filter { it.message == "ack" }
        assertEquals(2, cases.size)
        for (case in cases) {
            val ack = AckMessage.decode(case.changed).ok()
            assertFalse(case.case, Aead.verifyAck(Vectors.kWb, v.b, Vectors.wiredId, v.w, v.pushPayload, ack))
        }
    }

    @Test
    fun theNegativesOfTheFetchedDataAndTheLastAckFailTheTagCheck() {
        val v = Vectors.vector("V4")
        val n = v.n ?: throw AssertionError("V4 has no N")
        val fetchedCases = Vectors.negatives.filter { it.message == "fetchedMessage" }
        assertEquals(4, fetchedCases.size)
        for (case in fetchedCases) {
            val decoded = FetchedData.decode(case.changed)
            val failed =
                decoded is Decoded.Err ||
                    Aead.openFetched(
                        Vectors.kWb,
                        (decoded as Decoded.Ok).value,
                        Vectors.wiredId,
                        Vectors.batteryId,
                        v.b,
                        v.messageNumber,
                    ) is Decoded.Err
            assertTrue(case.case, failed)
        }
        val ack8Cases = Vectors.negatives.filter { it.message == "ack8" }
        assertEquals(1, ack8Cases.size)
        for (case in ack8Cases) {
            assertFalse(case.case, LastAck.verify(Vectors.kBw, n, Vectors.batteryId, v.b, v.fetchedPayload, case.changed))
        }
    }

    @Test
    fun theNegativesOfTheSignedChangeFailTheSignatureCheck() {
        val case = Vectors.negatives.last { it.message == "signedChange" }
        assertFalse(
            RegistryUpdates.verify(Vectors.platformPublicKey, case.changed, signedChangeSignature()),
        )
        val signatureCase = Vectors.negatives.last { it.field == "signature" }
        assertFalse(
            RegistryUpdates.verify(Vectors.platformPublicKey, signedChangeSigInput(), signatureCase.changed),
        )
    }

    @Test
    fun tc107_theChangeOfV7HoldsFourEntriesAndAppliesInOneStep() {
        val v7 = Vectors.vector("V7")
        val before = RegistryV2.decode(v7.registryBefore ?: throw AssertionError("V7 has no registryBefore")).ok()
        assertEquals(7, before.version)
        assertEquals(258, v7.registryBefore?.size)
        val changes = SignedChange.parseList(v7.fetchedPayload).ok()
        assertEquals(1, changes.size)
        val change = changes.single()
        assertEquals(7, change.from)
        assertEquals(8, change.to)
        assertEquals(4, change.count)
        assertEquals(272, change.length)
        assertEquals(223, change.sigInput().size)
        assertEquals(listOf(102u, 303u, 404u, 405u), change.entries.map { it.deviceId })
        assertEquals(
            listOf(SignedChange.OP_REPLACE, SignedChange.OP_REMOVE, SignedChange.OP_ADD, SignedChange.OP_ADD),
            change.entries.map { it.operation },
        )
        val asFile = v7.changes.single()
        assertArrayEquals(asFile.change, change.change)
        assertArrayEquals(asFile.sigInput, change.sigInput())
        assertArrayEquals(asFile.signature, change.signature)
        assertArrayEquals(asFile.signed, change.encode())
        val keeper = RegistryKeeperOf(before)
        val result = RegistryUpdates.apply(before, changes, Vectors.platformPublicKey, keeper)
        assertEquals(Outcome.OK, result.outcome)
        assertEquals(1, result.applied)
        assertEquals(1, keeper.commits)
        assertEquals(8, result.registry.version)
        assertArrayEquals(v7.registryAfter, result.registry.encode().ok())
        assertEquals(before.lookup(101u, Role.WIRED), result.registry.lookup(101u, Role.WIRED))
        assertNotNull(result.registry.lookup(102u, Role.WIRED))
        assertNotEquals(before.lookup(102u, Role.WIRED), result.registry.lookup(102u, Role.WIRED))
        assertNull(result.registry.lookup(303u, Role.BATTERY))
        assertNotNull(result.registry.lookup(404u, Role.BATTERY))
        assertNotNull(result.registry.lookup(405u, Role.WIRED))
    }

    @Test
    fun tc108_everyNegativeCaseOfV7IsRefusedAtItsOwnRuleAndLeavesTheRegistryAt7() {
        val v7 = Vectors.vector("V7")
        val before = RegistryV2.decode(v7.registryBefore ?: throw AssertionError("V7 has no registryBefore")).ok()
        val cases = Vectors.negativesV7
        assertEquals(7, cases.size)
        assertEquals(setOf("signature", "count", "order", "duplicate", "operation"), cases.map { it.rule }.toSet())
        for (case in cases) {
            assertEquals(case.case, "fail", case.expected)
            assertEquals(case.case, 7, case.registryVersionAfter)
            // the file's own facts: the six cases that are not the signature are signed correctly
            assertEquals(
                case.case,
                case.signatureVerifies,
                RegistryUpdates.verify(Vectors.platformPublicKey, case.sigInput, case.signature),
            )
            val keeper = RegistryKeeperOf(before)
            val parsed = SignedChange.parseList(case.signed)
            val outcome =
                if (parsed is Decoded.Err) {
                    Outcome.BAD_STATE
                } else {
                    RegistryUpdates.apply(before, parsed.ok(), Vectors.platformPublicKey, keeper).outcome
                }
            val expected = if (case.rule == "signature") Outcome.BAD_TAG else Outcome.BAD_STATE
            assertEquals(case.case, expected, outcome)
            assertEquals(case.case, 0, keeper.commits)
            assertArrayEquals(case.case, before.encode().ok(), keeper.registry().encode().ok())
        }
    }

    /** A store that starts from the registry it is given and counts its one atomic commit (REQ-R-18). */
    private class RegistryKeeperOf(
        private var current: RegistryV2,
    ) : RegistryKeeper {
        var commits: Int = 0
            private set

        override fun registry(): RegistryV2 = current

        override fun replace(registry: RegistryV2): Boolean {
            commits += 1
            current = registry
            return true
        }
    }

    private fun signedChangeSigInput(): ByteArray = signedChangeOfV6().sigInput()

    private fun signedChangeSignature(): ByteArray = signedChangeOfV6().signature

    private fun signedChangeOfV6(): SignedChange {
        val payload = Vectors.vector("V6").fetchedPayload
        return SignedChange.parseList(payload).ok().first()
    }

    /** A lookup that answers the demo broadcast key for the demo wired device only. */
    private class BroadcastKeys(
        private val key: ByteArray,
    ) : BroadcastKeyLookup {
        override fun broadcastKeyOf(deviceId: UInt): ByteArray? = if (deviceId == Vectors.wiredId) key else null
    }
}
