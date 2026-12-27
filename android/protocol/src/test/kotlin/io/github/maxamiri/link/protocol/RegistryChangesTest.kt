// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The signed registry change and the list of changes (TC-87 … TC-93, TC-105, REQ-R-15 … REQ-R-22):
 * the size of a change, the order of application (stop at the first failure), the store in one
 * commit, the list a far-behind battery device is served.
 */
class RegistryChangesTest {
    private val v6 = Vectors.vector("V6").fetchedPayload

    @Test
    fun tc87_theSizesOfAChangeAre141_125And75Octets() {
        assertEquals(141, signedChange(5, 6, SignedChange.OP_ADD, wiredEntryBody(102u)).length)
        assertEquals(125, signedChange(5, 6, SignedChange.OP_ADD, batteryEntryBody(303u)).length)
        assertEquals(75, signedChange(5, 6, SignedChange.OP_REMOVE, removeBody(303u)).length)
        val changes = SignedChange.parseList(v6).ok()
        assertEquals(125, changes[0].length)
        assertEquals(141, changes[1].length)
    }

    @Test
    fun tc87_theV6ListIsAppliedFrom5To7() {
        val keys = DemoKeys(version = 5)
        val result = RegistryUpdates.apply(keys.registry(), SignedChange.parseList(v6).ok(), Vectors.platformPublicKey, keys)
        assertEquals(Outcome.OK, result.outcome)
        assertEquals(2, result.applied)
        assertEquals(7, result.registry.version)
        assertEquals(4, result.registry.entries.size)
        assertEquals(Role.BATTERY, result.registry.lookup(303u, Role.BATTERY)?.role)
        assertEquals(Role.WIRED, result.registry.lookup(102u, Role.WIRED)?.role)
        assertEquals(7, keys.registry().version)
    }

    @Test
    fun tc88_aBitFlippedInTheSignedInputOrTheSignatureFailsTheChange() {
        val changes = SignedChange.parseList(v6).ok()
        val input = changes[0].sigInput().copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        assertEquals(false, RegistryUpdates.verify(Vectors.platformPublicKey, input, changes[0].signature))
        val signature = changes[0].signature.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        assertEquals(false, RegistryUpdates.verify(Vectors.platformPublicKey, changes[0].sigInput(), signature))
        val corrupted = SignedChange(changes[0].from, changes[0].to, changes[0].entries, signature)
        val keys = DemoKeys(version = 5)
        val result = RegistryUpdates.apply(keys.registry(), listOf(corrupted), Vectors.platformPublicKey, keys)
        assertEquals(Outcome.BAD_TAG, result.outcome)
        assertEquals(0, result.applied)
        assertEquals(5, result.registry.version)
    }

    @Test
    fun tc89_aChangeSkippedReorderedOrRepeatedAppliesNothing() {
        val changes = SignedChange.parseList(v6).ok()
        val skipped = DemoKeys(version = 6)
        val r1 = RegistryUpdates.apply(skipped.registry(), changes, Vectors.platformPublicKey, skipped)
        assertEquals(Outcome.BAD_STATE, r1.outcome)
        assertEquals(0, r1.applied)
        assertEquals(6, r1.registry.version)
        val reordered = DemoKeys(version = 5)
        val r2 = RegistryUpdates.apply(reordered.registry(), listOf(changes[1], changes[0]), Vectors.platformPublicKey, reordered)
        assertEquals(Outcome.BAD_STATE, r2.outcome)
        assertEquals(0, r2.applied)
        assertEquals(5, r2.registry.version)
        val repeated = DemoKeys(version = 5)
        val r3 = RegistryUpdates.apply(repeated.registry(), listOf(changes[0], changes[0]), Vectors.platformPublicKey, repeated)
        assertEquals(Outcome.BAD_STATE, r3.outcome)
        assertEquals(1, r3.applied)
        assertEquals(6, r3.registry.version)
    }

    @Test
    fun tc90_theChangeAppliedBeforeAFailingOneIsKept() {
        val changes = SignedChange.parseList(v6).ok()
        val signature = changes[1].signature.copyOf().also { it[10] = (it[10].toInt() xor 0x01).toByte() }
        val corrupted = SignedChange(changes[1].from, changes[1].to, changes[1].entries, signature)
        val keys = DemoKeys(version = 5)
        val result = RegistryUpdates.apply(keys.registry(), listOf(changes[0], corrupted), Vectors.platformPublicKey, keys)
        assertEquals(Outcome.BAD_TAG, result.outcome)
        assertEquals(1, result.applied)
        assertEquals(6, result.registry.version)
        assertEquals(1, keys.commits)
    }

    @Test
    fun tc91_aStoreFailureAtTheSecondChangeLeavesVersion6() {
        val changes = SignedChange.parseList(v6).ok()
        var commits = 0
        val keeper =
            object : RegistryKeeper {
                var current: RegistryV2 = demoRegistry(5)

                override fun registry(): RegistryV2 = current

                override fun replace(registry: RegistryV2): Boolean {
                    commits += 1
                    if (commits == 2) {
                        return false
                    }
                    current = registry
                    return true
                }
            }
        val result = RegistryUpdates.apply(keeper.registry(), changes, Vectors.platformPublicKey, keeper)
        assertEquals(Outcome.BAD_STATE, result.outcome)
        assertEquals(1, result.applied)
        assertEquals(6, keeper.registry().version)
        val firstFails =
            object : RegistryKeeper {
                override fun registry(): RegistryV2 = demoRegistry(5)

                override fun replace(registry: RegistryV2): Boolean = false
            }
        val failed = RegistryUpdates.apply(firstFails.registry(), changes, Vectors.platformPublicKey, firstFails)
        assertEquals(0, failed.applied)
        assertEquals(5, firstFails.registry().version)
    }

    @Test
    fun tc92_aWiredDeviceAt7HoldsTheChangesAndServesABatteryAt5() {
        val fixture = WiredFixture(keys = DemoKeys(version = 5, ownPrivate = Vectors.wiredPrivate))
        assertEquals(Outcome.OK, fixture.session.giveRegistryChanges(v6))
        assertEquals(7, fixture.keys.registry().version)
        assertEquals(2, fixture.session.heldChangeCount)
    }

    @Test
    fun aChangeOfSeveralEntriesAppliesAllOfThemInOneCommit() {
        val keys = DemoKeys(version = 5)
        val change =
            signedChange(
                5,
                6,
                SignedChangeEntry(SignedChange.OP_REPLACE, wiredEntryBody(101u)),
                SignedChangeEntry(SignedChange.OP_REMOVE, removeBody(202u)),
                SignedChangeEntry(SignedChange.OP_ADD, batteryEntryBody(303u)),
            )
        assertEquals(6 + 71 + 5 + 55 + 64, change.length)
        assertEquals(3, change.count)
        val result = RegistryUpdates.apply(keys.registry(), listOf(change), Vectors.platformPublicKey, keys)
        assertEquals(Outcome.OK, result.outcome)
        assertEquals(1, result.applied)
        assertEquals(1, keys.commits)
        assertEquals(6, result.registry.version)
        assertEquals(listOf(101u, 303u), result.registry.entries.map { it.deviceId })
        assertEquals(Role.WIRED, result.registry.lookup(101u, Role.WIRED)?.role)
        assertEquals(Role.BATTERY, result.registry.lookup(303u, Role.BATTERY)?.role)
        assertEquals(null, result.registry.lookup(202u, Role.BATTERY))
    }

    @Test
    fun anImpossibleEntryFirstInTheMiddleOrLastAppliesNothingAndTheStoreIsNotCalled() {
        val firstImpossible =
            signedChange(
                5,
                6,
                SignedChangeEntry(SignedChange.OP_ADD, batteryEntryBody(101u)),
                SignedChangeEntry(SignedChange.OP_REMOVE, removeBody(202u)),
                SignedChangeEntry(SignedChange.OP_ADD, batteryEntryBody(303u)),
            )
        val middleImpossible =
            signedChange(
                5,
                6,
                SignedChangeEntry(SignedChange.OP_REPLACE, wiredEntryBody(101u)),
                SignedChangeEntry(SignedChange.OP_REMOVE, removeBody(250u)),
                SignedChangeEntry(SignedChange.OP_ADD, batteryEntryBody(303u)),
            )
        val lastImpossible =
            signedChange(
                5,
                6,
                SignedChangeEntry(SignedChange.OP_REPLACE, wiredEntryBody(101u)),
                SignedChangeEntry(SignedChange.OP_REMOVE, removeBody(202u)),
                SignedChangeEntry(SignedChange.OP_REPLACE, batteryEntryBody(303u)),
            )
        for (change in listOf(firstImpossible, middleImpossible, lastImpossible)) {
            assertEquals(3, change.count)
            val keys = DemoKeys(version = 5)
            val before = keys.registry()
            val result = RegistryUpdates.apply(before, listOf(change), Vectors.platformPublicKey, keys)
            assertEquals(Outcome.BAD_STATE, result.outcome)
            assertEquals(0, result.applied)
            assertEquals(0, keys.commits)
            assertEquals(5, result.registry.version)
            assertEquals(before, result.registry)
            assertEquals(before, keys.registry())
        }
    }

    @Test
    fun aStoreThatRefusesAppliesNothingOfTheChange() {
        val keys = DemoKeys(version = 5)
        keys.commitFails = true
        val change =
            signedChange(
                5,
                6,
                SignedChangeEntry(SignedChange.OP_REPLACE, wiredEntryBody(101u)),
                SignedChangeEntry(SignedChange.OP_ADD, batteryEntryBody(303u)),
            )
        val result = RegistryUpdates.apply(keys.registry(), listOf(change), Vectors.platformPublicKey, keys)
        assertEquals(Outcome.BAD_STATE, result.outcome)
        assertEquals(0, result.applied)
        assertEquals(0, keys.commits)
        assertEquals(5, result.registry.version)
        assertEquals(5, keys.registry().version)
        assertEquals(2, keys.registry().entries.size)
    }

    @Test
    fun entriesOutOfOrderOrTheSameDeviceTwiceAreBadState() {
        val outOfOrder =
            signedChange(
                5,
                6,
                SignedChangeEntry(SignedChange.OP_REMOVE, removeBody(202u)),
                SignedChangeEntry(SignedChange.OP_REPLACE, wiredEntryBody(101u)),
            )
        val twice =
            signedChange(
                5,
                6,
                SignedChangeEntry(SignedChange.OP_REMOVE, removeBody(202u)),
                SignedChangeEntry(SignedChange.OP_REPLACE, batteryEntryBody(202u)),
            )
        for (change in listOf(outOfOrder, twice)) {
            val keys = DemoKeys(version = 5)
            val result = RegistryUpdates.apply(keys.registry(), listOf(change), Vectors.platformPublicKey, keys)
            assertEquals(Outcome.BAD_STATE, result.outcome)
            assertEquals(0, result.applied)
            assertEquals(0, keys.commits)
            assertEquals(5, keys.registry().version)
        }
    }

    @Test
    fun aCountOfZeroATooLargeCountAndATruncatedChangeAreRefused() {
        val good = signedChange(5, 6, SignedChange.OP_REMOVE, removeBody(202u)).encode()
        assertEquals(75, good.size)
        val countZero =
            good.copyOf().also {
                it[4] = 0
                it[5] = 0
            }
        val countTooLarge =
            good.copyOf().also {
                it[4] = 2
                it[5] = 0
            }
        val truncated = good.copyOfRange(0, good.size - 1)
        for (bytes in listOf(countZero, countTooLarge, truncated)) {
            assertTrue(SignedChange.parseList(bytes) is Decoded.Err)
        }
    }

    @Test
    fun aChangeOfSeveralHundredEntriesAppliesInOneStep() {
        val entries =
            (0 until 400).map { index ->
                SignedChangeEntry(SignedChange.OP_ADD, batteryEntryBody(1000u + index.toUInt()))
            }
        val change = signedChange(5, 6, *entries.toTypedArray())
        assertEquals(6 + 400 * 55 + 64, change.length)
        assertEquals(400, change.count)
        val keys = DemoKeys(version = 5)
        val result = RegistryUpdates.apply(keys.registry(), listOf(change), Vectors.platformPublicKey, keys)
        assertEquals(Outcome.OK, result.outcome)
        assertEquals(1, result.applied)
        assertEquals(1, keys.commits)
        assertEquals(6, result.registry.version)
        assertEquals(402, result.registry.entries.size)
        assertEquals(1000u, result.registry.entries[2].deviceId)
        assertEquals(
            1399u,
            result.registry.entries
                .last()
                .deviceId,
        )
    }

    private fun sendDataFromBattery(
        session: WiredSession,
        payload: ByteArray,
        b: ByteArray,
        w: ByteArray,
        registryVersion: Int,
    ): List<WiredCommand> {
        val sealed = Aead.sealData(Vectors.kBw, b, Vectors.batteryId, registryVersion, Vectors.wiredId, w, payload).ok()
        return session.handle(WiredEvent.MessageReceived("peer", MessageKind.DATA, sealed.encode().ok()))
    }

    @Test
    fun tc92_theAckOfABatteryAt5Carries65535AndTheFetchTheList() {
        val n = Vectors.vector("V4").n ?: throw AssertionError("V4 has no N")
        val fixture = WiredFixture(random = FakeRandom.of(challengeOfV1(), n))
        assertEquals(Outcome.OK, fixture.session.giveRegistryChanges(v6))
        fixture.session.setMtu(247)
        fixture.session.handle(WiredEvent.ExchangeOpened("peer"))
        fixture.session.handle(WiredEvent.Requested("peer"))
        val push = Vectors.vector("V2").pushPayload
        val ackCommands = sendDataFromBattery(fixture.session, push, nonceBOfV1(), challengeOfV1(), 5)
        val ack = ackCommands.filterIsInstance<WiredCommand.SendNotification>().single().value
        assertEquals(18, ack.size)
        assertEquals(65535, AckMessage.decode(ack).ok().messageNumber)
        val pieces = ArrayList<ByteArray>()
        while (true) {
            val read = fixture.session.handle(WiredEvent.Requested("peer"))
            val piece = read.filterIsInstance<WiredCommand.RespondRead>().singleOrNull()?.value ?: break
            pieces.add(piece)
        }
        val fetched = FetchedData.decode(Pieces.join(pieces)).ok()
        val opened = Aead.openFetched(Vectors.kWb, fetched, Vectors.wiredId, Vectors.batteryId, nonceBOfV1(), 65535).ok()
        assertTrue(opened.contentEquals(v6))
    }

    @Test
    fun tc92_aBatteryAt7IsNotOfferedAnUpdate() {
        val fixture = WiredFixture(random = FakeRandom.of(challengeOfV1()))
        assertEquals(Outcome.OK, fixture.session.giveRegistryChanges(v6))
        fixture.session.setMtu(247)
        fixture.session.handle(WiredEvent.ExchangeOpened("peer"))
        fixture.session.handle(WiredEvent.Requested("peer"))
        val push = Vectors.vector("V2").pushPayload
        val commands = sendDataFromBattery(fixture.session, push, nonceBOfV1(), challengeOfV1(), 7)
        val ack = commands.filterIsInstance<WiredCommand.SendNotification>().single().value
        assertEquals(0, AckMessage.decode(ack).ok().messageNumber)
        val read = fixture.session.handle(WiredEvent.Requested("peer"))
        assertTrue(read.none { it is WiredCommand.RespondRead })
    }

    @Test
    fun tc105_aBatteryAt2Gets464OfThe465ChangesAndTheRestInTheNextExchange() {
        val changes = ArrayList<SignedChange>(465)
        for (index in 0 until 465) {
            val from = 2 + index
            changes.add(signedChange(from, from + 1, SignedChange.OP_ADD, wiredEntryBody(1000u + index.toUInt())))
        }
        val keys = DemoKeys(version = 2)
        for (change in changes) {
            val result = RegistryUpdates.apply(keys.registry(), listOf(change), Vectors.platformPublicKey, keys)
            assertEquals(Outcome.OK, result.outcome)
        }
        assertEquals(467, keys.registry().version)
        val fixture =
            WiredFixture(
                keys = DemoKeys(version = 2),
                random = FakeRandom.of(challengeOfV1(), Vectors.vector("V4").n ?: ByteArray(12)),
            )
        val list = changes.fold(ByteArray(0)) { acc, change -> acc + change.encode() }
        assertEquals(Outcome.OK, fixture.session.giveRegistryChanges(list))
        assertEquals(465, fixture.session.heldChangeCount)
        assertEquals(467, fixture.keys.registry().version)
        val first = RegistryUpdates.apply(demoRegistry(2), changes.take(464), Vectors.platformPublicKey, DemoKeys(version = 2))
        assertEquals(464, first.applied)
        assertEquals(466, first.registry.version)
        assertEquals(65424, changes.take(464).sumOf { it.length })
        assertTrue(changes.sumOf { it.length } > Constants.MAX_PAYLOAD)
        val single = RegistryUpdates.apply(demoRegistry(466), changes.drop(464), Vectors.platformPublicKey, DemoKeys(version = 466))
        assertEquals(1, single.applied)
        assertEquals(467, single.registry.version)
    }
}
