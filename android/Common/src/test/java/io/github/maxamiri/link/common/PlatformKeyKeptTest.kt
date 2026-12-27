// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import io.github.maxamiri.link.protocol.Decoded
import io.github.maxamiri.link.protocol.KeyDerivation
import io.github.maxamiri.link.protocol.RegistryEntry
import io.github.maxamiri.link.protocol.RegistryKeeper
import io.github.maxamiri.link.protocol.RegistryUpdates
import io.github.maxamiri.link.protocol.RegistryV2
import io.github.maxamiri.link.protocol.Role
import io.github.maxamiri.link.protocol.SignedChange
import io.github.maxamiri.link.protocol.SignedChangeEntry
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.ECPrivateKeySpec

/**
 * REQ-R-14: the platform's public key is a
 * provisioned value of the set-up beside the device's own private key and is **kept** in the
 * provisioning record, for debug and release builds (the record is the one store of both).
 *
 * 1. `ProvisioningBlob` carries it: `version 2` appends the 33 octets; a record of an earlier
 *    build (`version 1`, no key) still loads and holds no key.
 * 2. An app that was restarted without extras (nothing given to `ensure`, only the store) still
 *    applies a signed change: the key comes from the record, version 5 → 6.
 */
class PlatformKeyKeptTest {
    private val registryBytes = hex(SharedTestData.REGISTRY)
    private val scalar = hex(SharedTestData.BATTERY_SCALAR)
    private val platformKey = hex(SharedTestData.PLATFORM_KEY)

    private fun hex(text: String): ByteArray = text.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private class FakeCipher : ProvisioningCipher {
        override fun seal(plaintext: ByteArray): ByteArray? =
            ByteArray(plaintext.size + 4) { i ->
                if (i < plaintext.size) (plaintext[i].toInt() xor 0x5A).toByte() else 0x7A
            }

        override fun open(sealed: ByteArray): ByteArray? {
            if (sealed.size < 4 || sealed.last() != 0x7A.toByte()) {
                return null
            }
            return ByteArray(sealed.size - 4) { (sealed[it].toInt() xor 0x5A).toByte() }
        }
    }

    private class FakeBackend : ProvisioningBackend {
        val values = LinkedHashMap<String, String>()

        override fun get(key: String): String? = values[key]

        override fun put(
            key: String,
            value: String?,
        ): Boolean {
            if (value == null) values.remove(key) else values[key] = value
            return true
        }
    }

    @Test
    fun thePlatformKeyIsInTheEncodingAndComesBackOnLoad() {
        val record = StoredProvisioning(202u, registryBytes, KeyStorage.WRAPPED_SCALAR, scalar, platformKey)
        val decoded = ProvisioningBlob.decode(ProvisioningBlob.encode(record))
        assertTrue(decoded is Decoded.Ok)
        val back = (decoded as Decoded.Ok).value
        assertEquals(ProvisioningBlob.VERSION, 2)
        assertEquals(33, back.platformPublicKey?.size)
        assertArrayEquals(platformKey, back.platformPublicKey)
        assertArrayEquals(registryBytes, back.registry)
    }

    @Test
    fun aRecordWithNoPlatformKeyIsStoredWithoutItAndComesBackNull() {
        val record = StoredProvisioning(202u, registryBytes, KeyStorage.WRAPPED_SCALAR, scalar, null)
        val back = (ProvisioningBlob.decode(ProvisioningBlob.encode(record)) as Decoded.Ok).value
        assertNull(back.platformPublicKey)
    }

    @Test
    fun anOldRecordOfVersion1WithNoKeyStillLoads() {
        // The bytes an earlier build wrote: version 1, no platform key at all.
        val old = ByteArray(7 + registryBytes.size + 1 + 32)
        old[0] = 1
        old[1] = (202 shr 24).toByte()
        old[2] = (202 shr 16).toByte()
        old[3] = (202 shr 8).toByte()
        old[4] = 202.toByte()
        old[5] = ((registryBytes.size shr 8) and 0xFF).toByte()
        old[6] = (registryBytes.size and 0xFF).toByte()
        System.arraycopy(registryBytes, 0, old, 7, registryBytes.size)
        old[7 + registryBytes.size] = KeyStorage.WRAPPED_SCALAR.code.toByte()
        System.arraycopy(scalar, 0, old, 7 + registryBytes.size + 1, 32)
        val decoded = ProvisioningBlob.decode(old)
        assertTrue("an old record without the key still loads", decoded is Decoded.Ok)
        val back = (decoded as Decoded.Ok).value
        assertEquals(202u, back.deviceId)
        assertArrayEquals(registryBytes, back.registry)
        assertArrayEquals(scalar, back.scalar)
        assertNull("the old record holds no platform key", back.platformPublicKey)
    }

    @Test
    fun aRestartedAppWithoutExtrasStillAppliesASignedChange() {
        val backend = FakeBackend()
        val first = ProvisioningStore(backend, FakeCipher())
        val saved =
            first.save(StoredProvisioning(202u, registryBytes, KeyStorage.WRAPPED_SCALAR, scalar, platformKey))
        assertTrue(saved)

        // The app restarts with nothing given: only the store is there.
        val store = ProvisioningStore(backend, FakeCipher())
        val loaded = store.load()
        assertTrue(loaded is Decoded.Ok)
        val record = (loaded as Decoded.Ok).value
        assertNotNull("the platform key is kept in the record", record.platformPublicKey)
        assertArrayEquals(platformKey, record.platformPublicKey)
        val registry = (RegistryV2.decode(record.registry) as Decoded.Ok).value
        assertEquals(5, registry.version)

        // A signed change 5 → 6 from the authority (add a battery entry 210), verified on the kept key.
        val body =
            (
                RegistryEntry(210u, Role.BATTERY, hex(Vectors.SOME_PUBLIC), ByteArray(16)).encode() as Decoded.Ok
            ).value
        val change = signed(5, 6, SignedChange.OP_ADD, body)
        val keeper =
            object : RegistryKeeper {
                var replaced: RegistryV2? = null

                override fun registry(): RegistryV2 = replaced ?: registry

                override fun replace(registry: RegistryV2): Boolean {
                    val bytes = registry.encode().let { (it as Decoded.Ok).value }
                    val durable =
                        store.save(
                            record.let { StoredProvisioning(it.deviceId, bytes, it.keyStorage, it.scalar, it.platformPublicKey) },
                        )
                    if (durable) replaced = registry
                    return durable
                }
            }
        val result = RegistryUpdates.apply(registry, listOf(change), record.platformPublicKey, keeper)
        assertEquals(io.github.maxamiri.link.protocol.Outcome.OK, result.outcome)
        assertEquals(1, result.applied)
        assertEquals(6, result.registry.version)

        // And a device whose record holds no key cannot apply the same change (REQ-R-14).
        val noKey = RegistryUpdates.apply(registry, listOf(change), null, keeper)
        assertEquals(io.github.maxamiri.link.protocol.Outcome.BAD_TAG, noKey.outcome)
        assertEquals(0, noKey.applied)
    }

    private object Vectors {
        /** A battery public key of the vectors (the wired device 101's, 33 octets compressed). */
        const val SOME_PUBLIC = "021c4e364de9b0dae6d5cfd5f1aee849548c982529a17187ef4144828db1154f24"
    }

    /** A signed change of one entry: the change list of REQ-R-16, REQ-R-15. */
    private fun signed(
        from: Int,
        to: Int,
        operation: Int,
        body: ByteArray,
    ): SignedChange {
        val entries = listOf(SignedChangeEntry(operation, body))
        val unsigned = SignedChange(from, to, entries, ByteArray(64))
        val input = unsigned.sigInput()
        val privateKey =
            KeyFactory
                .getInstance("EC")
                .generatePrivate(ECPrivateKeySpec(BigInteger(1, hex(SharedTestData.PLATFORM_SCALAR)), KeyDerivation.parameterSpec()))
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(privateKey)
        signer.update(input)
        val der = signer.sign()
        return SignedChange(from, to, entries, derToRaw(der))
    }

    /** The DER signature of the JCA to the 64-octet `r || s` of REQ-C-13. */
    private fun derToRaw(der: ByteArray): ByteArray {
        var offset = 0
        require(der[offset].toInt() and 0xFF == 0x30) { "not a DER sequence" }
        offset += 2
        val out = ByteArray(64)
        for (part in 0 until 2) {
            require(der[offset].toInt() and 0xFF == 0x02) { "not a DER integer" }
            offset += 1
            val length = der[offset].toInt() and 0xFF
            offset += 1
            val value = BigInteger(1, der.copyOfRange(offset, offset + length))
            offset += length
            val bytes = value.toByteArray()
            val start = if (bytes.size > 32) bytes.size - 32 else 0
            val padded = ByteArray(32)
            System.arraycopy(bytes, start, padded, 32 - (bytes.size - start), bytes.size - start)
            System.arraycopy(padded, 0, out, part * 32, 32)
        }
        return out
    }
}
