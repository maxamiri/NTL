// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import io.github.maxamiri.link.protocol.DecodeError
import io.github.maxamiri.link.protocol.Decoded
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/**
 * the provisioning record at rest — sealed with the cipher before it reaches the
 * preferences, opened on load, and the migration of a clear record an earlier debug build left.
 */
class ProvisioningStoreTest {
    private val registry =
        SharedTestData.REGISTRY
            .chunked(2)
            .map { it.toInt(16).toByte() }
            .toByteArray()

    private val scalar =
        SharedTestData.BATTERY_SCALAR
            .chunked(2)
            .map { it.toInt(16).toByte() }
            .toByteArray()

    /** A reversible stand-in for the Keystore AES-GCM cipher: a key byte and a 4-byte tag. */
    private class FakeCipher : ProvisioningCipher {
        var refuse: Boolean = false

        override fun seal(plaintext: ByteArray): ByteArray? {
            if (refuse) {
                return null
            }
            val out = ByteArray(plaintext.size + TAG)
            for (index in plaintext.indices) {
                out[index] = (plaintext[index].toInt() xor KEY).toByte()
            }
            for (index in 0 until TAG) {
                out[plaintext.size + index] = (plaintext.size + index).toByte()
            }
            return out
        }

        override fun open(sealed: ByteArray): ByteArray? {
            if (sealed.size < TAG) {
                return null
            }
            val size = sealed.size - TAG
            for (index in 0 until TAG) {
                if (sealed[size + index] != (size + index).toByte()) {
                    return null
                }
            }
            return ByteArray(size) { (sealed[it].toInt() xor KEY).toByte() }
        }

        private companion object {
            private const val KEY = 0x5A
            private const val TAG = 4
        }
    }

    private class FakeBackend : ProvisioningBackend {
        val values = LinkedHashMap<String, String>()

        override fun get(key: String): String? = values[key]

        override fun put(
            key: String,
            value: String?,
        ): Boolean {
            if (value == null) {
                values.remove(key)
            } else {
                values[key] = value
            }
            return true
        }
    }

    private fun store(
        backend: FakeBackend = FakeBackend(),
        cipher: FakeCipher = FakeCipher(),
    ): Pair<ProvisioningStore, FakeBackend> = ProvisioningStore(backend, cipher) to backend

    @Test
    fun theRecordRoundTripsSealed() {
        val (store, backend) = store()
        val record = StoredProvisioning(202u, registry, KeyStorage.WRAPPED_SCALAR, scalar)
        assertTrue(store.save(record))
        val text = backend.values[ProvisioningStore.KEY]!!
        assertFalse(text.contains(SharedTestData.REGISTRY, ignoreCase = true))
        assertFalse(text.contains(SharedTestData.BATTERY_SCALAR, ignoreCase = true))
        val loaded = store.load() as Decoded.Ok
        assertEquals(202u, loaded.value.deviceId)
        assertEquals(KeyStorage.WRAPPED_SCALAR, loaded.value.keyStorage)
        assertArrayEquals(registry, loaded.value.registry)
        assertArrayEquals(scalar, loaded.value.scalar)
    }

    @Test
    fun aKeyAgreementRecordIsStoredWithoutAScalar() {
        val (store, backend) = store()
        assertTrue(store.save(StoredProvisioning(202u, registry, KeyStorage.KEY_AGREEMENT_IN_KEYSTORE, null)))
        val loaded = store.load() as Decoded.Ok
        assertEquals(KeyStorage.KEY_AGREEMENT_IN_KEYSTORE, loaded.value.keyStorage)
        assertNull(loaded.value.scalar)
        assertFalse(backend.values[ProvisioningStore.KEY]!!.contains(SharedTestData.BATTERY_SCALAR, ignoreCase = true))
    }

    @Test
    fun aRecordThatDoesNotOpenIsRefused() {
        val (store, backend) = store()
        assertTrue(store.save(StoredProvisioning(202u, registry, KeyStorage.WRAPPED_SCALAR, scalar)))
        val text = backend.values[ProvisioningStore.KEY]!!
        val bytes = Base64.getDecoder().decode(text)
        bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 0xFF).toByte()
        backend.values[ProvisioningStore.KEY] = Base64.getEncoder().encodeToString(bytes)
        val loaded = store.load()
        assertTrue(loaded is Decoded.Err)
        assertEquals(DecodeError.BAD_TAG, (loaded as Decoded.Err).error)
    }

    @Test
    fun noRecordIsNullAndClearDeletesIt() {
        val (store, backend) = store()
        assertNull(store.load())
        assertTrue(store.save(StoredProvisioning(202u, registry, KeyStorage.KEY_AGREEMENT_IN_KEYSTORE, null)))
        assertTrue(store.clear())
        assertNull(store.load())
        assertTrue(backend.values.isEmpty())
    }

    @Test
    fun aCipherThatRefusesStoresNothing() {
        val backend = FakeBackend()
        val cipher = FakeCipher().apply { refuse = true }
        val store = ProvisioningStore(backend, cipher)
        assertFalse(store.save(StoredProvisioning(202u, registry, KeyStorage.WRAPPED_SCALAR, scalar)))
        assertTrue(backend.values.isEmpty())
    }
}
