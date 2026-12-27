// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import io.github.maxamiri.link.protocol.DecodeError
import io.github.maxamiri.link.protocol.Decoded
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * the plain encoding of the provisioning record (inside the sealed blob) — the round
 * trip of the two key storages and the refusals of a corrupt record.
 */
class ProvisioningBlobTest {
    private val registry =
        SharedTestData.REGISTRY
            .chunked(2)
            .map { it.toInt(16).toByte() }
            .toByteArray()

    @Test
    fun aKeyAgreementRecordRoundTripsWithoutAScalar() {
        val record = StoredProvisioning(202u, registry, KeyStorage.KEY_AGREEMENT_IN_KEYSTORE, null)
        val decoded = ProvisioningBlob.decode(ProvisioningBlob.encode(record))
        assertTrue(decoded is Decoded.Ok)
        val value = (decoded as Decoded.Ok).value
        assertEquals(202u, value.deviceId)
        assertEquals(KeyStorage.KEY_AGREEMENT_IN_KEYSTORE, value.keyStorage)
        assertArrayEquals(registry, value.registry)
        assertNull(value.scalar)
    }

    @Test
    fun aWrappedScalarRecordRoundTripsWithItsThirtyTwoOctetScalar() {
        val scalar = ByteArray(32) { (it + 1).toByte() }
        val record = StoredProvisioning(202u, registry, KeyStorage.WRAPPED_SCALAR, scalar)
        val decoded = ProvisioningBlob.decode(ProvisioningBlob.encode(record)) as Decoded.Ok
        assertEquals(KeyStorage.WRAPPED_SCALAR, decoded.value.keyStorage)
        assertArrayEquals(scalar, decoded.value.scalar)
    }

    @Test
    fun aRecordWithAnotherVersionIsRefused() {
        val bytes = ProvisioningBlob.encode(StoredProvisioning(202u, registry, KeyStorage.WRAPPED_SCALAR, ByteArray(32)))
        bytes[0] = 3
        val decoded = ProvisioningBlob.decode(bytes)
        assertTrue(decoded is Decoded.Err)
        assertEquals(DecodeError.BAD_VALUE, (decoded as Decoded.Err).error)
    }

    @Test
    fun aTruncatedRecordIsRefused() {
        val bytes = ProvisioningBlob.encode(StoredProvisioning(202u, registry, KeyStorage.WRAPPED_SCALAR, ByteArray(32)))
        val decoded = ProvisioningBlob.decode(bytes.copyOf(bytes.size - 4))
        assertTrue(decoded is Decoded.Err)
        assertEquals(DecodeError.BAD_LENGTH, (decoded as Decoded.Err).error)
    }

    @Test
    fun anUnknownKeyStorageIsRefused() {
        val bytes = ProvisioningBlob.encode(StoredProvisioning(202u, registry, KeyStorage.WRAPPED_SCALAR, ByteArray(32)))
        // version (1) + device ID (4) + registry length (2) + registry, then the key storage octet.
        bytes[7 + registry.size] = 7
        val decoded = ProvisioningBlob.decode(bytes)
        assertTrue(decoded is Decoded.Err)
        assertEquals(DecodeError.BAD_VALUE, (decoded as Decoded.Err).error)
    }

    @Test
    fun aKeyAgreementRecordWithAScalarIsRefused() {
        val bytes = ProvisioningBlob.encode(StoredProvisioning(202u, registry, KeyStorage.KEY_AGREEMENT_IN_KEYSTORE, null))
        val extended = bytes + ByteArray(32)
        val decoded = ProvisioningBlob.decode(extended)
        assertTrue(decoded is Decoded.Err)
        assertEquals(DecodeError.BAD_LENGTH, (decoded as Decoded.Err).error)
    }
}
