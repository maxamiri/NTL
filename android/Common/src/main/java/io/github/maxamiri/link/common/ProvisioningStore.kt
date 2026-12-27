// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import io.github.maxamiri.link.protocol.DecodeError
import io.github.maxamiri.link.protocol.Decoded
import java.util.Base64

/**
 * the cipher of the provisioning record. On the phone it is the non-exportable
 * AES-256-GCM key of the Android Keystore (`AndroidProvisioning`); the unit tests pass a fake.
 */
interface ProvisioningCipher {
    /**
     * Encrypts [plaintext].
     *
     * @param plaintext the record encoding
     * @return the sealed value (the IV and the tag included), or null when the platform refused
     */
    fun seal(plaintext: ByteArray): ByteArray?

    /**
     * Decrypts [sealed] and checks its tag.
     *
     * @param sealed the sealed value
     * @return the plaintext, or null when the tag does not verify or the platform refused
     */
    fun open(sealed: ByteArray): ByteArray?
}

/**
 * The small key-value store the provisioning record is kept in: the `ntl` `SharedPreferences` file
 * of the app on the phone (`PrefsProvisioningBackend`), a map in the unit tests. Strings only, so
 * that the value that reaches the disk is the sealed record in Base64.
 */
interface ProvisioningBackend {
    /**
     * Reads the value under [key].
     *
     * @param key the key
     * @return the value, or null when it is absent
     */
    fun get(key: String): String?

    /**
     * Writes [value] under [key], or deletes the key when [value] is null; durable on return.
     *
     * @param key the key
     * @param value the value, or null to delete
     * @return true when the write reached the disk
     */
    fun put(
        key: String,
        value: String?,
    ): Boolean
}

/**
 * the provisioning record **at rest**. The record — the device ID, the registry
 * (whose wired entries carry the broadcast keys, REQ-M-6, SEC-2) and, for API 26–30, the own
 * scalar — is sealed with the non-exportable AES-GCM key of the Android Keystore and kept in the
 * app's private storage in Base64. There is no other record of the provisioning on disk: the
 * bench extras of a debug build are not persisted.
 *
 * Pure: the cipher and the key-value store are interfaces (`AndroidProvisioning` passes the
 * Keystore one; `ProvisioningStoreTest` a fake).
 *
 * @param backend where the sealed record is kept
 * @param cipher the Keystore AES-GCM cipher (or the fake of the tests)
 */
class ProvisioningStore(
    private val backend: ProvisioningBackend,
    private val cipher: ProvisioningCipher,
) {
    /**
     * Seals [record] and writes it.
     *
     * @param record the provisioning record
     * @return true when the record is durable; false when the cipher refused or the write failed
     */
    fun save(record: StoredProvisioning): Boolean {
        val sealed = cipher.seal(ProvisioningBlob.encode(record)) ?: return false
        return backend.put(KEY, Base64.getEncoder().encodeToString(sealed))
    }

    /**
     * Reads and opens the stored record.
     *
     * @return the record; null when none is stored; a refusal when it is corrupt, cannot be opened
     *   (the tag of the AES-GCM key failed) or is not a valid encoding
     */
    fun load(): Decoded<StoredProvisioning>? {
        val text = backend.get(KEY) ?: return null
        val sealed =
            try {
                Base64.getDecoder().decode(text)
            } catch (e: IllegalArgumentException) {
                return Decoded.Err(DecodeError.BAD_FORMAT, "the provisioning record is not Base64")
            }
        val plain = cipher.open(sealed) ?: return Decoded.Err(DecodeError.BAD_TAG, "the provisioning record does not open")
        return ProvisioningBlob.decode(plain)
    }

    /** Deletes the stored record. */
    fun clear(): Boolean = backend.put(KEY, null)

    companion object {
        /** The key of the sealed provisioning record in the `ntl` preferences. */
        const val KEY: String = "provisioning"
    }
}
