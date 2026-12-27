// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import io.github.maxamiri.link.protocol.DecodeError
import io.github.maxamiri.link.protocol.Decoded
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * where the own private key is held at rest.
 *
 * * [KEY_AGREEMENT_IN_KEYSTORE] — the non-exportable P-256 key agreement key imported into the
 *   Android Keystore (`PURPOSE_AGREE_KEY`, API 31+). The registered record carries **no** scalar:
 *   only the Keystore alias does. The `KeyAgreement` is done by the Keystore.
 * * [WRAPPED_SCALAR] — API 26–30, or a phone where the import of a provisioned key does not work
 *   with `KeyAgreement`. The 32-octet scalar is inside the sealed provisioning record, which is
 *   encrypted with the non-exportable AES-256-GCM key of the Android Keystore (`ntl-provisioning`,
 *   see `AndroidProvisioning`): the scalar is never in clear in the app's files.
 */
enum class KeyStorage(
    val code: Int,
) {
    /** API 31+: the key of the Android Keystore, used for the agreement by handle. */
    KEY_AGREEMENT_IN_KEYSTORE(0),

    /** API 26–30 (or import refused): the scalar, sealed with the Keystore AES-GCM key. */
    WRAPPED_SCALAR(1),
}

/**
 * One provisioning record: the device's own ID, the registry file and how the own private key is
 * held (`KeyStorage`).
 *
 * The record is never written in clear: [ProvisioningStore] seals its [ProvisioningBlob] encoding
 * with the non-exportable AES-256-GCM key of the Android Keystore. What is secret in it: the
 * **broadcast keys** of the wired registry entries (REQ-M-6, SEC-2: the registry that leaks exposes
 * them) and, in [KeyStorage.WRAPPED_SCALAR], the own private scalar. The device IDs, public keys
 * and service UUIDs of the registry are public (SEC-2) but are sealed with the rest.
 *
 * @property deviceId the own device ID (DEF-3)
 * @property registry the registry file as provisioned (DEF-R-1)
 * @property keyStorage where the own private key is held
 * @property scalar the own private scalar, 32 octets, only for [KeyStorage.WRAPPED_SCALAR] (else
 *     null) — inside the sealed record; never written in clear and zeroed when the caller is done
 * @property platformPublicKey the platform's public key of REQ-R-14, 33 octets compressed, kept
 *     for the life of the registry ; null for a record
 *     provisioned without the key (REQ-R-14: such a registry is usable and no update can be
 *     applied to it) and for a record of encoding version 1
 */
class StoredProvisioning(
    val deviceId: UInt,
    val registry: ByteArray,
    val keyStorage: KeyStorage,
    val scalar: ByteArray?,
    val platformPublicKey: ByteArray? = null,
) {
    init {
        require(keyStorage == KeyStorage.KEY_AGREEMENT_IN_KEYSTORE || scalar != null) {
            "a wrapped scalar provisioning carries its scalar"
        }
    }
}

/**
 * the encoding of a [StoredProvisioning] **inside** the sealed record. Pure: the
 * cipher is applied by [ProvisioningStore]; the unit tests (`ProvisioningBlobTest`) check the
 * round trip and the refusals.
 */
object ProvisioningBlob {
    /** The version of the plain encoding, one octet: the platform's public key is in it. */
    const val VERSION: Int = 2

    /** The version of the encoding without the platform's public key (records of earlier builds). */
    const val VERSION_WITHOUT_PLATFORM_KEY: Int = 1

    /** The length of the P-256 private scalar, 32 octets. */
    const val SCALAR_LENGTH: Int = 32

    /** The length of the compressed platform public key of REQ-R-14, 33 octets. */
    const val PLATFORM_KEY_LENGTH: Int = 33

    private const val HEADER_LENGTH = 7

    /**
     * Encodes [record].
     *
     * @param record the record
     * @return `version u8 | deviceId u32be | registryLength u16be | registry | keyStorage u8 | [scalar] |
     *     platformKeyFlag u8 | [33 octets]`
     */
    fun encode(record: StoredProvisioning): ByteArray {
        val scalar = record.scalar
        val scalarBytes = if (record.keyStorage == KeyStorage.WRAPPED_SCALAR) scalar ?: ByteArray(0) else ByteArray(0)
        val platformKey = record.platformPublicKey
        require(platformKey == null || platformKey.size == PLATFORM_KEY_LENGTH) {
            "the platform public key is $PLATFORM_KEY_LENGTH octets, not ${platformKey?.size}"
        }
        val keyBytes = if (platformKey != null) 1 + PLATFORM_KEY_LENGTH else 1
        val buffer =
            ByteBuffer
                .allocate(HEADER_LENGTH + record.registry.size + 1 + scalarBytes.size + keyBytes)
                .order(ByteOrder.BIG_ENDIAN)
        buffer.put(VERSION.toByte())
        buffer.putInt(record.deviceId.toInt())
        buffer.putShort(record.registry.size.toShort())
        buffer.put(record.registry)
        buffer.put(record.keyStorage.code.toByte())
        buffer.put(scalarBytes)
        if (platformKey != null) {
            buffer.put(1)
            buffer.put(platformKey)
        } else {
            buffer.put(0)
        }
        return buffer.array()
    }

    /**
     * Decodes a plain encoding.
     *
     * @param bytes the plain encoding
     * @return the record, or the refusal
     */
    fun decode(bytes: ByteArray): Decoded<StoredProvisioning> {
        if (bytes.size < HEADER_LENGTH + 1) {
            return Decoded.Err(DecodeError.BAD_LENGTH, "provisioning record is ${bytes.size} octets")
        }
        val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
        val version = buffer.get().toInt() and 0xFF
        if (version != VERSION && version != VERSION_WITHOUT_PLATFORM_KEY) {
            return Decoded.Err(DecodeError.BAD_VALUE, "provisioning record version is $version")
        }
        val deviceId = buffer.int.toUInt()
        val registryLength = buffer.short.toInt() and 0xFFFF
        if (buffer.remaining() < registryLength + 1) {
            return Decoded.Err(DecodeError.BAD_LENGTH, "the registry length $registryLength exceeds the record")
        }
        val registry = ByteArray(registryLength)
        buffer.get(registry)
        val storageCode = buffer.get().toInt() and 0xFF
        val storage =
            KeyStorage.entries.firstOrNull { it.code == storageCode }
                ?: return Decoded.Err(DecodeError.BAD_VALUE, "key storage code $storageCode is not one of KeyStorage")
        val rest = ByteArray(buffer.remaining())
        buffer.get(rest)
        val scalarLengthSpecified =
            when (storage) {
                KeyStorage.KEY_AGREEMENT_IN_KEYSTORE -> 0
                KeyStorage.WRAPPED_SCALAR -> SCALAR_LENGTH
            }
        // Version 1: the record ends after the scalar (REQ-R-14's key was not kept).
        val platformPart = if (version == VERSION_WITHOUT_PLATFORM_KEY) 0 else rest.size - scalarLengthSpecified
        if (rest.size < scalarLengthSpecified) {
            return Decoded.Err(
                DecodeError.BAD_LENGTH,
                if (storage == KeyStorage.KEY_AGREEMENT_IN_KEYSTORE) {
                    "a key agreement record carries no scalar (${rest.size} octets)"
                } else {
                    "the wrapped scalar is $SCALAR_LENGTH octets, not ${rest.size - platformPart}"
                },
            )
        }
        val scalarBytes = if (scalarLengthSpecified == 0) ByteArray(0) else rest.copyOfRange(0, SCALAR_LENGTH)
        var platformPublicKey: ByteArray? = null
        if (platformPart > 0) {
            val tail = rest.copyOfRange(scalarLengthSpecified, rest.size)
            val flag = tail[0].toInt() and 0xFF
            if (flag == 0) {
                if (tail.size != 1) {
                    return Decoded.Err(DecodeError.BAD_LENGTH, "a record without a platform key has ${tail.size} trailing octets")
                }
            } else if (flag == 1) {
                if (tail.size != 1 + PLATFORM_KEY_LENGTH) {
                    return Decoded.Err(
                        DecodeError.BAD_LENGTH,
                        "the platform public key is $PLATFORM_KEY_LENGTH octets, not ${tail.size - 1}",
                    )
                }
                platformPublicKey = tail.copyOfRange(1, tail.size)
            } else {
                return Decoded.Err(DecodeError.BAD_VALUE, "the platform key flag is $flag")
            }
        }
        if (storage == KeyStorage.KEY_AGREEMENT_IN_KEYSTORE && rest.size - platformPart != 0) {
            return Decoded.Err(
                DecodeError.BAD_LENGTH,
                "a key agreement record carries no scalar (${rest.size - platformPart} octets)",
            )
        }
        val scalar = if (storage == KeyStorage.WRAPPED_SCALAR) scalarBytes else null
        return Decoded.Ok(StoredProvisioning(deviceId, registry, storage, scalar, platformPublicKey))
    }
}
