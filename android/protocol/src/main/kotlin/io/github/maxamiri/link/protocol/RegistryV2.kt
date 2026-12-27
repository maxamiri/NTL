// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * One entry of the v2 binary registry (DEF-R-2, §4.2): `deviceId u32be | role u8 | public key 33 |
 * gattServiceUUID 16`, and for a wired entry the 16-octet `broadcastKey`. A wired entry is 70
 * octets and a battery entry 54 (DEF-R-4).
 *
 * @property deviceId the device ID (u32be), never 0 (REQ-R-3)
 * @property role the role of the entry: wired (0) or battery (1) (REQ-R-3)
 * @property publicKey the 33-octet SEC1 compressed P-256 point (REQ-R-6)
 * @property gattServiceUUID the wired device's GATT service UUID, 16 octets in RFC 4122 order
 * @property broadcastKey the 16-octet `K_bc` of a wired entry (REQ-M-1), null on a battery entry
 */
class RegistryEntry(
    val deviceId: UInt,
    val role: Role,
    publicKey: ByteArray,
    gattServiceUUID: ByteArray,
    broadcastKey: ByteArray? = null,
) {
    /** The 33-octet compressed public key of the entry (DEF-R-2). */
    val publicKey: ByteArray = publicKey.copyOf()

    /** The 16-octet service UUID of the entry (DEF-R-2). */
    val gattServiceUUID: ByteArray = gattServiceUUID.copyOf()

    /** The 16-octet `broadcastKey` of a wired entry, or null on a battery entry. */
    val broadcastKey: ByteArray? = broadcastKey?.copyOf()

    /** The length of the entry in the file: 70 octets wired, 54 battery (DEF-R-4). */
    val length: Int
        get() = entryLength(role)

    /**
     * The octets of this entry as they are written in the registry file.
     *
     * @return 70 or 54 octets
     */
    fun encode(): Decoded<ByteArray> {
        val error = entryError(this, null)
        if (error != null) {
            return error
        }
        return Decoded.Ok(
            ByteBuffer
                .allocate(length)
                .order(ByteOrder.BIG_ENDIAN)
                .putInt(deviceId.toInt())
                .put(role.value.toByte())
                .put(publicKey)
                .put(gattServiceUUID)
                .also { buffer -> broadcastKey?.let { buffer.put(it) } }
                .array(),
        )
    }

    override fun equals(other: Any?): Boolean =
        other is RegistryEntry &&
            deviceId == other.deviceId &&
            role == other.role &&
            publicKey.contentEquals(other.publicKey) &&
            gattServiceUUID.contentEquals(other.gattServiceUUID) &&
            broadcastKey.contentEquals(other.broadcastKey)

    override fun hashCode(): Int {
        var result = deviceId.hashCode()
        result = 31 * result + role.hashCode()
        result = 31 * result + publicKey.contentHashCode()
        result = 31 * result + gattServiceUUID.contentHashCode()
        result = 31 * result + (broadcastKey?.contentHashCode() ?: 0)
        return result
    }

    /** The octets of the keys are never printed (REQ-A-19). */
    override fun toString(): String = "RegistryEntry(deviceId=$deviceId, role=$role)"

    companion object {
        /** The length of a wired entry of the file, 70 octets (DEF-R-2). */
        const val WIRED_LENGTH = 70

        /** The length of a battery entry of the file, 54 octets (DEF-R-2). */
        const val BATTERY_LENGTH = 54

        /** The offset of the role octet inside an entry. */
        const val ROLE_OFFSET = 4

        /** The offset of the public key inside an entry. */
        const val PUBLIC_KEY_OFFSET = 5

        /** The length of the compressed public key field, 33 octets (DEF-R-2). */
        const val PUBLIC_KEY_LENGTH = 33

        /** The offset of the service UUID inside an entry. */
        const val UUID_OFFSET = 38

        /** The length of the service UUID field, 16 octets (DEF-R-2). */
        const val UUID_LENGTH = 16

        /** The offset of the `broadcastKey` inside a wired entry. */
        const val BROADCAST_KEY_OFFSET = 54

        /** The length of the `broadcastKey` field of a wired entry, 16 octets (DEF-R-2). */
        const val BROADCAST_KEY_LENGTH = 16

        /**
         * DEF-R-2: the length of an entry of [role] in the file.
         *
         * @param role the role of the entry
         * @return 70 octets for a wired entry, 54 for a battery entry
         */
        fun entryLength(role: Role): Int = if (role == Role.WIRED) WIRED_LENGTH else BATTERY_LENGTH

        /**
         * REQ-R-15: decodes one entry of [entryLength] octets from [bytes] at [offset] and
         * validates it as the file's entries are validated (REQ-R-2 … REQ-R-6, REQ-R-15).
         *
         * @param bytes the octets
         * @param offset the offset of the entry
         * @return the entry, or the reason it was refused
         */
        fun decode(
            bytes: ByteArray,
            offset: Int,
        ): Decoded<RegistryEntry> {
            if (bytes.size - offset < ROLE_OFFSET + 1) {
                return Decoded.Err(DecodeError.BAD_LENGTH, "truncated entry")
            }
            val roleOctet = bytes[offset + ROLE_OFFSET].toInt() and 0xFF
            val role =
                Role.entries.firstOrNull { it.value == roleOctet }
                    ?: return Decoded.Err(
                        DecodeError.BAD_VALUE,
                        "role octet $roleOctet is not 0 or 1 (REQ-R-3)",
                    )
            val length = entryLength(role)
            if (bytes.size - offset < length) {
                return Decoded.Err(DecodeError.BAD_LENGTH, "truncated entry: it needs $length octets")
            }
            val reader = ByteBuffer.wrap(bytes, offset, length).order(ByteOrder.BIG_ENDIAN)
            val deviceId = reader.int.toUInt()
            reader.get()
            val publicKey = ByteArray(PUBLIC_KEY_LENGTH).also { reader.get(it) }
            val serviceUuid = ByteArray(UUID_LENGTH).also { reader.get(it) }
            val broadcastKey =
                if (role == Role.WIRED) {
                    ByteArray(BROADCAST_KEY_LENGTH).also { reader.get(it) }
                } else {
                    null
                }
            val entry = RegistryEntry(deviceId, role, publicKey, serviceUuid, broadcastKey)
            val error = entryError(entry, null)
            return if (error != null) error else Decoded.Ok(entry)
        }

        /** The refusal of a public key that is not a compressed P-256 point (REQ-R-6). */
        private fun publicKeyError(
            publicKey: ByteArray,
            where: String,
        ): Decoded.Err? =
            when (KeyDerivation.publicKeyFromCompressed(publicKey)) {
                is Decoded.Ok -> null
                is Decoded.Err ->
                    Decoded.Err(
                        DecodeError.BAD_VALUE,
                        "$where: the public key is not a compressed P-256 point (REQ-R-6)",
                    )
            }

        /** The validation of one entry (REQ-R-2 … REQ-R-6, REQ-R-15). */
        internal fun entryError(
            entry: RegistryEntry,
            previous: UInt?,
        ): Decoded.Err? {
            val where = "registry entry ${entry.deviceId}"
            if (entry.deviceId == 0u) {
                return Decoded.Err(DecodeError.BAD_VALUE, "a registry entry has device ID 0 (REQ-R-3)")
            }
            if (previous != null && entry.deviceId <= previous) {
                return Decoded.Err(DecodeError.BAD_VALUE, "$where: not after the previous device ID (REQ-R-2)")
            }
            if (entry.publicKey.size != PUBLIC_KEY_LENGTH) {
                return Decoded.Err(DecodeError.BAD_LENGTH, "$where: the public key is $PUBLIC_KEY_LENGTH octets")
            }
            if (entry.gattServiceUUID.size != UUID_LENGTH) {
                return Decoded.Err(DecodeError.BAD_LENGTH, "$where: the service UUID is $UUID_LENGTH octets")
            }
            if (entry.role == Role.WIRED) {
                val key = entry.broadcastKey
                if (key == null) {
                    return Decoded.Err(DecodeError.BAD_VALUE, "$where: a wired entry has no broadcastKey (DEF-R-2)")
                }
                if (key.size != BROADCAST_KEY_LENGTH) {
                    return Decoded.Err(DecodeError.BAD_LENGTH, "$where: the broadcastKey is $BROADCAST_KEY_LENGTH octets")
                }
            } else {
                if (entry.broadcastKey != null) {
                    return Decoded.Err(DecodeError.BAD_VALUE, "$where: a battery entry has a broadcastKey (DEF-R-2)")
                }
                if (entry.gattServiceUUID.any { it != 0.toByte() }) {
                    return Decoded.Err(DecodeError.BAD_VALUE, "$where: a battery entry has a service UUID (REQ-R-4)")
                }
            }
            return publicKeyError(entry.publicKey, where)
        }
    }
}

/**
 * A v2 binary registry file (DEF-R-1, §4.1): the 10-octet header and the entries, all fields
 * big-endian.
 *
 * @property version the registry version, a u16 (DEF-R-3)
 * @property entries the entries in ascending device-ID order (REQ-R-2)
 */
class RegistryV2(
    val version: Int,
    entries: List<RegistryEntry>,
) : BroadcastKeyLookup {
    /** The entries of the file, in ascending device-ID order (REQ-R-2). */
    val entries: List<RegistryEntry> = entries.toList()

    /**
     * REQ-R-7: the entry of [deviceId] with the role [role], or null when the ID is absent or the
     * entry has the other role.
     *
     * @param deviceId the device ID to look up
     * @param role the role the caller needs
     * @return the entry, or null
     */
    fun lookup(
        deviceId: UInt,
        role: Role,
    ): RegistryEntry? = entries.firstOrNull { it.deviceId == deviceId && it.role == role }

    /**
     * REQ-M-7 step 2, REQ-R-7: the `broadcastKey` of the wired device [deviceId]; null when the
     * ID is absent or its entry is a battery entry.
     *
     * @param deviceId the advertised device ID
     * @return the `broadcastKey`, or null
     */
    override fun broadcastKeyOf(deviceId: UInt): ByteArray? = lookup(deviceId, Role.WIRED)?.broadcastKey

    /**
     * REQ-A-16, REQ-R-18: the same registry with [version] and [entries] (the result of an applied
     * signed change).
     *
     * @param newVersion the new version, `n + 1`
     * @param newEntries the entries after the change
     * @return the new registry
     */
    fun withChange(
        newVersion: Int,
        newEntries: List<RegistryEntry>,
    ): RegistryV2 = RegistryV2(newVersion, newEntries)

    /**
     * Encodes the registry as its file (DEF-R-1): the header and the entries, `10 + 54·n_b + 70·n_w`
     * octets (DEF-R-4).
     *
     * @return the octets of the file, or the reason the registry cannot be encoded
     */
    fun encode(): Decoded<ByteArray> {
        if (version !in 0..0xFFFF) {
            return Decoded.Err(DecodeError.BAD_VALUE, "registry version is a u16, not $version")
        }
        if (entries.size > 0xFFFF) {
            return Decoded.Err(DecodeError.BAD_VALUE, "registry has ${entries.size} entries, over the u16 count")
        }
        var length = HEADER_LENGTH
        var previous: UInt? = null
        for (entry in entries) {
            val error = RegistryEntry.entryError(entry, previous)
            if (error != null) {
                return error
            }
            previous = entry.deviceId
            length += entry.length
        }
        val buffer = ByteBuffer.allocate(length).order(ByteOrder.BIG_ENDIAN)
        buffer.putInt(MAGIC)
        buffer.put(FORMAT_VERSION.toByte())
        buffer.put(RESERVED.toByte())
        buffer.putShort(version.toShort())
        buffer.putShort(entries.size.toShort())
        for (entry in entries) {
            buffer.putInt(entry.deviceId.toInt())
            buffer.put(entry.role.value.toByte())
            buffer.put(entry.publicKey)
            buffer.put(entry.gattServiceUUID)
            entry.broadcastKey?.let { buffer.put(it) }
        }
        return Decoded.Ok(buffer.array())
    }

    override fun equals(other: Any?): Boolean = other is RegistryV2 && version == other.version && entries == other.entries

    override fun hashCode(): Int = 31 * version + entries.hashCode()

    override fun toString(): String = "RegistryV2(version=$version, entries=${entries.size})"

    companion object {
        /** The magic of the file, ASCII `NTLR`, u32be (DEF-R-1). */
        const val MAGIC: Int = 0x4E544C52

        /** The format version of the file, `0x02` (DEF-R-1). */
        const val FORMAT_VERSION: Int = 0x02

        /** The reserved octet of the header, `0x00` (DEF-R-1). */
        const val RESERVED: Int = 0x00

        /** The length of the header, 10 octets (DEF-R-1). */
        const val HEADER_LENGTH: Int = 10

        /**
         * REQ-R-1 … REQ-R-6: decodes a v2 registry file and validates it as a whole.
         *
         * @param bytes the octets of the file
         * @return the registry, or the reason it was refused
         */
        fun decode(bytes: ByteArray): Decoded<RegistryV2> {
            if (bytes.size < HEADER_LENGTH) {
                return Decoded.Err(
                    DecodeError.BAD_LENGTH,
                    "registry header is $HEADER_LENGTH octets, not ${bytes.size}",
                )
            }
            val header = ByteBuffer.wrap(bytes, 0, HEADER_LENGTH).order(ByteOrder.BIG_ENDIAN)
            if (header.int != MAGIC) {
                return Decoded.Err(DecodeError.BAD_FORMAT, "registry magic is not NTLR (DEF-R-1)")
            }
            val formatVersion = header.get().toInt() and 0xFF
            if (formatVersion != FORMAT_VERSION) {
                return Decoded.Err(
                    DecodeError.BAD_VALUE,
                    "registry format version is $formatVersion, not $FORMAT_VERSION (DEF-R-1)",
                )
            }
            val reserved = header.get().toInt() and 0xFF
            if (reserved != RESERVED) {
                return Decoded.Err(DecodeError.BAD_VALUE, "registry reserved octet is 0x%02x, not 0x00".format(reserved))
            }
            val version = header.short.toInt() and 0xFFFF
            val count = header.short.toInt() and 0xFFFF
            val entries = ArrayList<RegistryEntry>(count)
            var offset = HEADER_LENGTH
            var previous: UInt? = null
            for (index in 0 until count) {
                val decoded = RegistryEntry.decode(bytes, offset)
                if (decoded is Decoded.Err) {
                    return Decoded.Err(decoded.error, "registry entry $index: ${decoded.detail}")
                }
                val entry = (decoded as Decoded.Ok).value
                if (previous != null && entry.deviceId <= previous) {
                    return Decoded.Err(
                        DecodeError.BAD_VALUE,
                        "registry entry $index: device ID ${entry.deviceId} is not after the previous one (REQ-R-2)",
                    )
                }
                entries.add(entry)
                previous = entry.deviceId
                offset += entry.length
            }
            if (offset != bytes.size) {
                return Decoded.Err(
                    DecodeError.BAD_LENGTH,
                    "registry is ${bytes.size} octets; the header and $count entries take $offset (REQ-R-1)",
                )
            }
            return Decoded.Ok(RegistryV2(version, entries))
        }
    }
}
