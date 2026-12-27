// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.GeneralSecurityException
import java.security.Signature

/**
 * DEF-R-5: one entry of a signed change, `u8(operation) || body`.
 *
 * The body is one registry entry (54 or 70 octets) for an add or a replace, and
 * `u32be(deviceId)` for a remove (REQ-R-15). The body of every operation starts with the device
 * ID, big-endian: a registry entry begins with its device ID (DEF-R-2) and a remove body is
 * nothing else. So an entry names exactly one device.
 *
 * @property operation `0x01` add, `0x02` replace, `0x03` remove
 * @property body the change body (54, 70 or 4 octets)
 */
class SignedChangeEntry(
    val operation: Int,
    body: ByteArray,
) {
    val body: ByteArray = body.copyOf()

    /** The length of the entry: `1 + the body`, 5, 55 or 71 octets (DEF-R-5). */
    val length: Int
        get() = SignedChange.OPERATION_LENGTH + body.size

    /** The device ID the entry names, the first four octets of the body, u32be (DEF-R-5). */
    val deviceId: UInt
        get() =
            ByteBuffer
                .wrap(body, 0, SignedChange.REMOVE_BODY_LENGTH)
                .order(ByteOrder.BIG_ENDIAN)
                .int
                .toUInt()

    /**
     * The octets of the entry, `u8(operation) || body`.
     *
     * @return 5, 55 or 71 octets
     */
    fun encode(): ByteArray = byteArrayOf(operation.toByte()) + body

    override fun toString(): String =
        "SignedChangeEntry(operation=0x%02x, deviceId=%d, body=%d octets)".format(operation, deviceId, body.size)
}

/**
 * A signed registry change (DEF-R-5, §4.6): `u16le(from) || u16le(to) || u16le(k) || entry(1) ||
 * … || entry(k) || signature(64)`.
 *
 * A change holds one or more entries, each `u8(operation) || body` (DEF-R-5): one signed version
 * can change several devices at once. The entries are in strictly ascending device-ID order
 * (REQ-R-15); the apply rule ([RegistryUpdates.apply]) checks that. The signature is the
 * platform's ECDSA P-256 / SHA-256 signature over `"NTL-v1 registry" || u16le(from) || u16le(to)
 * || u16le(k) || entry(1) || … || entry(k)`, the 64 octets `r || s` (REQ-C-13, REQ-R-16).
 *
 * @property from the version the change goes from
 * @property to the version the change goes to, `from + 1`
 * @property entries the entries of the change, `k` of them, at least 1 (REQ-R-15)
 * @property signature the 64 octets `r || s`
 */
class SignedChange(
    val from: Int,
    val to: Int,
    entries: List<SignedChangeEntry>,
    signature: ByteArray,
) {
    /** The entries of the change, `k` of them (DEF-R-5). */
    val entries: List<SignedChangeEntry> = entries.toList()

    /** The 64 octets `r || s` of the platform's signature (REQ-C-13). */
    val signature: ByteArray = signature.copyOf()

    /** The count `k` of entries of the change (DEF-R-5); at least 1 (REQ-R-15). */
    val count: Int
        get() = entries.size

    /** The change of DEF-R-5: `u16le(k) || entry(1) || … || entry(k)` (what the signature covers). */
    val change: ByteArray
        get() {
            val out = ByteArray(COUNT_LENGTH + entries.sumOf { it.length })
            ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).putShort(count.toShort())
            var position = COUNT_LENGTH
            for (entry in entries) {
                val octets = entry.encode()
                System.arraycopy(octets, 0, out, position, octets.size)
                position += octets.size
            }
            return out
        }

    /** The octets of the whole signed change, `6 + S + 64` (DEF-R-5, REQ-R-22). */
    val length: Int
        get() = HEADER_LENGTH + entries.sumOf { it.length } + SIGNATURE_LENGTH

    /**
     * Encodes the signed change.
     *
     * @return the octets
     */
    fun encode(): ByteArray =
        ByteBuffer
            .allocate(length)
            .order(ByteOrder.LITTLE_ENDIAN)
            .putShort(from.toShort())
            .putShort(to.toShort())
            .put(change)
            .put(signature)
            .array()

    /**
     * REQ-C-13, REQ-R-16: the signed input, `"NTL-v1 registry" || u16le(from) || u16le(to) ||
     * u16le(k) || entry(1) || … || entry(k)`.
     *
     * @return `21 + S` octets (`76`, `92` and `26` for a change of one entry that adds a battery
     *     device, one that adds a wired device, and a remove)
     */
    fun sigInput(): ByteArray {
        val change = change
        val out = ByteArray(LABEL_LENGTH + 4 + change.size)
        val buffer = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
        buffer.put(LABEL)
        buffer.putShort(from.toShort())
        buffer.putShort(to.toShort())
        buffer.put(change)
        return out
    }

    override fun toString(): String = "SignedChange(from=$from, to=$to, count=$count, $length octets)"

    companion object {
        /** `0x01` add. */
        const val OP_ADD = 0x01

        /** `0x02` replace. */
        const val OP_REPLACE = 0x02

        /** `0x03` remove. */
        const val OP_REMOVE = 0x03

        /** The label of the signed input, ASCII, 15 octets, no terminator (REQ-C-13). */
        const val LABEL_TEXT = "NTL-v1 registry"

        /** The length of the label, 15 octets. */
        const val LABEL_LENGTH = 15

        /** The length of the two versions and the count `k`, 6 octets (DEF-R-5). */
        const val HEADER_LENGTH = 6

        /** The length of the count `k`, 2 octets, u16le (DEF-R-5). */
        const val COUNT_LENGTH = 2

        /** The length of one operation octet, 1 octet (DEF-R-5). */
        const val OPERATION_LENGTH = 1

        /** The length of the signature, 64 octets `r || s`. */
        const val SIGNATURE_LENGTH = 64

        /** The length of a remove body, `u32be(deviceId)`: 4 octets. */
        const val REMOVE_BODY_LENGTH = 4

        /** The label as octets. */
        private val LABEL: ByteArray = LABEL_TEXT.toByteArray(Charsets.US_ASCII)

        /**
         * Decodes one signed change at [offset]; its own octets fix its length (REQ-R-20): the
         * two versions and the count `k` of 6 octets, then the `k` entries, 55 or 71 octets by
         * their operation and role octet or 5 for a remove, then the 64 octets of the signature.
         *
         * Only the octets are checked here — the count `k` of at least 1 (REQ-R-15) and the
         * entries' own lengths. The order of the entries, the signature and the possibility of an
         * entry are checked by [RegistryUpdates.apply] (REQ-R-17).
         *
         * @param bytes the octets
         * @param offset the offset of the change
         * @return the change, or the reason it is not a change
         */
        fun parse(
            bytes: ByteArray,
            offset: Int,
        ): Decoded<SignedChange> {
            if (bytes.size - offset < HEADER_LENGTH + SIGNATURE_LENGTH) {
                return Decoded.Err(DecodeError.BAD_LENGTH, "truncated signed change")
            }
            val header = ByteBuffer.wrap(bytes, offset, HEADER_LENGTH).order(ByteOrder.LITTLE_ENDIAN)
            val from = header.short.toInt() and 0xFFFF
            val to = header.short.toInt() and 0xFFFF
            val count = header.short.toInt() and 0xFFFF
            if (count == 0) {
                return Decoded.Err(
                    DecodeError.BAD_VALUE,
                    "signed change: count 0, a change holds at least one entry (REQ-R-15)",
                )
            }
            val entries = ArrayList<SignedChangeEntry>(count)
            var position = offset + HEADER_LENGTH
            for (index in 0 until count) {
                if (bytes.size - position < OPERATION_LENGTH) {
                    return Decoded.Err(DecodeError.BAD_LENGTH, "signed change: entry $index is cut short")
                }
                val operation = bytes[position].toInt() and 0xFF
                val bodyLength =
                    when (operation) {
                        OP_ADD, OP_REPLACE -> {
                            if (bytes.size - position < OPERATION_LENGTH + RegistryEntry.ROLE_OFFSET + 1) {
                                return Decoded.Err(DecodeError.BAD_LENGTH, "signed change: entry $index is cut short")
                            }
                            val roleOctet = bytes[position + OPERATION_LENGTH + RegistryEntry.ROLE_OFFSET].toInt() and 0xFF
                            val role =
                                Role.entries.firstOrNull { it.value == roleOctet }
                                    ?: return Decoded.Err(
                                        DecodeError.BAD_VALUE,
                                        "signed change: entry $index, role octet $roleOctet is not 0 or 1 (REQ-R-3)",
                                    )
                            RegistryEntry.entryLength(role)
                        }
                        OP_REMOVE -> REMOVE_BODY_LENGTH
                        else -> return Decoded.Err(
                            DecodeError.BAD_VALUE,
                            "signed change: entry $index, operation 0x%02x is not add, replace or remove".format(operation),
                        )
                    }
                if (bytes.size - position < OPERATION_LENGTH + bodyLength) {
                    return Decoded.Err(DecodeError.BAD_LENGTH, "signed change: entry $index is cut short")
                }
                val body =
                    bytes.copyOfRange(position + OPERATION_LENGTH, position + OPERATION_LENGTH + bodyLength)
                entries.add(SignedChangeEntry(operation, body))
                position += OPERATION_LENGTH + bodyLength
            }
            val total = position - offset + SIGNATURE_LENGTH
            if (bytes.size - offset < total) {
                return Decoded.Err(DecodeError.BAD_LENGTH, "truncated signed change")
            }
            val signature = bytes.copyOfRange(position, offset + total)
            return Decoded.Ok(SignedChange(from, to, entries, signature))
        }

        /**
         * REQ-R-20, REQ-A-17 `parseChangeList`: the list of changes, `change(1) || change(2) ||
         * …`, with no header, no count and no separator. Every change's length is known from its
         * own octets.
         *
         * @param bytes the octets of the list
         * @return the changes in order, or the reason the list cannot be parsed
         */
        fun parseList(bytes: ByteArray): Decoded<List<SignedChange>> {
            val changes = ArrayList<SignedChange>()
            var offset = 0
            while (offset < bytes.size) {
                val parsed = parse(bytes, offset)
                if (parsed is Decoded.Err) {
                    return Decoded.Err(parsed.error, "change ${changes.size}: ${parsed.detail}")
                }
                val change = (parsed as Decoded.Ok).value
                changes.add(change)
                offset += change.length
            }
            return Decoded.Ok(changes)
        }
    }
}

/**
 * REQ-C-13, REQ-R-16, REQ-R-17: the platform's signature and the apply rule of a list of signed
 * changes.
 */
object RegistryUpdates {
    /**
     * REQ-R-16: whether [signature] is the platform's ECDSA P-256 / SHA-256 signature of
     * [sigInput], verified with the 33-octet compressed public key [platformPublicKey].
     *
     * @param platformPublicKey the platform's public key (REQ-R-14)
     * @param sigInput the signed input
     * @param signature the 64 octets `r || s`
     * @return true when the signature verifies
     */
    fun verify(
        platformPublicKey: ByteArray,
        sigInput: ByteArray,
        signature: ByteArray,
    ): Boolean {
        if (signature.size != SignedChange.SIGNATURE_LENGTH) {
            return false
        }
        val key =
            when (val decoded = KeyDerivation.publicKeyFromCompressed(platformPublicKey)) {
                is Decoded.Ok -> decoded.value
                is Decoded.Err -> return false
            }
        return try {
            val der = derOf(signature)
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(key)
            verifier.update(sigInput)
            verifier.verify(der)
        } catch (e: GeneralSecurityException) {
            false
        } catch (e: IllegalArgumentException) {
            false
        }
    }

    /**
     * REQ-R-17: applies [changes] one after the other, in the order given, starting from the
     * registry's own version, and stops at the first change that fails; the changes already
     * applied are kept. Every applied change is stored with its version in one atomic write
     * (REQ-R-18) through [keeper].
     *
     * A change is all or nothing: every entry of it is checked on the registry of version `n`
     * before anything is changed, and one failing entry fails the whole change (REQ-R-17).
     *
     * 1. `from == version` of the registry → otherwise stop;
     * 2. `to == from + 1` and the signature verifies (REQ-R-16) → otherwise stop;
     * 3. the count is at least 1 and the entries are in strictly ascending device-ID order
     *    (REQ-R-15) → otherwise stop;
     * 4. every entry is possible: add — the registry holds no entry of that ID; replace,
     *    remove — it holds one, and an add or replace body is a valid entry (REQ-R-15) →
     *    otherwise stop;
     * 5. the change is applied — all its entries together — and the version becomes `n + 1`.
     *
     * @param registry the registry the device holds
     * @param changes the list, in the order given
     * @param platformPublicKey the platform's public key (REQ-R-14), or null when the device has
     *     none (no change can be applied)
     * @param keeper the store of the registry (REQ-R-18)
     * @return the outcome, the registry after the changes that applied, and how many applied
     */
    fun apply(
        registry: RegistryV2,
        changes: List<SignedChange>,
        platformPublicKey: ByteArray?,
        keeper: RegistryKeeper,
    ): ApplyResult {
        var current = registry
        var applied = 0
        for (change in changes) {
            if (change.from != current.version || change.to != change.from + 1) {
                return ApplyResult(Outcome.BAD_STATE, current, applied)
            }
            if (platformPublicKey == null || !verify(platformPublicKey, change.sigInput(), change.signature)) {
                return ApplyResult(Outcome.BAD_TAG, current, applied)
            }
            if (change.entries.isEmpty() || !strictlyAscending(change.entries)) {
                return ApplyResult(Outcome.BAD_STATE, current, applied)
            }
            val next =
                applyAll(current, change.entries)
                    ?: return ApplyResult(Outcome.BAD_STATE, current, applied)
            if (!keeper.replace(next)) {
                return ApplyResult(Outcome.BAD_STATE, current, applied)
            }
            current = next
            applied += 1
        }
        return ApplyResult(Outcome.OK, current, applied)
    }

    /** REQ-R-15: whether the entries name their devices in strictly ascending device-ID order. */
    private fun strictlyAscending(entries: List<SignedChangeEntry>): Boolean {
        var previous: UInt? = null
        for (entry in entries) {
            if (entry.body.size < SignedChange.REMOVE_BODY_LENGTH) {
                return false
            }
            val deviceId = entry.deviceId
            if (previous != null && deviceId <= previous) {
                return false
            }
            previous = deviceId
        }
        return true
    }

    /**
     * REQ-R-17 steps 4 and 5: the registry after every entry of [entries], or null when one
     * entry is not possible; nothing is written until all of them passed.
     */
    private fun applyAll(
        registry: RegistryV2,
        entries: List<SignedChangeEntry>,
    ): RegistryV2? {
        val updated = ArrayList(registry.entries)
        for (entry in entries) {
            if (!applyOne(updated, entry)) {
                return null
            }
        }
        return registry.withChange(registry.version + 1, updated)
    }

    /** REQ-R-17 step 4 and 5: applies [entry] to [entries]; false when the operation is impossible. */
    private fun applyOne(
        entries: MutableList<RegistryEntry>,
        entry: SignedChangeEntry,
    ): Boolean {
        when (entry.operation) {
            SignedChange.OP_ADD -> {
                val added = entryOf(entry.body) ?: return false
                if (entries.any { it.deviceId == added.deviceId }) {
                    return false
                }
                val position = entries.indexOfFirst { it.deviceId > added.deviceId }
                if (position < 0) {
                    entries.add(added)
                } else {
                    entries.add(position, added)
                }
                return true
            }
            SignedChange.OP_REPLACE -> {
                val replacement = entryOf(entry.body) ?: return false
                val position = entries.indexOfFirst { it.deviceId == replacement.deviceId }
                if (position < 0) {
                    return false
                }
                entries[position] = replacement
                return true
            }
            SignedChange.OP_REMOVE -> {
                if (entry.body.size != SignedChange.REMOVE_BODY_LENGTH) {
                    return false
                }
                return entries.removeAll { it.deviceId == entry.deviceId }
            }
            else -> return false
        }
    }

    /** REQ-R-15: the entry of an add or replace body, validated as a file's entry is. */
    private fun entryOf(body: ByteArray): RegistryEntry? {
        val decoded = RegistryEntry.decode(body, 0)
        if (decoded !is Decoded.Ok) {
            return null
        }
        val entry = decoded.value
        if (entry.length != body.size) {
            return null
        }
        return entry
    }

    /** The DER encoding of the 64-octet `r || s` signature. */
    private fun derOf(signature: ByteArray): ByteArray {
        val r = BigInteger(1, signature.copyOfRange(0, 32))
        val s = BigInteger(1, signature.copyOfRange(32, 64))
        val rDer = derInteger(r)
        val sDer = derInteger(s)
        val out = ByteArray(2 + rDer.size + sDer.size)
        out[0] = 0x30
        out[1] = (rDer.size + sDer.size).toByte()
        System.arraycopy(rDer, 0, out, 2, rDer.size)
        System.arraycopy(sDer, 0, out, 2 + rDer.size, sDer.size)
        return out
    }

    /** A DER INTEGER: minimal big-endian, with a leading zero when the top bit is set. */
    private fun derInteger(value: BigInteger): ByteArray {
        val bytes = value.toByteArray()
        val out = ByteArray(2 + bytes.size)
        out[0] = 0x02
        out[1] = bytes.size.toByte()
        System.arraycopy(bytes, 0, out, 2, bytes.size)
        return out
    }
}

/**
 * The result of applying a list of signed changes (REQ-R-17).
 *
 * @property outcome `OK`, or the outcome of the first change that failed (implementation choice:
 *     `BAD_TAG` for a change whose signature does not verify, `BAD_STATE` for the versions, the
 *     count, the order of the entries and an operation that is not possible)
 * @property registry the registry after the changes that applied
 * @property applied how many changes applied
 */
data class ApplyResult(
    val outcome: Outcome,
    val registry: RegistryV2,
    val applied: Int,
)
