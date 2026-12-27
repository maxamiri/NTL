// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * The verdict of the broadcast acceptance rule, REQ-M-8: the first failing test of REQ-M-7 is
 * the verdict. There is no test of the time and no test of the position.
 */
enum class Verdict {
    ACCEPT,
    BAD_LENGTH,
    UNKNOWN_DEVICE,
    BAD_MAC,
}

/**
 * The 16-octet location block: offsets 0–15 of the broadcast payload (DEF-M-1).
 *
 * @property deviceId the wired device's ID, u32le on the air (DEF-3)
 * @property time seconds since 1970-01-01T00:00:00Z, u32le on the air (DEF-4)
 * @property latitude latitude × 10^4, i32le on the air (DEF-5)
 * @property longitude longitude × 10^4, i32le on the air (DEF-5)
 */
data class LocationRecord(
    val deviceId: UInt,
    val time: UInt,
    val latitude: Int,
    val longitude: Int,
)

/**
 * The 24-octet broadcast payload of DEF-M-1: the 16-octet location block and the 8-octet `code`.
 *
 * @property record the 16-octet location block (offsets 0–15)
 * @property code the 8 octets of the code (offsets 16–23; REQ-M-1)
 */
class BroadcastPayload(
    record: LocationRecord,
    code: ByteArray,
) {
    val record: LocationRecord = record
    val code: ByteArray = code.copyOf()

    override fun equals(other: Any?): Boolean {
        if (other !is BroadcastPayload) {
            return false
        }
        return record == other.record && code.contentEquals(other.code)
    }

    override fun hashCode(): Int = 31 * record.hashCode() + code.contentHashCode()

    /** No octet of the code is printed (REQ-A-19). */
    override fun toString(): String = "BroadcastPayload(record=$record, code=${code.size} octets)"
}

/**
 * The broadcast payload (§3.1) and its acceptance rule (§3.2): the 16-octet location block, the
 * 24-octet payload, the `code` (REQ-M-1) and the verdict of REQ-M-7.
 */
object Advert {
    /** The length of the location block, offsets 0–15 (DEF-M-1). */
    const val RECORD_LENGTH = 16

    /** The length of the broadcast key `K_bc` = the `broadcastKey` of a wired entry (§4.2). */
    const val BROADCAST_KEY_LENGTH = 16

    /** The length of the code, offsets 16–23 (DEF-M-1). */
    const val CODE_LENGTH = 8

    /** The length of the broadcast payload, exactly 24 octets (REQ-M-3). */
    const val LENGTH = 24

    /** REQ-M-2: the length octet of the AD structure, 27 (`0x1B`). */
    const val LENGTH_OF_LENGTHS = 27

    /** REQ-M-2: AD type `0xFF`, Manufacturer Specific Data. */
    const val AD_TYPE_MANUFACTURER = 0xFF

    /** REQ-M-2: the company identifier `0xFFFF`. */
    const val COMPANY_ID = 0xFFFF

    /** REQ-M-2: the length of the company identifier field, 2 octets. */
    const val COMPANY_ID_LENGTH = 2

    /** REQ-M-2: the length of the AD structure, 28 octets; with the 3-octet Flags AD, 31. */
    const val AD_STRUCTURE_LENGTH = 1 + 1 + COMPANY_ID_LENGTH + LENGTH

    /**
     * Encodes the location block as its 16 octets: `u32le(deviceId) || u32le(time) ||
     * i32le(latitude) || i32le(longitude)`.
     *
     * @param record the record
     * @return the 16 octets
     */
    fun encodeRecord(record: LocationRecord): ByteArray =
        ByteBuffer
            .allocate(RECORD_LENGTH)
            .order(ByteOrder.LITTLE_ENDIAN)
            .putInt(record.deviceId.toInt())
            .putInt(record.time.toInt())
            .putInt(record.latitude)
            .putInt(record.longitude)
            .array()

    /**
     * Decodes a location block from exactly 16 octets (TC-10).
     *
     * @param bytes the octets
     * @return the record, or [DecodeError.BAD_LENGTH] if the length is not exactly 16
     */
    fun decodeRecord(bytes: ByteArray): Decoded<LocationRecord> {
        if (bytes.size != RECORD_LENGTH) {
            return Decoded.Err(
                DecodeError.BAD_LENGTH,
                "location block is $RECORD_LENGTH octets, not ${bytes.size}",
            )
        }
        val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val deviceId = buffer.int.toUInt()
        val time = buffer.int.toUInt()
        val latitude = buffer.int
        val longitude = buffer.int
        return Decoded.Ok(LocationRecord(deviceId, time, latitude, longitude))
    }

    /**
     * Encodes the 24-octet broadcast payload: the location block followed by [code].
     *
     * @param record the location block
     * @param code the 8 octets of the code (the caller computes it, REQ-M-1)
     * @return the 24 octets, or [DecodeError.BAD_LENGTH] if [code] is not 8 octets
     */
    fun encode(
        record: LocationRecord,
        code: ByteArray,
    ): Decoded<ByteArray> {
        if (code.size != CODE_LENGTH) {
            return Decoded.Err(
                DecodeError.BAD_LENGTH,
                "the code is $CODE_LENGTH octets, not ${code.size}",
            )
        }
        return Decoded.Ok(encodeRecord(record) + code)
    }

    /**
     * Decodes a 24-octet broadcast payload (TC-10, TC-17).
     *
     * @param bytes the octets
     * @return the record and the 8 octets of the code, or [DecodeError.BAD_LENGTH] if the length
     *     is not exactly 24 (REQ-M-3)
     */
    fun decode(bytes: ByteArray): Decoded<BroadcastPayload> {
        if (bytes.size != LENGTH) {
            return Decoded.Err(
                DecodeError.BAD_LENGTH,
                "broadcast payload is $LENGTH octets, not ${bytes.size}",
            )
        }
        return when (val record = decodeRecord(bytes.copyOfRange(0, RECORD_LENGTH))) {
            is Decoded.Err -> record
            is Decoded.Ok ->
                Decoded.Ok(
                    BroadcastPayload(record.value, bytes.copyOfRange(RECORD_LENGTH, LENGTH)),
                )
        }
    }

    /**
     * Step 1 of the acceptance rule of REQ-M-7: the length test.
     *
     * @param bytes the received manufacturer-specific payload
     * @return [Verdict.ACCEPT] if the length is 24 octets, otherwise [Verdict.BAD_LENGTH]
     */
    fun lengthVerdict(bytes: ByteArray): Verdict = if (bytes.size == LENGTH) Verdict.ACCEPT else Verdict.BAD_LENGTH

    /**
     * REQ-M-1: `code` = the first 8 octets of `AES-CMAC(K_bc, payload[0..15])`.
     *
     * @param broadcastKey `K_bc`, the `broadcastKey` of the wired device's registry entry
     * @param record the 16 octets `payload[0..15]`
     * @return the 8 octets, or [DecodeError.BAD_LENGTH] if a length is wrong
     */
    fun code(
        broadcastKey: ByteArray,
        record: ByteArray,
    ): Decoded<ByteArray> {
        if (record.size != RECORD_LENGTH) {
            return Decoded.Err(
                DecodeError.BAD_LENGTH,
                "the code input is $RECORD_LENGTH octets, not ${record.size}",
            )
        }
        return Cmac.mac8(broadcastKey, record)
    }

    /**
     * REQ-A-17 `encodeBroadcast`: the 24-octet payload of [record] with its code under
     * [broadcastKey] (REQ-M-1).
     *
     * @param record the 16-octet location block
     * @param broadcastKey `K_bc` of the wired device
     * @return the 24 octets `record ‖ code`, or the refusal of [code]
     */
    fun encodeWithKey(
        record: LocationRecord,
        broadcastKey: ByteArray,
    ): Decoded<ByteArray> {
        val tag = code(broadcastKey, encodeRecord(record))
        return when (tag) {
            is Decoded.Err -> tag
            is Decoded.Ok -> encode(record, tag.value)
        }
    }

    /**
     * REQ-M-7: the acceptance rule of a received broadcast payload, from device ID `d`. The tests
     * run in the order of the requirement and the first failing test is the verdict (REQ-M-8):
     * the length (REQ-M-3), `d` as a wired entry of the registry (REQ-R-7), the code under that
     * entry's `broadcastKey` compared over all 8 octets in constant time (REQ-M-1). There is no
     * test of the time and no test of the position (REQ-M-10).
     *
     * @param payload the manufacturer-specific data as received (24 octets, DEF-M-1)
     * @param keys the registry lookup of the wired device's `broadcastKey`
     * @return the verdict of REQ-M-8
     */
    fun accept(
        payload: ByteArray,
        keys: BroadcastKeyLookup,
    ): Verdict {
        val broadcast = decode(payload)
        if (broadcast !is Decoded.Ok) {
            return Verdict.BAD_LENGTH
        }
        val record = broadcast.value.record
        val broadcastKey = keys.broadcastKeyOf(record.deviceId) ?: return Verdict.UNKNOWN_DEVICE
        val expected = code(broadcastKey, encodeRecord(record))
        if (expected !is Decoded.Ok) {
            return Verdict.BAD_MAC
        }
        if (!Aead.constantTimeEquals(expected.value, broadcast.value.code)) {
            return Verdict.BAD_MAC
        }
        return Verdict.ACCEPT
    }

    /**
     * REQ-M-2: the manufacturer-specific AD structure of the 24-octet broadcast payload: the
     * length octet `27` (`0x1B`), AD type `0xFF`, company identifier `0xFFFF` and the payload.
     *
     * @param payload the 24-octet broadcast payload of DEF-M-1
     * @return the 28 octets, or [DecodeError.BAD_LENGTH] if [payload] is not 24 octets
     */
    fun adStructure(payload: ByteArray): Decoded<ByteArray> {
        if (payload.size != LENGTH) {
            return Decoded.Err(
                DecodeError.BAD_LENGTH,
                "broadcast payload is $LENGTH octets, not ${payload.size} (REQ-M-3)",
            )
        }
        val out = ByteArray(AD_STRUCTURE_LENGTH)
        out[0] = LENGTH_OF_LENGTHS.toByte()
        out[1] = AD_TYPE_MANUFACTURER.toByte()
        out[2] = (COMPANY_ID and 0xFF).toByte()
        out[3] = ((COMPANY_ID shr 8) and 0xFF).toByte()
        System.arraycopy(payload, 0, out, 4, LENGTH)
        return Decoded.Ok(out)
    }
}

/**
 * REQ-M-7 step 2, REQ-R-7: the registry lookup the acceptance rule needs — the `broadcastKey` of
 * the wired device [deviceId]. A battery entry and an absent device ID give null.
 */
fun interface BroadcastKeyLookup {
    /**
     * @param deviceId the advertised device ID `d`
     * @return the `broadcastKey` of the wired entry, or null if there is none
     */
    fun broadcastKeyOf(deviceId: UInt): ByteArray?
}
