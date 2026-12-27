// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID

/**
 * REQ-R-5, REQ-G-1: the GATT service UUID the registry stores and the three characteristic UUIDs
 * derived from it (`0xF1` nonce, `0xF2` data, `0xF3` ack).
 *
 * The registry stores the 16 octets in RFC 4122 byte order (registry.md §4.2, gatt.md §5.1); Android
 * builds a [UUID] from the same order, so [toUuid] takes the registry octets as they are. No
 * Android type is used here: plain `java.util.UUID`, tested on the JVM. Both apps share it
 * (`Common`): the battery GATT client discovers with these UUIDs and the wired GATT server hosts
 * them.
 */
object UuidMapping {
    /** The length of a 128-bit UUID, 16 octets (REQ-R-2). */
    const val UUID_LENGTH = 16

    /** REQ-R-5: octet 15 of the service UUID for the nonce characteristic. */
    const val TAG_NONCE = 0xF1

    /** REQ-R-5: octet 15 of the service UUID for the data characteristic. */
    const val TAG_DATA = 0xF2

    /** REQ-R-5: octet 15 of the service UUID for the ack characteristic. */
    const val TAG_ACK = 0xF3

    /** REQ-G-4: the Client Characteristic Configuration descriptor, UUID `0x2902` (GATT §3.3.3.3). */
    const val CCC_UUID = "00002902-0000-1000-8000-00805f9b34fb"

    /** The value the battery writes to the CCC: notifications enabled (REQ-G-4). */
    val CCC_NOTIFY: ByteArray = byteArrayOf(0x01, 0x00)

    /** The CCC value of notifications disabled (GATT §3.3.3.3). */
    val CCC_NONE: ByteArray = byteArrayOf(0x00, 0x00)

    /**
     * REQ-R-5: the UUID of the characteristic whose last octet is [tag] of the service UUID
     * [serviceUuid] (16 octets, RFC 4122 order).
     *
     * @param serviceUuid the wired device's `gattServiceUUID` of its registry entry
     * @param tag `0xF1`, `0xF2` or `0xF3`
     * @return the 16 octets of the characteristic UUID
     */
    fun characteristic(
        serviceUuid: ByteArray,
        tag: Int,
    ): ByteArray {
        require(serviceUuid.size == UUID_LENGTH) { "a service UUID is $UUID_LENGTH octets, not ${serviceUuid.size}" }
        require(tag in 0..0xFF) { "a UUID octet is 0..255, not $tag" }
        val derived = serviceUuid.copyOf()
        derived[UUID_LENGTH - 1] = tag.toByte()
        return derived
    }

    /**
     * The [UUID] of the 16 octets [bytes] in RFC 4122 byte order (the order the registry stores and
     * the order the characteristic derivation of REQ-R-5 uses).
     *
     * @param bytes the 16 octets
     * @return the UUID
     */
    fun toUuid(bytes: ByteArray): UUID {
        require(bytes.size == UUID_LENGTH) { "a UUID is $UUID_LENGTH octets, not ${bytes.size}" }
        val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
        return UUID(buffer.long, buffer.long)
    }

    /**
     * The 16 octets of [uuid] in RFC 4122 byte order.
     *
     * @param uuid the UUID
     * @return the 16 octets
     */
    fun fromUuid(uuid: UUID): ByteArray =
        ByteBuffer
            .allocate(UUID_LENGTH)
            .order(ByteOrder.BIG_ENDIAN)
            .putLong(uuid.mostSignificantBits)
            .putLong(uuid.leastSignificantBits)
            .array()

    /** The CCC descriptor UUID (`0x2902`, REQ-G-4). */
    fun ccc(): UUID = UUID.fromString(CCC_UUID)
}
