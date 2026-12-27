// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import java.math.BigInteger
import java.security.Signature

/**
 * The platform's signature over [data] with the demo platform key: ECDSA P-256 / SHA-256, the
 * 64 octets `r || s` of REQ-C-13.
 *
 * @param data the signed input
 * @return the 64 octets
 */
internal fun signPlatform(data: ByteArray): ByteArray {
    val signer = Signature.getInstance("SHA256withECDSA")
    signer.initSign(privateKeyOf(Vectors.platformPrivate))
    signer.update(data)
    return derToRaw(signer.sign())
}

/**
 * A signed change of one entry: [operation] and [body] for one device, from [from] to [to],
 * signed with the demo platform key.
 *
 * @return the signed change
 */
internal fun signedChange(
    from: Int,
    to: Int,
    operation: Int,
    body: ByteArray,
): SignedChange = signedChange(from, to, SignedChangeEntry(operation, body))

/**
 * A signed change of [entries], from [from] to [to], signed with the demo platform key
 * (REQ-C-13, REQ-R-16).
 *
 * @return the signed change
 */
internal fun signedChange(
    from: Int,
    to: Int,
    vararg entries: SignedChangeEntry,
): SignedChange {
    val unsigned = SignedChange(from, to, entries.toList(), ByteArray(64))
    return SignedChange(from, to, entries.toList(), signPlatform(unsigned.sigInput()))
}

/** The 70-octet body of a wired entry (REQ-R-15). */
internal fun wiredEntryBody(deviceId: UInt): ByteArray =
    RegistryEntry(
        deviceId,
        Role.WIRED,
        Vectors.wiredPublicKey,
        hex("00112233445566778899aabbccddee00"),
        Vectors.kBc,
    ).encode().ok()

/** The 54-octet body of a battery entry (REQ-R-15). */
internal fun batteryEntryBody(deviceId: UInt): ByteArray =
    RegistryEntry(deviceId, Role.BATTERY, Vectors.batteryPublicKey, ByteArray(16)).encode().ok()

/** The 4-octet body of a remove (REQ-R-15). */
internal fun removeBody(deviceId: UInt): ByteArray = ByteArray(4) { index -> ((deviceId shr (8 * (3 - index))) and 0xFFu).toByte() }

/** The DER signature of JCA to the 64-octet `r || s` of REQ-C-13. */
internal fun derToRaw(der: ByteArray): ByteArray {
    var offset = 0
    require(der[offset].toInt() and 0xFF == 0x30) { "not a DER sequence" }
    offset += 1
    offset += 1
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
