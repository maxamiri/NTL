// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import io.github.maxamiri.link.protocol.DecodeError
import io.github.maxamiri.link.protocol.Decoded
import io.github.maxamiri.link.protocol.RegistryV2
import io.github.maxamiri.link.protocol.Role

/**
 * The intent extras a **debug build** reads to put a device on the bench with its own identity
 * : own device ID, the registry file in hex, the own private scalar in
 * hex. The names are also the `am start` flags of the bench procedure; all are strings (`--es`).
 * Both apps use the same three names; `ntl.payload` and `ntl.send` are the battery app's own
 * ("both apps").
 */
object NtlExtras {
    /** The own device ID of DEF-3, decimal, e.g. `202` (battery) or `101` (wired). */
    const val DEVICE_ID = "ntl.deviceId"

    /** The v2 binary registry file (DEF-R-1), hex, e.g. the 134-octet demo registry of TC-21. */
    const val REGISTRY = "ntl.registry"

    /** The own private scalar of REQ-R-11, hex, 32 octets (SEC-14 test credentials). */
    const val PRIVATE_KEY = "ntl.privateKey"

    /** The battery app: the payload to submit, UTF-8 text (REQ-M-24: opaque, 0 to 480 octets). */
    const val PAYLOAD = "ntl.payload"

    /**
     * The battery app: the number of submissions to make, one after another, each after the
     * outcome and cooldown of the previous one .
     */
    const val SEND = "ntl.send"

    /** The battery app's payload of a debug build that gets no [PAYLOAD] extra. */
    const val DEFAULT_PAYLOAD = "NTL-T181"

    /**
     * The battery app: the size of the payload to push, decimal — a payload of that many zero
     * octets (0 to 65 535). Replaces [PAYLOAD] when it is given ("size of the payload to
     * push").
     */
    const val PAYLOAD_BYTES = "ntl.payloadBytes"

    /** The wired app: the message number of the offer (1 to 65 534, REQ-A-23). */
    const val OFFER_NUMBER = "ntl.offerNumber"

    /**
     * The wired app: the size of the payload to offer in octets; `0` offers nothing ("not ready",
     * REQ-M-54).
     */
    const val OFFER_SIZE = "ntl.offerSize"

    /** The wired app: the signed registry changes (a list of changes, hex) to give the device. */
    const val CHANGES = "ntl.changes"

    /** The wired app: a file whose text is the list of changes, hex (one line, or lines of hex). */
    const val CHANGES_FILE = "ntl.changesFile"

    /** REQ-R-14: the platform's public key, 33 octets, hex (a debug build's test credential). */
    const val PLATFORM_KEY = "ntl.platformKey"

    /** All extra names, in the order of the documentation. */
    val ALL: List<String> =
        listOf(
            DEVICE_ID,
            REGISTRY,
            PRIVATE_KEY,
            PAYLOAD,
            SEND,
            PAYLOAD_BYTES,
            OFFER_NUMBER,
            OFFER_SIZE,
            CHANGES,
            CHANGES_FILE,
            PLATFORM_KEY,
        )
}

/**
 * REQ-A-1, REQ-R-1, REQ-R-11: a device's provisioned identity — its own device ID, the v2 binary
 * registry (registry.md §4, the 134-octet demo registry of conformance.md §3) and its own private
 * scalar.
 *
 * [parse] is the one place the registry octets and the scalar come in: from the intent extras of a
 * debug build or from the debug credentials of the build
 * (`DemoCredentials`; the release stub has none, so a release build is provisioned out of band,
 * REQ-R-11). The registry is decoded and validated as a whole by the protocol core
 * ([RegistryV2.decode]: REQ-R-1 … REQ-R-6); the own ID must have an entry of the **own role**
 * [role] in it (REQ-R-13, and the Nordic adapters refuse to start without it,
 * `nordic/src/app_keys.c`): a battery device needs a battery entry, a wired device a wired entry
 * (its `gattServiceUUID` and `broadcastKey` come from that entry, REQ-G-1, REQ-M-1).
 *
 * Shared by both apps (`Common`); pure, unit-tested.
 *
 * @property deviceId the own device ID (DEF-3)
 * @property registry the decoded and validated registry
 * @property privateScalar the own private scalar, 32 octets
 */
class NtlProvisioning(
    val deviceId: UInt,
    val registry: RegistryV2,
    val privateScalar: ByteArray,
) {
    companion object {
        /** The length of the own private scalar, 32 octets. */
        const val PRIVATE_SCALAR_LENGTH = 32

        /**
         * Parses the provisioned identity and validates it.
         *
         * @param deviceIdText the own device ID, decimal
         * @param registryHex the registry file, hex
         * @param privateScalarHex the own private scalar, hex
         * @param role the role of the own entry (a battery device or a wired device)
         * @return the provisioning, or the reason it is refused
         */
        fun parse(
            deviceIdText: String?,
            registryHex: String?,
            privateScalarHex: String?,
            role: Role = Role.BATTERY,
        ): Decoded<NtlProvisioning> {
            if (deviceIdText.isNullOrBlank()) {
                return Decoded.Err(DecodeError.MISSING_FIELD, "no own device ID (${NtlExtras.DEVICE_ID})")
            }
            val deviceId =
                deviceIdText.trim().toUIntOrNull()
                    ?: return Decoded.Err(
                        DecodeError.BAD_VALUE,
                        "the own device ID is a decimal u32, not \"$deviceIdText\"",
                    )
            if (deviceId == 0u) {
                return Decoded.Err(DecodeError.BAD_VALUE, "the own device ID is never 0 (REQ-R-3)")
            }
            if (registryHex.isNullOrBlank()) {
                return Decoded.Err(DecodeError.MISSING_FIELD, "no registry (${NtlExtras.REGISTRY})")
            }
            val registryBytes =
                when (val decoded = hexToBytes(registryHex)) {
                    is Decoded.Ok -> decoded.value
                    is Decoded.Err -> return Decoded.Err(decoded.error, "registry: ${decoded.detail}")
                }
            val registry =
                when (val decoded = RegistryV2.decode(registryBytes)) {
                    is Decoded.Ok -> decoded.value
                    is Decoded.Err -> return Decoded.Err(decoded.error, "registry: ${decoded.detail}")
                }
            if (registry.lookup(deviceId, role) == null) {
                return Decoded.Err(
                    DecodeError.BAD_VALUE,
                    "registry: device $deviceId is not a ${role.name.lowercase()} entry (REQ-R-13)",
                )
            }
            if (privateScalarHex.isNullOrBlank()) {
                return Decoded.Err(DecodeError.MISSING_FIELD, "no own private scalar (${NtlExtras.PRIVATE_KEY})")
            }
            val scalar =
                when (val decoded = hexToBytes(privateScalarHex)) {
                    is Decoded.Ok -> decoded.value
                    is Decoded.Err -> return Decoded.Err(decoded.error, "private scalar: ${decoded.detail}")
                }
            if (scalar.size != PRIVATE_SCALAR_LENGTH) {
                return Decoded.Err(
                    DecodeError.BAD_LENGTH,
                    "private scalar: $PRIVATE_SCALAR_LENGTH octets, not ${scalar.size}",
                )
            }
            return Decoded.Ok(NtlProvisioning(deviceId, registry, scalar))
        }

        /**
         * Hex octets, upper or lower case; whitespace, `:` and `-` are ignored so that a registry
         * pasted from a hex dump or a UUID list still parses.
         *
         * @param text the hex text
         * @return the octets, or the reason it is not hex
         */
        fun hexToBytes(text: String): Decoded<ByteArray> {
            val cleaned = text.filterNot { it.isWhitespace() || it == ':' || it == '-' || it == '_' }
            if (cleaned.isEmpty()) {
                return Decoded.Err(DecodeError.BAD_LENGTH, "no octets")
            }
            if (cleaned.length % 2 != 0) {
                return Decoded.Err(DecodeError.BAD_FORMAT, "odd number of hex characters (${cleaned.length})")
            }
            val out = ByteArray(cleaned.length / 2)
            for (index in out.indices) {
                val high = hexDigit(cleaned[index * 2])
                val low = hexDigit(cleaned[index * 2 + 1])
                if (high < 0 || low < 0) {
                    return Decoded.Err(DecodeError.BAD_FORMAT, "a non-hex character at offset ${index * 2}")
                }
                out[index] = ((high shl 4) or low).toByte()
            }
            return Decoded.Ok(out)
        }

        private fun hexDigit(character: Char): Int =
            when (character) {
                in '0'..'9' -> character - '0'
                in 'a'..'f' -> character - 'a' + 10
                in 'A'..'F' -> character - 'A' + 10
                else -> -1
            }
    }
}
