// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import io.github.maxamiri.link.protocol.DecodeError
import io.github.maxamiri.link.protocol.Decoded
import io.github.maxamiri.link.protocol.KeyDerivation
import java.math.BigInteger
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.interfaces.ECPrivateKey
import java.security.spec.ECPrivateKeySpec

/**
 * REQ-A-1: the device's own private key **by handle** — the one place the app reaches its private
 * key, and the seam the Android Keystore stands behind (`KeyAgreement` on the Keystore key
 * on API ≥ 31, a wrapped software key on API 26–30). Nothing here returns the scalar or a derived
 * key to the caller: the only operation is the agreement with a peer public key.
 *
 * Both apps of the reference implementation share this class (`Common`), so the battery adapter
 * and the wired adapter use the one implementation.
 *
 * A compiler seam for the JVM tests: a fake stands for the key (the tests use the demo scalar).
 */
fun interface OwnKey {
    /**
     * REQ-C-2: the shared secret `Z = x([d]Q)`, 32 octets, of the own private key `d` and the peer
     * public key [peerPublicKey] (33 octets, SEC1 compressed, REQ-R-6).
     *
     * @param peerPublicKey the peer's `publicKey` field of its registry entry
     * @return the 32 octets of `Z`, or the refusal of [KeyDerivation.agree]
     */
    fun agree(peerPublicKey: ByteArray): Decoded<ByteArray>
}

/**
 * The debug implementation of [OwnKey]: the own private scalar of the provisioned credentials in
 * memory (REQ-R-11: the demo scalar is a test credential, SEC-14, supplied by the debug build only).
 *
 * NOT for release builds, which use the Android Keystore. The scalar is the
 * 32-octet big-endian P-256 private key of the registry provisioner; the private key object is
 * built once and never leaves this class.
 *
 * @param privateScalar the own private scalar, 32 octets, big-endian
 */
class ScalarOwnKey(
    privateScalar: ByteArray,
) : OwnKey {
    private val own: ECPrivateKey? =
        try {
            if (privateScalar.size != SCALAR_LENGTH) {
                null
            } else {
                KeyFactory
                    .getInstance("EC")
                    .generatePrivate(
                        ECPrivateKeySpec(BigInteger(1, privateScalar), KeyDerivation.parameterSpec()),
                    ) as ECPrivateKey
            }
        } catch (e: GeneralSecurityException) {
            null
        }

    override fun agree(peerPublicKey: ByteArray): Decoded<ByteArray> {
        val key = own ?: return Decoded.Err(DecodeError.BAD_VALUE, "no valid own private scalar (32 octets)")
        val peer =
            when (val parsed = KeyDerivation.publicKeyFromCompressed(peerPublicKey)) {
                is Decoded.Ok -> parsed.value
                is Decoded.Err -> return parsed
            }
        return KeyDerivation.agree(key, peer)
    }

    companion object {
        /** The length of the P-256 private scalar, 32 octets. */
        const val SCALAR_LENGTH: Int = 32
    }
}
