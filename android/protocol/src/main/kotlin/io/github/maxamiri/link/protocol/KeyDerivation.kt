// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.EllipticCurve
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Key agreement, the curve check and the HKDF key schedule of §2.2 (REQ-C-1 … REQ-C-3).
 *
 * The suite is fixed (DEF-C-1): ECDH on P-256 (secp256r1), HKDF with HMAC-SHA-256, salt `0x00`×32,
 * `L = 16` and the two info strings of REQ-C-3: `"NTL-v1 B-to-W"` and `"NTL-v1 W-to-B"` (13 octets
 * each, ASCII, no terminator). There is no third key in 1.0.0: the code of the
 * nonce message is a CMAC under the wired device's broadcast key. Only the JDK's JCA is used.
 */
object KeyDerivation {
    /** The only curve of the suite: P-256, by its SEC name (REQ-C-1, DEF-C-1). */
    const val CURVE_NAME = "secp256r1"

    /** The length of the shared secret `Z`: the 32-octet x-coordinate (REQ-C-2). */
    const val SECRET_LENGTH = 32

    /** The length of a derived key: AES-128, `L = 16` (REQ-C-3). */
    const val KEY_LENGTH = 16

    /** The length of the HKDF salt: `0x00`×32 (REQ-C-3). */
    const val SALT_LENGTH = 32

    /** The length of the registry's compressed public key: `0x02`/`0x03` ‖ x (§4.2). */
    const val COMPRESSED_KEY_LENGTH = 33

    /** The length of the compressed point prefix, one octet (§4.2). */
    const val PREFIX_LENGTH = 1

    /** The length of a SHA-256 output, the HashLen of the HKDF (RFC 5869). */
    const val HASH_LENGTH = 32

    /** The HMAC of the HKDF (DEF-C-1). */
    private const val HMAC = "HmacSHA256"

    /** The info string of `K_BW` (battery → wired), ASCII, 13 octets, no terminator (REQ-C-3). */
    const val INFO_BW_TEXT = "NTL-v1 B-to-W"

    /** The info string of `K_WB` (wired → battery), ASCII, 13 octets, no terminator (REQ-C-3). */
    const val INFO_WB_TEXT = "NTL-v1 W-to-B"

    /** The even-y prefix of a compressed point: `0x02` (§4.2). */
    private const val PREFIX_EVEN = 0x02

    /** The odd-y prefix of a compressed point: `0x03` (§4.2). */
    private const val PREFIX_ODD = 0x03

    /**
     * The parameters of P-256 (secp256r1) as the JDK's `EC` algorithm parameters give them.
     */
    private val P256: ECParameterSpec by lazy {
        AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec(CURVE_NAME))
            getParameterSpec(ECParameterSpec::class.java)
        }
    }

    /**
     * The parameters of P-256 (secp256r1).
     *
     * @return the parameter specification the keys of the suite are built with (REQ-C-1)
     */
    fun parameterSpec(): ECParameterSpec = P256

    /**
     * REQ-C-1: whether [key] is a public key of P-256 with the named parameters of that curve and
     * a finite point on the curve.
     *
     * @param key the public key to validate
     * @return true if the key may be used in an agreement (REQ-C-1)
     */
    fun isValidPublicKey(key: ECPublicKey): Boolean {
        val params = key.params ?: return false
        if (params.curve != P256.curve || params.generator != P256.generator) {
            return false
        }
        if (params.order != P256.order || params.cofactor != P256.cofactor) {
            return false
        }
        return isOnCurve(key.w, params.curve)
    }

    /**
     * REQ-C-1: the P-256 public key of the 33-octet compressed point `0x02`/`0x03` ‖ x of §4.2.
     *
     * @param compressed the 33 octets of the registry's public key field
     * @return the key, or [DecodeError.BAD_LENGTH] / [DecodeError.BAD_VALUE]
     */
    fun publicKeyFromCompressed(compressed: ByteArray): Decoded<ECPublicKey> {
        if (compressed.size != COMPRESSED_KEY_LENGTH) {
            return Decoded.Err(
                DecodeError.BAD_LENGTH,
                "compressed public key is $COMPRESSED_KEY_LENGTH octets, not ${compressed.size}",
            )
        }
        val prefix = compressed[0].toInt() and 0xFF
        if (prefix != PREFIX_EVEN && prefix != PREFIX_ODD) {
            return Decoded.Err(DecodeError.BAD_VALUE, "compressed point prefix is 0x%02x".format(prefix))
        }
        val curve = P256.curve
        val p = (curve.field as ECFieldFp).p
        val x = BigInteger(1, compressed.copyOfRange(PREFIX_LENGTH, COMPRESSED_KEY_LENGTH))
        if (x >= p) {
            return Decoded.Err(DecodeError.BAD_VALUE, "x is not a field element of P-256")
        }
        val rhs = rightHandSide(x, curve)
        if (rhs.signum() == 0) {
            return Decoded.Err(DecodeError.BAD_VALUE, "no point of P-256 has this x")
        }
        val root = rhs.modPow(p.add(BigInteger.ONE).shiftRight(2), p)
        if (root.multiply(root).mod(p) != rhs) {
            return Decoded.Err(DecodeError.BAD_VALUE, "no point of P-256 has this x")
        }
        val y = if (root.testBit(0) == (prefix == PREFIX_ODD)) root else p.subtract(root)
        return try {
            val key =
                KeyFactory
                    .getInstance("EC")
                    .generatePublic(ECPublicKeySpec(ECPoint(x, y), P256)) as ECPublicKey
            if (isValidPublicKey(key)) {
                Decoded.Ok(key)
            } else {
                Decoded.Err(DecodeError.BAD_VALUE, "the point is not a valid P-256 public key")
            }
        } catch (e: GeneralSecurityException) {
            Decoded.Err(DecodeError.BAD_VALUE, "not a P-256 public key: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    /**
     * The 33-octet compressed form of [key]: `0x02` (even y) or `0x03` (odd y) ‖ `x`.
     *
     * @param key the public key
     * @return the 33 octets, or [DecodeError.BAD_VALUE] if [key] is not a valid P-256 key
     */
    fun compressedPublicKey(key: ECPublicKey): Decoded<ByteArray> {
        if (!isValidPublicKey(key)) {
            return Decoded.Err(DecodeError.BAD_VALUE, "not a valid P-256 public key (REQ-C-1)")
        }
        val out = ByteArray(COMPRESSED_KEY_LENGTH)
        out[0] = (if (key.w.affineY.testBit(0)) PREFIX_ODD else PREFIX_EVEN).toByte()
        System.arraycopy(toFixedLength(key.w.affineX, SECRET_LENGTH), 0, out, 1, SECRET_LENGTH)
        return Decoded.Ok(out)
    }

    /**
     * REQ-C-2: the shared secret `Z = x([d]Q)`, the 32-octet big-endian x-coordinate.
     *
     * @param ownPrivate the device's own P-256 private key
     * @param peerPublic the peer's public key (from the registry)
     * @return the 32 octets of `Z`, or [DecodeError.BAD_VALUE]
     */
    fun agree(
        ownPrivate: ECPrivateKey,
        peerPublic: ECPublicKey,
    ): Decoded<ByteArray> {
        if (!isValidPublicKey(peerPublic)) {
            return Decoded.Err(DecodeError.BAD_VALUE, "the peer public key is not a valid P-256 key (REQ-C-1)")
        }
        return try {
            val agreement = KeyAgreement.getInstance("ECDH")
            agreement.init(ownPrivate)
            agreement.doPhase(peerPublic, true)
            val z = agreement.generateSecret()
            when {
                z.size != SECRET_LENGTH ->
                    Decoded.Err(
                        DecodeError.BAD_FORMAT,
                        "shared secret is ${z.size} octets, not $SECRET_LENGTH",
                    )
                z.all { it == 0.toByte() } ->
                    Decoded.Err(DecodeError.BAD_VALUE, "shared secret is all zero (REQ-C-2)")
                else -> Decoded.Ok(z)
            }
        } catch (e: GeneralSecurityException) {
            Decoded.Err(DecodeError.BAD_VALUE, "key agreement failed: ${e.message ?: e.javaClass.simpleName}")
        } catch (e: IllegalStateException) {
            Decoded.Err(DecodeError.BAD_VALUE, "key agreement failed: ${e.message ?: "illegal state"}")
        }
    }

    /**
     * RFC 5869 §2.2, the HKDF-Extract step: `PRK = HMAC-SHA-256(salt, IKM)`.
     *
     * @param salt the salt
     * @param ikm the input keying material
     * @return the 32-octet pseudo-random key
     */
    fun hkdfExtract(
        salt: ByteArray,
        ikm: ByteArray,
    ): ByteArray {
        val key = if (salt.isEmpty()) ByteArray(SALT_LENGTH) else salt
        val mac = Mac.getInstance(HMAC)
        mac.init(SecretKeySpec(key, HMAC))
        return mac.doFinal(ikm)
    }

    /**
     * RFC 5869 §2.3, the HKDF-Expand step.
     *
     * @param prk the pseudo-random key of [hkdfExtract]
     * @param info the context and application-specific info
     * @param length the length of the output, 0 to `255 × 32`
     * @return the `length` octets of OKM
     */
    fun hkdfExpand(
        prk: ByteArray,
        info: ByteArray,
        length: Int,
    ): ByteArray {
        require(length in 0..(MAX_EXPAND_BLOCKS * HASH_LENGTH)) {
            "HKDF-Expand length $length is outside 0..${MAX_EXPAND_BLOCKS * HASH_LENGTH}"
        }
        require(prk.isNotEmpty()) { "HKDF-Expand needs a non-empty PRK" }
        val mac = Mac.getInstance(HMAC)
        mac.init(SecretKeySpec(prk, HMAC))
        val okm = ByteArray(length)
        var block = ByteArray(0)
        var counter = 1
        var offset = 0
        while (offset < length) {
            mac.update(block)
            mac.update(info)
            mac.update(counter.toByte())
            block = mac.doFinal()
            val take = minOf(block.size, length - offset)
            System.arraycopy(block, 0, okm, offset, take)
            offset += take
            counter += 1
        }
        return okm
    }

    /**
     * HKDF (RFC 5869 §2) with [salt], the input keying material [ikm], the [info] and the output
     * length [length].
     *
     * @param salt the salt
     * @param ikm the input keying material
     * @param info the info string
     * @param length the length of the output
     * @return the `length` octets
     */
    fun hkdf(
        salt: ByteArray,
        ikm: ByteArray,
        info: ByteArray,
        length: Int,
    ): ByteArray = hkdfExpand(hkdfExtract(salt, ikm), info, length)

    /**
     * REQ-C-3: the two keys from `Z`.
     *
     * ```
     * PRK  = HMAC-SHA-256(key = 0x00^32, msg = Z)
     * K_BW = first 16 octets of HMAC-SHA-256(key = PRK, msg = "NTL-v1 B-to-W" || 0x01)
     * K_WB = first 16 octets of HMAC-SHA-256(key = PRK, msg = "NTL-v1 W-to-B" || 0x01)
     * ```
     *
     * @param z the 32-octet shared secret of [agree]
     * @return the two keys, or [DecodeError.BAD_LENGTH] / [DecodeError.BAD_VALUE]
     */
    fun directionalKeys(z: ByteArray): Decoded<DirectionalKeys> {
        if (z.size != SECRET_LENGTH) {
            return Decoded.Err(
                DecodeError.BAD_LENGTH,
                "shared secret is $SECRET_LENGTH octets, not ${z.size}",
            )
        }
        if (z.all { it == 0.toByte() }) {
            return Decoded.Err(DecodeError.BAD_VALUE, "shared secret is all zero (REQ-C-2)")
        }
        val prk = hkdfExtract(ByteArray(SALT_LENGTH), z)
        val kBW = hkdfExpand(prk, INFO_BW_TEXT.toByteArray(Charsets.US_ASCII), KEY_LENGTH)
        val kWB = hkdfExpand(prk, INFO_WB_TEXT.toByteArray(Charsets.US_ASCII), KEY_LENGTH)
        return Decoded.Ok(DirectionalKeys(kBW, kWB))
    }

    /** `x³ + ax + b (mod p)` of the curve [curve] at [x]. */
    private fun rightHandSide(
        x: BigInteger,
        curve: EllipticCurve,
    ): BigInteger =
        x
            .pow(3)
            .add(curve.a.multiply(x))
            .add(curve.b)
            .mod((curve.field as ECFieldFp).p)

    /** Whether [point] is a finite point on [curve], with both coordinates in `0..p−1`. */
    private fun isOnCurve(
        point: ECPoint,
        curve: EllipticCurve,
    ): Boolean {
        if (point == ECPoint.POINT_INFINITY) {
            return false
        }
        val field = curve.field as? ECFieldFp ?: return false
        val p = field.p
        val x = point.affineX ?: return false
        val y = point.affineY ?: return false
        if (x.signum() < 0 || x >= p || y.signum() < 0 || y >= p) {
            return false
        }
        return y.multiply(y).mod(p) == rightHandSide(x, curve)
    }

    /** The [length]-octet big-endian form of [value], left-padded with zeros. */
    private fun toFixedLength(
        value: BigInteger,
        length: Int,
    ): ByteArray {
        val bytes = value.toByteArray()
        val source =
            if (bytes.size > length) bytes.copyOfRange(bytes.size - length, bytes.size) else bytes
        val out = ByteArray(length)
        System.arraycopy(source, 0, out, length - source.size, source.size)
        return out
    }

    /** The number of HKDF-Expand blocks (the counter is one octet, 1…255; RFC 5869 §2.3). */
    private const val MAX_EXPAND_BLOCKS = 255
}

/**
 * The two keys of REQ-C-3. `kBW` is the key of everything the battery device sends (the data
 * message and the last ACK); `kWB` the key of everything the wired device sends (the ACK and the
 * fetched data). Both are 16 octets, derived from `Z` each time they are needed.
 *
 * @property kBW the battery → wired key `K_BW`
 * @property kWB the wired → battery key `K_WB`
 */
class DirectionalKeys(
    kBW: ByteArray,
    kWB: ByteArray,
) {
    val kBW: ByteArray = kBW.copyOf()
    val kWB: ByteArray = kWB.copyOf()

    override fun equals(other: Any?): Boolean = other is DirectionalKeys && kBW.contentEquals(other.kBW) && kWB.contentEquals(other.kWB)

    override fun hashCode(): Int = 31 * kBW.contentHashCode() + kWB.contentHashCode()

    /** No key octet is printed (REQ-A-19): only the lengths. */
    override fun toString(): String = "DirectionalKeys(kBW=${kBW.size} octets, kWB=${kWB.size} octets)"
}
