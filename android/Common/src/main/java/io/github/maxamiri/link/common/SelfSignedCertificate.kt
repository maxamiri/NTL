// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import java.security.PrivateKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * the self-signed X.509 certificate the Android Keystore import of the own P-256 key
 * needs.
 *
 * `KeyStore.setEntry(alias, PrivateKeyEntry(privateKey, certificateChain), KeyProtection)` is the
 * only public way to import a key into the Android Keystore, and a `PrivateKeyEntry` requires a
 * certificate (the KeyProtection documentation: "Certificate chain with the first certificate
 * containing the corresponding EC public key"). The provisioning authority delivers the registry
 * and the private scalar only — there is no certificate in the protocol (§4.5, REQ-R-11) — so the
 * app builds a minimal, self-signed certificate over the **public key of its own registry entry**:
 * nothing in the protocol verifies it, it is the handle the Keystore API asks for.
 *
 * The certificate is DER: a version-3 TBSCertificate (serial 1, `ecdsa-with-SHA256`, issuer and
 * subject `CN=NTL`, the validity, the SubjectPublicKeyInfo of the own registry entry) signed with
 * the own private key. Pure JCA + a small DER writer; no Android type, so the unit tests check on
 * the JVM that `CertificateFactory("X.509")` parses it, that it verifies under the own public key
 * and that its public key is the registry's point (`SelfSignedCertificateTest`).
 */
object SelfSignedCertificate {
    /** `ecdsa-with-SHA256`, OID 1.2.840.10045.4.3.2, as a complete DER AlgorithmIdentifier body (no parameters, RFC 5758 §3.2). */
    private val ECDSA_WITH_SHA256_OID: ByteArray =
        byteArrayOf(0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x04, 0x03, 0x02)

    /** `commonName`, OID 2.5.4.3. */
    private val COMMON_NAME_OID: ByteArray = byteArrayOf(0x06, 0x03, 0x55, 0x04, 0x03)

    /** The subject and issuer name of the certificate: `CN=NTL`. */
    private const val NAME = "NTL"

    /**
     * A self-signed certificate over [publicKeySpki], signed with [privateKey].
     *
     * @param privateKey the own P-256 private key (the key being imported)
     * @param publicKeySpki the own public key in `X.509` SubjectPublicKeyInfo form (what
     *     `PublicKey.getEncoded()` returns for an EC key)
     * @param notBeforeSeconds the validity start, seconds since 1970-01-01T00:00:00Z
     * @param notAfterSeconds the validity end, seconds since 1970-01-01T00:00:00Z
     * @return the DER bytes of the certificate
     */
    fun der(
        privateKey: PrivateKey,
        publicKeySpki: ByteArray,
        notBeforeSeconds: Long,
        notAfterSeconds: Long,
    ): ByteArray {
        val algorithm = algorithmIdentifier()
        val name = name()
        val tbs =
            sequence(
                contextSpecific(0, integer(2)),
                integer(1),
                algorithm,
                name,
                sequence(utcTime(notBeforeSeconds), utcTime(notAfterSeconds)),
                name,
                publicKeySpki,
            )
        val signature =
            Signature.getInstance("SHA256withECDSA").run {
                initSign(privateKey)
                update(tbs)
                sign()
            }
        return sequence(tbs, algorithm, bitString(signature))
    }

    /**
     * The certificate of [der] as an [X509Certificate].
     *
     * @param privateKey the own P-256 private key
     * @param publicKeySpki the own public key in `X.509` SubjectPublicKeyInfo form
     * @param notBeforeSeconds the validity start, seconds since 1970-01-01T00:00:00Z
     * @param notAfterSeconds the validity end, seconds since 1970-01-01T00:00:00Z
     * @return the certificate
     */
    fun certificate(
        privateKey: PrivateKey,
        publicKeySpki: ByteArray,
        notBeforeSeconds: Long,
        notAfterSeconds: Long,
    ): X509Certificate {
        val der = der(privateKey, publicKeySpki, notBeforeSeconds, notAfterSeconds)
        return CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate
    }

    /** The AlgorithmIdentifier `ecdsa-with-SHA256` (the parameters are absent, RFC 5758 §3.2). */
    private fun algorithmIdentifier(): ByteArray = sequence(ECDSA_WITH_SHA256_OID)

    /** The name `CN=NTL`: `SEQUENCE { SET { SEQUENCE { OID commonName, UTF8String NTL } } }`. */
    private fun name(): ByteArray = sequence(set(sequence(COMMON_NAME_OID, tlv(0x0C, NAME.toByteArray(Charsets.US_ASCII)))))

    private fun utcTime(seconds: Long): ByteArray {
        val format = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US)
        format.timeZone = TimeZone.getTimeZone("UTC")
        return tlv(0x17, format.format(Date(seconds * 1000L)).toByteArray(Charsets.US_ASCII))
    }

    private fun bitString(bytes: ByteArray): ByteArray = tlv(0x03, byteArrayOf(0) + bytes)

    private fun integer(value: Int): ByteArray {
        require(value in 0..0x7F) { "the DER writer encodes small non-negative integers only" }
        return tlv(0x02, byteArrayOf(value.toByte()))
    }

    private fun contextSpecific(
        tag: Int,
        content: ByteArray,
    ): ByteArray = tlv(0xA0 or tag, content)

    private fun sequence(vararg parts: ByteArray): ByteArray = tlv(0x30, concat(parts))

    private fun set(vararg parts: ByteArray): ByteArray = tlv(0x31, concat(parts))

    private fun concat(parts: Array<out ByteArray>): ByteArray {
        val out = ByteArray(parts.sumOf { it.size })
        var offset = 0
        for (part in parts) {
            part.copyInto(out, offset)
            offset += part.size
        }
        return out
    }

    private fun tlv(
        tag: Int,
        content: ByteArray,
    ): ByteArray = byteArrayOf(tag.toByte()) + length(content.size) + content

    private fun length(size: Int): ByteArray =
        when {
            size < 0x80 -> byteArrayOf(size.toByte())
            size < 0x100 -> byteArrayOf(0x81.toByte(), size.toByte())
            else -> byteArrayOf(0x82.toByte(), (size shr 8).toByte(), size.toByte())
        }
}
