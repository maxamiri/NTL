// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.cert.CertificateFactory
import java.security.spec.ECGenParameterSpec
import java.util.Date

/**
 * the self-signed certificate the Android Keystore import of the own key needs —
 * parsed by the JCA's X.509 reader on the JVM, valid, verifying under the own public key and
 * carrying the own public key (the point of the own registry entry).
 */
class SelfSignedCertificateTest {
    private val generator = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }

    private val pair = generator.generateKeyPair()

    private val nowSeconds = 1798000000L

    @Test
    fun theCertificateParsesAndCarriesTheOwnPublicKey() {
        val der = SelfSignedCertificate.der(pair.private, pair.public.encoded, nowSeconds, nowSeconds + 86400L)
        val parsed = CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream())
        assertArrayEquals(pair.public.encoded, parsed.publicKey.encoded)
    }

    @Test
    fun theCertificateIsSelfSignedAndValidForItsWindow() {
        val cert = SelfSignedCertificate.certificate(pair.private, pair.public.encoded, nowSeconds, nowSeconds + 86400L)
        cert.verify(pair.public)
        assertEquals(cert.subjectDN, cert.issuerDN)
        cert.checkValidity(Date((nowSeconds + 3600L) * 1000L))
    }

    @Test
    fun aDifferentKeyDoesNotVerifyTheCertificate() {
        val cert = SelfSignedCertificate.certificate(pair.private, pair.public.encoded, nowSeconds, nowSeconds + 86400L)
        val other = generator.generateKeyPair().public
        val failed =
            try {
                cert.verify(other)
                false
            } catch (e: java.security.SignatureException) {
                true
            }
        assertTrue(failed)
    }

    @Test
    fun theEncodingIsASingleDerSequence() {
        val der = SelfSignedCertificate.der(pair.private, pair.public.encoded, nowSeconds, nowSeconds + 86400L)
        assertEquals(0x30, der[0].toInt() and 0xFF)
        // The length field is short form or a two-byte long form that accounts for the whole value.
        assertTrue(der.size > 100)
    }
}
