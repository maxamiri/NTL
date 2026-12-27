// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TC-6 (T4): the AES-128-GCM known answer with an empty plaintext and empty associated
 * data (NIST CAVP `gcmEncryptExtIV128.rsp`, PTlen 0, AADlen 0, Taglen 128, Count 0): the
 * ciphertext is empty and only the tag is returned.
 */
class Tc6GcmEmptyTest {
    private val key = hex("11754cd72aec309bf52f7687212e8957")
    private val iv = hex("3c819d9a9bed087615030b65")
    private val tag = hex("250327c674aaf477aef2675748cf6971")

    @Test
    fun tc6_sealOfTheEmptyPlaintextAndEmptyAad_isTheTag() {
        val sealed = Aead.seal(key, iv, ByteArray(0), ByteArray(0)).ok()
        assertEquals(16, sealed.size)
        assertArrayEquals(tag, sealed)
    }

    @Test
    fun tc6_openOfTheTagOnly_returnsAnEmptyPlaintext() {
        assertArrayEquals(ByteArray(0), Aead.open(key, iv, ByteArray(0), tag).ok())
    }
}
