// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TC-5 (T3): the AES-128-GCM with associated data known answer of NIST CAVP
 * (`gcmEncryptExtIV128.rsp`, IVlen 96, PTlen 128, AADlen 128, Taglen 128, Count 0).
 *
 * The whole envelope of REQ-C-7 is the primitive here: `Aead.seal` returns `ciphertext ‖ tag`
 * and `Aead.open` verifies the tag before it returns the plaintext (REQ-C-9).
 */
class Tc5GcmTest {
    private val key = hex("c939cc13397c1d37de6ae0e1cb7c423c")
    private val iv = hex("b3d8cc017cbb89b39e0f67e2")
    private val plaintext = hex("c3b3c41f113a31b73d9a5cd432103069")
    private val aad = hex("24825602bd12a984e0092d3e448eda5f")
    private val ciphertext = hex("93fe7d9e9bfd10348a5606e5cafa7354")
    private val tag = hex("0032a1dc85f1c9786925a2e71d8272dd")

    @Test
    fun tc5_seal_isTheCiphertextAndTheTag() {
        val sealed = Aead.seal(key, iv, aad, plaintext).ok()
        assertArrayEquals(ciphertext + tag, sealed)
        assertEquals(plaintext.size + Aead.TAG_LENGTH, sealed.size)
    }

    @Test
    fun tc5_open_returnsThePlaintext() {
        assertArrayEquals(plaintext, Aead.open(key, iv, aad, ciphertext + tag).ok())
    }

    @Test
    fun tc5_theAadIsAuthenticated() {
        // The same ciphertext and tag with another AAD is refused (REQ-C-9).
        val otherAad = aad.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        assertEquals(DecodeError.BAD_TAG, Aead.open(key, iv, otherAad, ciphertext + tag).err())
    }
}
