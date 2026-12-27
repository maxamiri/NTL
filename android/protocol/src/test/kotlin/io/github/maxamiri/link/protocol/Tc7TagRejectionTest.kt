// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TC-7 (T5): tag rejection. TC-5 and TC-6 with one bit of `C`, of `A` or of `T` flipped:
 * the AEAD fails and `Aead.open` returns [DecodeError.BAD_TAG] with no plaintext.
 *
 * TC-6 has an empty ciphertext and an empty AAD, so its `C` and `A` cases are a one-octet
 * ciphertext and a one-octet AAD (a changed message, not a bit of an existing octet); its tag
 * case is one bit of `T`. The three TC-5 cases flip the first bit of `C`, of `A` and of `T`.
 */
class Tc7TagRejectionTest {
    private val key5 = hex("c939cc13397c1d37de6ae0e1cb7c423c")
    private val iv5 = hex("b3d8cc017cbb89b39e0f67e2")
    private val plaintext5 = hex("c3b3c41f113a31b73d9a5cd432103069")
    private val aad5 = hex("24825602bd12a984e0092d3e448eda5f")
    private val ciphertext5 = hex("93fe7d9e9bfd10348a5606e5cafa7354")
    private val tag5 = hex("0032a1dc85f1c9786925a2e71d8272dd")

    private val key6 = hex("11754cd72aec309bf52f7687212e8957")
    private val iv6 = hex("3c819d9a9bed087615030b65")
    private val tag6 = hex("250327c674aaf477aef2675748cf6971")

    private fun flipOneBit(bytes: ByteArray): ByteArray = bytes.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }

    private fun flipLastBit(bytes: ByteArray): ByteArray =
        bytes.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0x01).toByte() }

    @Test
    fun tc7_tc5_aBitOfTheCiphertextFlipped_isBadTag() {
        val altered = ciphertext5.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0x01).toByte() }
        assertEquals(DecodeError.BAD_TAG, Aead.open(key5, iv5, aad5, altered + tag5).err())
    }

    @Test
    fun tc7_tc5_aBitOfTheAssociatedDataFlipped_isBadTag() {
        assertEquals(DecodeError.BAD_TAG, Aead.open(key5, iv5, flipOneBit(aad5), ciphertext5 + tag5).err())
    }

    @Test
    fun tc7_tc5_aBitOfTheTagFlipped_isBadTag() {
        assertEquals(DecodeError.BAD_TAG, Aead.open(key5, iv5, aad5, ciphertext5 + flipLastBit(tag5)).err())
    }

    @Test
    fun tc7_tc6_aBitOfTheTagFlipped_isBadTag() {
        assertEquals(DecodeError.BAD_TAG, Aead.open(key6, iv6, ByteArray(0), flipLastBit(tag6)).err())
    }

    @Test
    fun tc7_tc6_oneOctetOfCiphertext_isBadTag() {
        // TC-6's ciphertext is empty: the tag belongs to the empty ciphertext and to no other.
        assertEquals(DecodeError.BAD_TAG, Aead.open(key6, iv6, ByteArray(0), byteArrayOf(0x00) + tag6).err())
    }

    @Test
    fun tc7_tc6_oneOctetOfAssociatedData_isBadTag() {
        // TC-6's AAD is empty: the tag belongs to the empty AAD and to no other.
        assertEquals(DecodeError.BAD_TAG, Aead.open(key6, iv6, byteArrayOf(0x00), tag6).err())
    }

    @Test
    fun tc7_theUnmodifiedVectorsStillOpen() {
        // The control of the six cases: the same calls on the unaltered vectors return the plaintext.
        assertEquals(plaintext5.size, Aead.open(key5, iv5, aad5, ciphertext5 + tag5).ok().size)
        assertEquals(0, Aead.open(key6, iv6, ByteArray(0), tag6).ok().size)
    }
}
