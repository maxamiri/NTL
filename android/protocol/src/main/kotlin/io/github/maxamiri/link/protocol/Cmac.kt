// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/**
 * AES-128-CMAC of NIST SP 800-38B (DEF-C-1, REQ-M-1) and its first 8 octets, `MAC8`, the tag of
 * the broadcast payload of DEF-M-1.
 *
 * The JCA of the JDK has no `CMAC` transformation, so the algorithm is written here from
 * SP 800-38B §6.1–§6.2 on the single-block primitive `AES/ECB/NoPadding`:
 * `L = AES_K(0^128)`, the subkeys `K1 = L << 1` (with the constant Rb = `0x87` when the top bit
 * shifts out) and `K2 = K1 << 1`, the last block XORed with `K1` when the message is a non-empty
 * multiple of the block length and with `K2` after the padding `0x80` otherwise, and the CBC
 * chaining of the AES calls.
 *
 * The self-check of TC-13 is the NIST SP 800-38B Appendix D.1: under the key
 * `2b7e151628aed2a6abf7158809cf4f3c` the empty message gives `bb1d6929…756746` and
 * `6bc1bee22e409f96e93d7e117393172a` gives `070a16b4…04a287c`.
 */
object Cmac {
    /** The length of the AES-128 key, 16 octets (DEF-C-1). */
    const val KEY_LENGTH = 16

    /** The block length of AES, 16 octets. */
    const val BLOCK_LENGTH = 16

    /** The length of the full CMAC, 16 octets (REQ-M-1). */
    const val MAC_LENGTH = 16

    /** The length of `MAC8`, the truncated tag of REQ-M-1, 8 octets. */
    const val MAC8_LENGTH = 8

    /** The JCA transformation of the block cipher: one block, no padding. */
    private const val TRANSFORMATION = "AES/ECB/NoPadding"

    /** The constant Rb of SP 800-38B §5 for a 128-bit block: `0x00…0087`. */
    private const val RB = 0x87

    /** The JCA name of the key algorithm. */
    private const val ALGORITHM = "AES"

    /**
     * SP 800-38B §6.2: the CMAC of [message] under [key].
     *
     * @param key the 16-octet AES-128 key
     * @param message the message, 0 or more octets
     * @return the 16 octets of the CMAC, or [DecodeError.BAD_LENGTH] if [key] is not 16 octets
     */
    fun mac(
        key: ByteArray,
        message: ByteArray,
    ): Decoded<ByteArray> {
        if (key.size != KEY_LENGTH) {
            return Decoded.Err(DecodeError.BAD_LENGTH, "CMAC key is $KEY_LENGTH octets, not ${key.size}")
        }
        return try {
            val block = Cipher.getInstance(TRANSFORMATION)
            block.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, ALGORITHM))
            val subkeys = subkeys(block)
            var state = ByteArray(BLOCK_LENGTH)
            for (part in chainedBlocks(message, subkeys.first, subkeys.second)) {
                state = block.doFinal(xor(state, part))
            }
            Decoded.Ok(state)
        } catch (e: GeneralSecurityException) {
            Decoded.Err(DecodeError.BAD_VALUE, "AES block encryption failed: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    /**
     * REQ-M-1: `MAC8` = the first 8 octets of [mac].
     *
     * @param key the 16-octet broadcast key `K_bc`
     * @param message the message, 0 or more octets
     * @return the 8 octets, or the refusal of [mac]
     */
    fun mac8(
        key: ByteArray,
        message: ByteArray,
    ): Decoded<ByteArray> =
        when (val full = mac(key, message)) {
            is Decoded.Err -> full
            is Decoded.Ok -> Decoded.Ok(full.value.copyOf(MAC8_LENGTH))
        }

    /** `L = AES_K(0^128)`, `K1 = L << 1`, `K2 = K1 << 1` (SP 800-38B §6.1). */
    private fun subkeys(block: Cipher): Pair<ByteArray, ByteArray> {
        val l = block.doFinal(ByteArray(BLOCK_LENGTH))
        val k1 = double(l)
        return Pair(k1, double(k1))
    }

    /**
     * The blocks the CMAC chains: every block but the last is the message as it is, the last is
     * XORed with `K1` (complete last block) or padded with `0x80` and XORed with `K2`
     * (SP 800-38B §6.2).
     */
    private fun chainedBlocks(
        message: ByteArray,
        k1: ByteArray,
        k2: ByteArray,
    ): List<ByteArray> {
        val full = message.size / BLOCK_LENGTH
        val complete = message.isNotEmpty() && message.size % BLOCK_LENGTH == 0
        val blocks = ArrayList<ByteArray>(if (complete) full else full + 1)
        if (complete) {
            for (index in 0 until full - 1) {
                blocks.add(message.copyOfRange(index * BLOCK_LENGTH, (index + 1) * BLOCK_LENGTH))
            }
            blocks.add(xor(message.copyOfRange((full - 1) * BLOCK_LENGTH, full * BLOCK_LENGTH), k1))
        } else {
            for (index in 0 until full) {
                blocks.add(message.copyOfRange(index * BLOCK_LENGTH, (index + 1) * BLOCK_LENGTH))
            }
            val last = ByteArray(BLOCK_LENGTH)
            val rest = message.size - full * BLOCK_LENGTH
            System.arraycopy(message, full * BLOCK_LENGTH, last, 0, rest)
            last[rest] = 0x80.toByte()
            blocks.add(xor(last, k2))
        }
        return blocks
    }

    /** SP 800-38B §6.1: `block << 1`, with the constant Rb XORed in when the top bit is shifted out. */
    private fun double(block: ByteArray): ByteArray {
        val out = ByteArray(BLOCK_LENGTH)
        var carry = 0
        for (index in BLOCK_LENGTH - 1 downTo 0) {
            val value = block[index].toInt() and 0xFF
            out[index] = (((value shl 1) and 0xFF) or carry).toByte()
            carry = (value shr 7) and 1
        }
        if (carry != 0) {
            out[BLOCK_LENGTH - 1] = (out[BLOCK_LENGTH - 1].toInt() xor RB).toByte()
        }
        return out
    }

    /** The XOR of two blocks of [BLOCK_LENGTH] octets. */
    private fun xor(
        a: ByteArray,
        b: ByteArray,
    ): ByteArray = ByteArray(BLOCK_LENGTH) { index -> (a[index].toInt() xor b[index].toInt()).toByte() }
}
