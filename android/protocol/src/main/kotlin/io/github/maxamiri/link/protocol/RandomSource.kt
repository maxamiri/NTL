// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import java.security.SecureRandom

/**
 * The source of the cryptographic random values (REQ-C-5): the challenge `W`
 * of every nonce frame (8 octets) and a new `B` of the battery device (12 octets) when it has none
 * held or the wired device changes. The core draws every value from here and never
 * keeps one of its own (REQ-A-1).
 *
 * The interface is the `ntl_random(uint8_t *out, size_t len)` of the C core: a call
 * fills the buffer and answers 0, or fails. A failure MUST NOT be replaced by a fixed or partly
 * filled value; [randomValue] answers null on a failure and on an all-zero value, and the two
 * session machines then refuse the operation (wired: no nonce frame, `NOT_NOW`; battery: no DATA
 * message, outcome `PROTOCOL`). A link-layer repetition of a message uses the same octets and
 * draws nothing.
 */
fun interface RandomSource {
    /**
     * Fills [out] with cryptographic random octets.
     *
     * @param out the buffer to fill
     * @return true if the generator filled the whole buffer, false if it failed ([out] MUST then
     *     not be used)
     */
    fun fill(out: ByteArray): Boolean

    /**
     * [length] octets from the generator, or null.
     *
     * The value is refused as a failure when the generator fails and when it is all zero (design
     * §2: "an all-zero W or B from the generator is treated as a failure").
     *
     * @param length the number of octets
     * @return the octets, or null
     */
    fun randomValue(length: Int): ByteArray? {
        val out = ByteArray(length)
        if (!fill(out)) {
            return null
        }
        if (out.all { it == 0.toByte() }) {
            return null
        }
        return out
    }
}

/**
 * The `SecureRandom` implementation of [RandomSource]: the platform's cryptographic
 * generator, `SecureRandom.nextBytes`.
 */
class SecureRandomSource(
    private val random: SecureRandom = SecureRandom(),
) : RandomSource {
    override fun fill(out: ByteArray): Boolean =
        try {
            random.nextBytes(out)
            true
        } catch (e: RuntimeException) {
            // A provider failure: the caller answers as a generator failure.
            false
        }
}
