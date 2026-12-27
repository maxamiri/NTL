// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

/**
 * The reason a codec refused its input (`conformance.md` C-2).
 *
 * A codec returns the reason in [Decoded.Err]; it does not throw on malformed input.
 */
enum class DecodeError {
    /** The input length is not one the message definition allows (REQ-M-3, REQ-M-20, REQ-M-34). */
    BAD_LENGTH,

    /** The input is not a well-formed value of the format (e.g. not hexadecimal text). */
    BAD_FORMAT,

    /** The input lacks a field the format requires. */
    MISSING_FIELD,

    /** A field has the right type but a value the format does not allow. */
    BAD_VALUE,

    /**
     * The AEAD tag of a message did not verify (REQ-C-9, REQ-M-34): no plaintext is returned and
     * the outcome is `BAD_TAG`.
     */
    BAD_TAG,
}

/**
 * The result of a codec call: either the decoded value or the reason the input was refused.
 *
 * @param T the decoded type
 */
sealed interface Decoded<out T> {
    /**
     * The decoded value.
     *
     * @property value the value
     */
    data class Ok<out T>(
        val value: T,
    ) : Decoded<T>

    /**
     * The refusal. [detail] is a sentence for a log or a test message; it is not part of the
     * protocol and carries no field value.
     *
     * @property error the reason
     * @property detail a short description
     */
    data class Err(
        val error: DecodeError,
        val detail: String = "",
    ) : Decoded<Nothing>
}

/**
 * The value of [this] if it is [Decoded.Ok]; otherwise runs [block] (which returns from the
 * caller, for example `return it`).
 *
 * @param block called with the refusal
 * @return the decoded value
 */
internal inline fun <T> Decoded<T>.valueOr(block: (Decoded.Err) -> Nothing): T =
    when (this) {
        is Decoded.Ok -> value
        is Decoded.Err -> block(this)
    }
