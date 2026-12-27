// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

/**
 * Lower-case hexadecimal of [this], two characters per octet.
 *
 * Only for a log or a test message; never call it on a key, a nonce, a plaintext or a ciphertext
 * that goes into a log (REQ-A-19).
 */
internal fun ByteArray.toHex(): String = joinToString(separator = "") { octet -> "%02x".format(octet) }
