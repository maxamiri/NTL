// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import io.github.maxamiri.link.protocol.WiredState

/**
 * What the wired app shows : the state of DEF-S-1, the sender and the size of the
 * last accepted payload, how many were accepted, the outcome of the last finished session and a
 * note of the service. Names, counts, sizes and device IDs only: no key, nonce, plaintext or
 * ciphertext ever reaches the screen either (REQ-A-19).
 *
 * @property state the state of DEF-S-1
 * @property peer the battery device ID of the last session, or "-"
 * @property sender the sender ID of the last accepted DATA message, or "-"
 * @property bytes the size of the last accepted payload
 * @property count how many accepted payloads have been delivered
 * @property outcome the outcome name of the last finished session, or "-"
 * @property configured whether a registry and a key are provisioned
 * @property message a note of the service
 * @property registryVersion the registry version the device holds (DEF-R-3)
 * @property offerNumber the message number offered for the battery device, or 0 (REQ-A-23)
 * @property offerBytes the size of the offered payload, or 0 ("not ready")
 * @property delivered the message number the battery has acknowledged ("delivered", REQ-A-27), or "-"
 */
data class WiredUiState(
    val state: String = WiredState.BROADCASTING.name,
    val peer: String = "-",
    val sender: String = "-",
    val bytes: Int = 0,
    val count: Int = 0,
    val outcome: String = "-",
    val configured: Boolean = false,
    val message: String = "",
    val registryVersion: Int = 0,
    val offerNumber: Int = 0,
    val offerBytes: Int = 0,
    val delivered: String = "-",
)
