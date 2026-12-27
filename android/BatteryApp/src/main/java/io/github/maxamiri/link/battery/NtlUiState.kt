// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import io.github.maxamiri.link.protocol.BatteryState

/**
 * What the battery app shows (state, last outcome, counts, the send button and the
 * periodic-send switch of the activity). Names, counts and the peer device ID only: no key, nonce,
 * plaintext or ciphertext ever reaches the screen either (REQ-A-19).
 *
 * @property state the state of DEF-S-2
 * @property outcome the name of the last outcome of §6.3, or "-"
 * @property delivery REQ-S-6: what the outcome says about the payload — "unknown" (the DATA write
 *     was issued and a `TIMEOUT` or `DISCONNECTED` followed: the wired device may or may not have
 *     it, no retry), "not sent" (the platform refused the write at once: nothing was on the air),
 *     or "-" when the outcome says nothing of a delivery
 * @property peer the wired device ID of the last session, or "-"
 * @property submitted how many submissions have reported an outcome
 * @property ok how many of them were `OK`
 * @property counts the counts line of REQ-M-8
 * @property configured whether a registry and a key are provisioned
 * @property message a note of the service (a configuration or radio message)
 * @property payloadBytes the size of the payload to push (REQ-A-5)
 * @property registryVersion the registry version the device holds (DEF-R-3)
 * @property fetchNumber the message number of the fetched payload, or 0
 * @property fetchBytes the size of the fetched payload
 * @property fetchSha256 the SHA-256 of the fetched payload, hex, or "-"
 */
data class NtlUiState(
    val state: String = BatteryState.LISTENING.name,
    val outcome: String = "-",
    val delivery: String = "-",
    val peer: String = "-",
    val submitted: Int = 0,
    val ok: Int = 0,
    val counts: String = "",
    val configured: Boolean = false,
    val message: String = "",
    val payloadBytes: Int = 0,
    val registryVersion: Int = 0,
    val fetchNumber: Int = 0,
    val fetchBytes: Int = 0,
    val fetchSha256: String = "-",
)
