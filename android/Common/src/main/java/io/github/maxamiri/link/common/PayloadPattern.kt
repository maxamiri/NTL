// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

/**
 * The bench payload pattern (both roles): a payload of `n` octets has
 * `payload[i] = 0xA5 ^ (i & 0xFF)` for `i` from 0 to `n - 1`.
 *
 * The pattern is nothing of the protocol (REQ-A-19: the payload is opaque); the two apps use it for
 * `ntl.payloadBytes` and `ntl.offerSize` so that the `sha256=` of a bench result line (`ntl_test_round.py`)
 * can be compared with the SHA-256 the app shows. Its values: 1,000 octets
 * `3373ed6eb01da9e694bf483b49daff5c03ab5bc0ba306c6773b7701124204ed2`, 65,535 octets
 * `5b139015cba005d211cdc1d4998a7c12bc94612fca5facdf259faab353516da7` (dry-run
 * `inputs/700-tools/dryrun/all-six-pairs.txt`, cases `push-1000` and `push-65535`).
 */
object PayloadPattern {
    /** The seed of the pattern: `payload[i] = SEED ^ (i & 0xFF)`. */
    const val SEED: Int = 0xA5

    /**
     * The payload of [size] octets of the bench pattern.
     *
     * @param size the number of octets, 0 to 65,535
     * @return the payload
     */
    fun of(size: Int): ByteArray = ByteArray(size) { index -> (SEED xor (index and 0xFF)).toByte() }
}
