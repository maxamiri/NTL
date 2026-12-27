// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

/**
 * REQ-A-21: the parameters the wired device's application supplies (the Kotlin shape of the
 * specification's `NtlWiredConfig`, `api.md` §7.1). The protocol has no default for any of them
 * except the two time limits, which have the defaults of REQ-S-3.
 *
 * @property broadcastPeriodMs the period of the broadcast (REQ-K-2)
 * @property broadcastRestartAfterExchangeMs the delay before broadcasting resumes after an
 *   exchange has ended (REQ-B-8)
 * @property setupTimeoutMs the first limit: from `ExchangeOpened` to the first read; default 30 000
 * @property idleTimeoutMs the second limit: inactivity in an open exchange; default 10 000
 */
data class NtlWiredConfig(
    val broadcastPeriodMs: Long,
    val broadcastRestartAfterExchangeMs: Long,
    val setupTimeoutMs: Long = 30_000,
    val idleTimeoutMs: Long = 10_000,
)

/**
 * REQ-A-21: the parameters the battery device's application supplies (the specification's
 * `NtlBatteryConfig`, `api.md` §7.1).
 *
 * @property scanWindowMs the length of one listening window (REQ-K-3)
 * @property scanPeriodMs the period between two listening windows (REQ-K-3)
 * @property readTimeoutMs the battery's wait for the nonce message and for the fetched data
 * @property writeTimeoutMs the battery's wait for the delivery of a piece of its data message
 * @property ackTimeoutMs the battery's wait for the ACK or the refusal byte
 * @property cooldownMs how long the device stays in `COOLDOWN` after a `DONE` or a final outcome
 * @property retryMax how many times one submission is retried after a transport outcome before
 *   the data message is sent; `0` = no retry
 * @property backoffMs the wait before retry 1, 2, … (`retryMax` values)
 * @property notReadyMax how many reads after a "not ready" the battery device makes before it
 *   leaves with `NOT_READY`; `0` = one read only (REQ-M-56)
 * @property notReadyWaitMs the wait between a "not ready" and the next read
 */
data class NtlBatteryConfig(
    val scanWindowMs: Long,
    val scanPeriodMs: Long,
    val readTimeoutMs: Long,
    val writeTimeoutMs: Long,
    val ackTimeoutMs: Long,
    val cooldownMs: Long,
    val retryMax: Int,
    val backoffMs: LongArray,
    val notReadyMax: Int,
    val notReadyWaitMs: Long,
) {
    init {
        require(retryMax >= 0) { "retryMax is negative: $retryMax" }
        require(backoffMs.size == retryMax) {
            "backoffMs has ${backoffMs.size} entries, not retryMax = $retryMax (REQ-A-21)"
        }
        require(notReadyMax >= 0) { "notReadyMax is negative: $notReadyMax" }
    }
}

/**
 * `gatt.md` §5.8: the parameters the BLE binding's application supplies (REQ-G-21).
 *
 * @property connectTimeoutMs the battery's wait for the connection in `CONNECTING`
 * @property discoverTimeoutMs the battery's wait for the discovery in `DISCOVERING`
 * @property preferredMtu the Client Rx MTU the battery device asks for in the MTU exchange
 */
data class NtlBleConfig(
    val connectTimeoutMs: Long,
    val discoverTimeoutMs: Long,
    val preferredMtu: Int,
)
