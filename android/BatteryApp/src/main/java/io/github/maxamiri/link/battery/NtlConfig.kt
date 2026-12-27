// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import io.github.maxamiri.link.protocol.NtlBatteryConfig
import io.github.maxamiri.link.protocol.NtlBleConfig

/**
 * The one place of the battery app where the parameters of REQ-A-21 are set : the listening policy of REQ-K-3 (`scanWindowMs` in every `scanPeriodMs`), the five
 * timeouts of REQ-S-9, the cooldown of REQ-S-5, the retry policy of REQ-S-6 and the Client Rx MTU of
 * REQ-G-8.
 *
 * the protocol has **no default** for any of them (REQ-A-21, REQ-K-1: "the protocol
 * gives no default for any of them"); these are the app's settings. The values below are the
 * prototype values of `doc/implementing.md` §6 (informative): a provisioning step changes
 * them here and nowhere else; [toProtocol] is the one value handed to the core ([NtlBatteryConfig],
 * `api.md` §7.1).
 *
 * @property scanWindowMs the length of a scan window, `doc/implementing.md` §6: 1000 ms (REQ-K-3)
 * @property scanPeriodMs the period between two scan windows, `doc/implementing.md` §6: 10000 ms
 *     (1 s in 10 s, 10 % duty; REQ-K-3)
 * @property connectTimeoutMs the wait for the connection in `CONNECTING`, 10000 ms (REQ-S-9)
 * @property discoverTimeoutMs the wait for the discovery in `DISCOVERING`, 10000 ms (REQ-S-9)
 * @property readTimeoutMs the wait for a read response in `READ_INFO` and `READ_NONCE`, 5000 ms
 * @property writeTimeoutMs the wait for the write response in `SENDING`, 5000 ms (REQ-S-9)
 * @property ackTimeoutMs the wait for a notification in `WAIT_ACK`, 5000 ms (REQ-S-9)
 * @property cooldownMs how long the device stays in `COOLDOWN`, 8000 ms (REQ-S-5)
 * @property retryMax how many times one submission is retried before the DATA write is issued, 2
 *     (REQ-S-6); `0` = no retry
 * @property backoffMs the wait before retry 1, 2, …, 2000 ms then 4000 ms (`retryMax` values)
 * @property preferredMtu the Client Rx MTU the device asks for in the MTU exchange, 247 (REQ-K-6)
 * @property notReadyMax how many reads after a "not ready" the device makes before `NOT_READY`,
 *     2 (REQ-M-56); `0` = one read only
 * @property notReadyWaitMs the wait between a "not ready" and the next read, 2000 ms (REQ-M-56)
 */
data class NtlConfig(
    val scanWindowMs: Long = 1000,
    val scanPeriodMs: Long = 10000,
    val connectTimeoutMs: Long = 10000,
    val discoverTimeoutMs: Long = 10000,
    val readTimeoutMs: Long = 5000,
    val writeTimeoutMs: Long = 5000,
    val ackTimeoutMs: Long = 5000,
    val cooldownMs: Long = 8000,
    val retryMax: Int = 2,
    val backoffMs: List<Long> = listOf(2000, 4000),
    val preferredMtu: Int = 247,
    val notReadyMax: Int = 2,
    val notReadyWaitMs: Long = 2000,
) {
    /** REQ-K-3: the listening policy of these scan values. */
    val scanPolicy: ScanWindowPolicy = ScanWindowPolicy(scanWindowMs, scanPeriodMs)

    /**
     * REQ-A-21: the same values as the protocol's [NtlBatteryConfig], the one object the core is
     * given (`BatteryConfig.params`). No value is added or defaulted here.
     *
     * @return the parameters for the core
     */
    fun toProtocol(): NtlBatteryConfig =
        NtlBatteryConfig(
            scanWindowMs = scanWindowMs,
            scanPeriodMs = scanPeriodMs,
            readTimeoutMs = readTimeoutMs,
            writeTimeoutMs = writeTimeoutMs,
            ackTimeoutMs = ackTimeoutMs,
            cooldownMs = cooldownMs,
            retryMax = retryMax,
            backoffMs = backoffMs.toLongArray(),
            notReadyMax = notReadyMax,
            notReadyWaitMs = notReadyWaitMs,
        )

    /** `gatt.md` §5.8: the BLE binding's parameters (REQ-G-21), the one object the core is given. */
    fun bleConfig(): NtlBleConfig = NtlBleConfig(connectTimeoutMs, discoverTimeoutMs, preferredMtu)
}
