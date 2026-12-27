// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

/**
 * the order of the scan stop and the connection.
 *
 * Measured on an Android 9 phone: `connectGatt` was called while the scan window
 * was still open and the scan was stopped only after it; the phone timed out in 5 of 6 connection
 * attempts with the DK, and with the scan stopped **before** `connectGatt` 3 of 3 succeeded.
 *
 * The whole adapter therefore goes through this one call: the scan ([ScanScheduler.setEnabled]
 * with `false`, which cancels the pending tasks and closes the open window) stops before the
 * `Connect` command is handed to the GATT client. It is a separate function so that the order is
 * a unit-testable fact (`ConnectOrderTest`) and not a line that a later change can swap.
 */
object ConnectOrder {
    /**
     * Stops the scan, then issues the connection.
     *
     * @param stopScan stops the scanner without scheduling another window
     * @param connect hands the `Connect` command to the GATT client
     * @return the result of [connect]
     */
    fun <T> run(
        stopScan: () -> Unit,
        connect: () -> T,
    ): T {
        stopScan()
        return connect()
    }
}
