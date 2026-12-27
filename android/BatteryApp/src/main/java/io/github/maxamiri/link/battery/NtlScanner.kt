// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.os.Handler
import android.os.SystemClock
import io.github.maxamiri.link.common.NtlLog

/**
 * REQ-K-3, REQ-M-2: the BLE scanner of the battery role. The *policy* — a scan window
 * in every scan period (the app's values of [NtlConfig], REQ-A-21: the prototype's 1000 ms in
 * 10 000 ms), one window at a time, no scan while the core is not in `SCANNING` (a session,
 * `COOLDOWN`) or while the radio is unavailable — is the pure [ScanScheduler]; this class only
 * gives it the platform: the `BluetoothLeScanner` calls, the `ScanCallback` and the `Handler` that
 * runs the delayed tasks on the session thread.
 *
 * Every method runs on the session handler thread: [setEnabled] from the adapter after each event,
 * and the `ScanCallback` of Android, which arrives on a binder thread and is posted to the same
 * handler before anything is done (no protocol code runs in the Bluetooth callback).
 *
 * The window is an explicit start and a stop after `windowMs`, not a scan mode: Android's scan
 * modes have no window, and a `SCAN_MODE_LOW_LATENCY` scan left running is the continuous scan
 * that REQ-K-3 forbids. Inside the window the mode is `SCAN_MODE_LOW_LATENCY`, so that a 1 s
 * window hears the 1 Hz advertisement of the wired device, and the duty cycle (1 s in 10 s) is
 * where the energy is saved. The filter is the manufacturer ID `0xFFFF` only (REQ-M-2): the
 * 24-octet payload goes to the core's acceptance rule unchanged.
 *
 * @param adapter the platform adapter, or null when Bluetooth is off (the service checks that
 *     Bluetooth is on and the permission is held before it enables the scanner)
 * @param handler the session handler
 * @param policy the listening policy of REQ-K-3
 * @param log the `NTL` log
 * @param onResult called on the handler thread with each scan result that carries the
 *     manufacturer-specific data of `0xFFFF`
 */
@SuppressLint("MissingPermission")
class NtlScanner(
    private val adapter: () -> BluetoothAdapter?,
    private val handler: Handler,
    policy: ScanWindowPolicy,
    private val log: (String) -> Unit,
    private val onResult: (ScanResult) -> Unit,
) {
    private val scheduler =
        ScanScheduler(
            policy = policy,
            clock = { SystemClock.elapsedRealtime() },
            scheduler = HandlerScheduler(handler),
            startScan = ::startWindow,
            stopScan = ::stopWindow,
            log = log,
        )

    private val callback =
        object : ScanCallback() {
            override fun onScanResult(
                callbackType: Int,
                result: ScanResult,
            ) {
                val data = result.scanRecord?.getManufacturerSpecificData(NTL_COMPANY_ID)
                if (data == null) {
                    return
                }
                handler.post { onResult(result) }
            }

            override fun onScanFailed(errorCode: Int) {
                // A failed scan: the window is over and the next start waits a full period
                // (ScanScheduler.onScanFailed) — posted, like every other callback.
                handler.post { scheduler.onScanFailed(errorCode) }
            }
        }

    /**
     * REQ-K-3: enable the scanner when the core is `SCANNING` and the radio is available, stop it
     * at once otherwise.
     *
     * @param enabled true to scan within the policy, false to stop and stay stopped
     */
    fun setEnabled(enabled: Boolean) {
        scheduler.setEnabled(enabled)
    }

    /** Stops the scanner and drops the pending window; the service's teardown. */
    fun shutdown() {
        scheduler.shutdown()
    }

    private fun startWindow(): Boolean {
        val scanner = adapter()?.bluetoothLeScanner ?: return false
        val filter =
            ScanFilter
                .Builder()
                .setManufacturerData(NTL_COMPANY_ID, ByteArray(0))
                .build()
        val settings =
            ScanSettings
                .Builder()
                .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
                .setReportDelay(0L)
                .build()
        return try {
            scanner.startScan(listOf(filter), settings, callback)
            true
        } catch (e: SecurityException) {
            // A permission was revoked between the check and the call: no crash, no scan.
            log(NtlLog.note("scan refused: permission"))
            false
        }
    }

    private fun stopWindow() {
        try {
            adapter()?.bluetoothLeScanner?.stopScan(callback)
        } catch (e: SecurityException) {
            log(NtlLog.note("scan stop refused: permission"))
        }
    }

    companion object {
        /** REQ-M-2: the company identifier of the NTL broadcast, `0xFFFF`. */
        const val NTL_COMPANY_ID: Int = 0xFFFF
    }
}

/**
 * The [ScanScheduler.Scheduler] of Android: the tasks are `Handler.postDelayed` runnables on the
 * session handler, one per tag, so that a task posted under a tag replaces the pending one.
 *
 * @param handler the session handler
 */
private class HandlerScheduler(
    private val handler: Handler,
) : ScanScheduler.Scheduler {
    private val pending = HashMap<String, Runnable>()

    override fun post(
        tag: String,
        delayMs: Long,
        action: () -> Unit,
    ) {
        cancel(tag)
        val runnable =
            Runnable {
                pending.remove(tag)
                action()
            }
        pending[tag] = runnable
        handler.postDelayed(runnable, delayMs)
    }

    override fun cancel(tag: String) {
        pending.remove(tag)?.let { handler.removeCallbacks(it) }
    }
}
