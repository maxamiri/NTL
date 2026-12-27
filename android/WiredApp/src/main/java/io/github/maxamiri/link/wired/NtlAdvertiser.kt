// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertisingSet
import android.bluetooth.le.AdvertisingSetCallback
import android.bluetooth.le.AdvertisingSetParameters
import android.bluetooth.le.BluetoothLeAdvertiser
import android.content.Context
import android.os.Build
import android.os.Handler
import io.github.maxamiri.link.common.NtlLog

/**
 * REQ-K-2, REQ-M-2: the Android advertiser of the wired device.
 *
 * **The API: `AdvertisingSet` (API 26+, the `minSdk` of the app), not the legacy `startAdvertising`.**
 * The task's question — how to change the payload of a running advertisement — is the reason: the
 * legacy `BluetoothLeAdvertiser.startAdvertising` cannot change the data of a running
 * advertisement (its only way is `stopAdvertising` and `startAdvertising`), which is exactly the
 * stop-and-restart per position fix that REQ-K-2 forbids.
 * An `AdvertisingSet` is started once per advertising run and its data is replaced with
 * `setAdvertisingData` at each second boundary ([AdvertScheduler]); the advertisement is stopped
 * only by the connection (REQ-G-7) and restarted the delay the application supplies after the
 * disconnect (REQ-A-21, [WiredConfig.advRestartAfterDisconnectMs]).
 *
 * **The real interval.** [intervalUnits] = the application's advertising period in units of
 * 0.625 ms (REQ-A-21 `advPeriodMs`; 1000 ms = 1600 units, the interval of the Nordic reference,
 * 1600 × 0.625 ms in `IMPL.I.3.2`). The controller may answer with a slightly different interval
 * (the radio's scheduling; Android's `onAdvertisingParametersUpdated` reports an interval it
 * changed), and the payload is rebuilt at the wall-clock second boundary; the two are independent
 * — this is the "rebuilt at each second boundary of its epoch" of REQ-K-2 (`doc/implementing.md`
 * §2.1b).
 *
 * **What Android puts in the advertising data.** `AdvertiseData.Builder.addManufacturerData(0xFFFF,
 * payload)` with `setIncludeDeviceName(false)` and `setIncludeTxPowerLevel(false)`, no scan
 * response (`startAdvertisingSet` with a null scan response) and no service UUID: the stack
 * serialises the Flags AD and the one manufacturer AD structure of REQ-M-2 from this object. The
 * app hands over the 24-octet payload of the core's encoder only (the 31-octet AD of
 * [AdvertAd] is the same structure the Nordic reference writes); the bench confirms the octets on
 * air (`tools/ntl_peer.py`: length 24 and MAC8). The general-discoverable flag of the
 * Flags AD is asked for with `setDiscoverable(true)` **on API 34+ only** (the setter does not exist
 * below 34); on API 26–33 the set is connectable and scannable legacy and the stack writes the
 * Flags AD itself (the branch of the wired bench phone, Android 11 = API 30); not yet confirmed on air.
 *
 * **No advertiser.** `isMultipleAdvertisementSupported()` false or `bluetoothLeAdvertiser` null:
 * [available] is false, the service logs it and stays up (the GATT server still runs).
 *
 * @param context the service context
 * @param handler the session handler (the callbacks are delivered on it)
 * @param log the `NTL` log
 * @param listener the scheduler, called on the session handler thread
 * @param advPeriodMs REQ-A-21: the advertising period of the application (the controller's
 *     advertising interval, in ms)
 */
@SuppressLint("MissingPermission")
class NtlAdvertiser(
    private val context: Context,
    private val handler: Handler,
    private val log: (String) -> Unit,
    private val listener: Listener,
    private val advPeriodMs: Long,
) : AdvertPlatform {
    /** The result of a start the platform reported asynchronously. */
    interface Listener {
        /** The advertising set started (doc/implementing.md §2.1b: the retry backoff restarts). */
        fun onAdvertisingStarted()

        /** The advertising set could not be started (doc/implementing.md §2.1b: retry with backoff). */
        fun onAdvertisingFailed(status: Int)
    }

    private var advertiser: BluetoothLeAdvertiser? = null
    private var advertisingSet: AdvertisingSet? = null
    private var callback: AdvertisingSetCallback? = null

    /**
     * Whether this phone can advertise at all: `isMultipleAdvertisementSupported()` and an
     * advertiser object.
     */
    fun available(): Boolean {
        val adapter =
            try {
                context.getSystemService(BluetoothManager::class.java)?.adapter
            } catch (e: SecurityException) {
                null
            } ?: return false
        val supported =
            try {
                adapter.isMultipleAdvertisementSupported
            } catch (e: SecurityException) {
                false
            }
        if (!supported) {
            return false
        }
        return try {
            adapter.bluetoothLeAdvertiser != null
        } catch (e: SecurityException) {
            false
        }
    }

    override fun start(payload: ByteArray): Boolean {
        val adapter =
            try {
                context.getSystemService(BluetoothManager::class.java)?.adapter
            } catch (e: SecurityException) {
                null
            } ?: return false
        val le =
            try {
                adapter.bluetoothLeAdvertiser
            } catch (e: SecurityException) {
                null
            } ?: return false
        advertiser = le
        val builder =
            AdvertisingSetParameters
                .Builder()
                .setLegacyMode(true)
                .setConnectable(true)
                .setScannable(true)
                .setIncludeTxPower(false)
                .setInterval(intervalUnits(advPeriodMs))
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            // API 34+: general discoverable in the Flags AD (REQ-M-2). The setter exists from API
            // 34 only (`AdvertisingSetParameters.Builder.setDiscoverable`, api-versions.xml); on
            // API 26–33 the parameters have no discoverable flag and the stack writes the Flags AD
            // of a connectable legacy set itself (the bench phone, API 27/28, is that branch).
            builder.setDiscoverable(true)
        }
        val params = builder.build()
        val setCallback =
            object : AdvertisingSetCallback() {
                override fun onAdvertisingSetStarted(
                    set: AdvertisingSet?,
                    txPower: Int,
                    status: Int,
                ) {
                    if (status == AdvertisingSetCallback.ADVERTISE_SUCCESS) {
                        handler.post {
                            advertisingSet = set
                            listener.onAdvertisingStarted()
                        }
                    } else {
                        handler.post {
                            advertisingSet = null
                            log(NtlLog.note("advertising start failed status=$status"))
                            listener.onAdvertisingFailed(status)
                        }
                    }
                }

                override fun onAdvertisingSetStopped(set: AdvertisingSet?) {
                    handler.post {
                        advertisingSet = null
                        log(NtlLog.note("advertising set stopped"))
                    }
                }

                override fun onAdvertisingDataSet(
                    set: AdvertisingSet?,
                    status: Int,
                ) {
                    if (status != AdvertisingSetCallback.ADVERTISE_SUCCESS) {
                        handler.post { log(NtlLog.note("advertising data update status=$status")) }
                    }
                }
            }
        callback = setCallback
        return try {
            le.startAdvertisingSet(params, advertiseData(payload), null, null, null, setCallback, handler)
            true
        } catch (e: IllegalArgumentException) {
            log(NtlLog.note("advertising start refused: the data does not fit"))
            false
        } catch (e: SecurityException) {
            log(NtlLog.note("advertising start refused: permission"))
            false
        }
    }

    override fun update(payload: ByteArray): Boolean {
        val set = advertisingSet ?: return false
        return try {
            set.setAdvertisingData(advertiseData(payload))
            true
        } catch (e: IllegalArgumentException) {
            log(NtlLog.note("advertising update refused: the data does not fit"))
            false
        }
    }

    override fun stop() {
        val le = advertiser
        val setCallback = callback
        if (le != null && setCallback != null) {
            try {
                le.stopAdvertisingSet(setCallback)
            } catch (e: SecurityException) {
                log(NtlLog.note("advertising stop refused: permission"))
            }
        }
        advertisingSet = null
    }

    /** REQ-M-2, REQ-G-16: the one manufacturer AD structure of company `0xFFFF`, nothing else. */
    private fun advertiseData(payload: ByteArray): AdvertiseData =
        AdvertiseData
            .Builder()
            .addManufacturerData(AdvertAd.COMPANY_ID, payload)
            .setIncludeDeviceName(false)
            .setIncludeTxPowerLevel(false)
            .build()

    companion object {
        /**
         * REQ-K-2: the advertising interval of the controller in units of 0.625 ms for the
         * application's advertising period [advPeriodMs] (REQ-A-21): 1000 ms = 1600 units.
         *
         * @param advPeriodMs the advertising period in milliseconds
         * @return the interval in units of 0.625 ms
         */
        fun intervalUnits(advPeriodMs: Long): Int = WiredConfig.intervalUnits(advPeriodMs)
    }
}
