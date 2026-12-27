// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import android.annotation.SuppressLint
import android.content.Context
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.os.Handler
import android.os.Looper
import io.github.maxamiri.link.common.NtlLog

/**
 * REQ-A-20: the position fixes of the phone for the advertisement — Android's
 * `LocationManager` behind the pure [WiredPosition].
 *
 * The provider's **last known position** is taken at start-up (so that a known position is
 * advertised at once) and then updates of the GPS and network providers are requested every
 * [intervalMs], an app setting ([WiredConfig.positionUpdateIntervalMs]) and not a protocol rule:
 * the specification leaves the position and the time to the application and sets no rule on their age
 * (REQ-A-20). Each fix is handed to the session handler thread ([onFix]), which calls
 * [WiredPosition.setPosition] / [WiredPosition.onFix]; the next advertisement rebuilds with it (no
 * advertisement is stopped or restarted for a fix, REQ-K-2). No fix means no position: the wired
 * device advertises nothing until the application has supplied one (REQ-A-20, REQ-M-6).
 *
 * A refusal (`SecurityException` when the location permission is missing, an unknown provider) is
 * logged and leaves the position without a fix; nothing is advertised until a fix arrives.
 *
 * @param context the service context
 * @param handler the session handler
 * @param log the `NTL` log
 * @param onFix a fix: latitude, longitude and the fix time (wall clock milliseconds)
 * @param intervalMs how often the location source is asked for a fix (an app setting, REQ-A-20)
 */
@SuppressLint("MissingPermission")
class PositionSource(
    private val context: Context,
    private val handler: Handler,
    private val log: (String) -> Unit,
    private val onFix: (Double, Double, Long) -> Unit,
    private val intervalMs: Long = WiredConfig.POSITION_UPDATE_INTERVAL_MS,
) : LocationListener {
    private var manager: LocationManager? = null

    /** Takes the last known position and starts the location updates. */
    fun start() {
        val lm = context.getSystemService(LocationManager::class.java)
        if (lm == null) {
            log(NtlLog.note("location: no LocationManager"))
            return
        }
        manager = lm
        lastKnown(lm)
        for (provider in PROVIDERS) {
            try {
                if (lm.isProviderEnabled(provider)) {
                    lm.requestLocationUpdates(provider, intervalMs, 0f, this, Looper.getMainLooper())
                }
            } catch (e: SecurityException) {
                log(NtlLog.note("location refused: permission"))
                return
            } catch (e: IllegalArgumentException) {
                log(NtlLog.note("location provider unavailable: $provider"))
            }
        }
    }

    /** Stops the location updates (the service's teardown). */
    fun stop() {
        try {
            manager?.removeUpdates(this)
        } catch (e: SecurityException) {
            log(NtlLog.note("location stop refused: permission"))
        }
        manager = null
    }

    override fun onLocationChanged(location: Location) {
        val latitude = location.latitude
        val longitude = location.longitude
        val time = location.time
        handler.post { onFix(latitude, longitude, time) }
    }

    private fun lastKnown(lm: LocationManager) {
        for (provider in PROVIDERS) {
            val fix =
                try {
                    lm.getLastKnownLocation(provider)
                } catch (e: SecurityException) {
                    log(NtlLog.note("location refused: permission"))
                    return
                } catch (e: IllegalArgumentException) {
                    null
                }
            if (fix != null) {
                val latitude = fix.latitude
                val longitude = fix.longitude
                val time = fix.time
                handler.post { onFix(latitude, longitude, time) }
                log(NtlLog.note("location last known from $provider"))
                return
            }
        }
    }

    companion object {
        private val PROVIDERS = listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER)
    }
}
