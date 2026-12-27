// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import io.github.maxamiri.link.common.NtlExtras
import io.github.maxamiri.link.common.NtlLog
import io.github.maxamiri.link.common.NtlPermissions
import io.github.maxamiri.link.protocol.Role

/**
 * The battery app's activity: the permissions of the Bluetooth role, the foreground service, and
 * the minimal screen — the state, the last outcome, the counts, a "send" button
 * and the periodic-send switch.
 *
 * The activity does no protocol work: the send button and the switch only send an intent to
 * [BatteryService], which posts it to the session handler. The identity extras of a debug build
 * are read here and handed to the service unchanged.
 */
class MainActivity : ComponentActivity() {
    /** the refusal, shown on the screen and logged (not a crash). */
    private var permissionMessage by mutableStateOf("")

    private val permissionsLauncher =
        registerForActivityResult(
            ActivityResultContracts.RequestMultiplePermissions(),
        ) { permissions ->
            // The service is started either way: with a permission missing it starts no scan and
            // reports the outcome RADIO for a submission (REQ-S-4 `any state`, the `RADIO` row).
            val denied = permissions.filterValues { !it }.keys
            if (denied.isNotEmpty()) {
                val line = NtlPermissions.denied(denied)
                Log.i(NtlLog.TAG, NtlLog.note(line))
                permissionMessage = line
            } else {
                permissionMessage = ""
            }
            startNtl(null)
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            MainScreen()
        }

        checkPermissions()
    }

    /** Starts the foreground service when the permissions are held, otherwise asks for the missing ones. */
    private fun checkPermissions() {
        val missing =
            NtlPermissions.missing(NtlPermissions.required(Role.BATTERY, Build.VERSION.SDK_INT)) { granted(it) }
        if (missing.isEmpty()) {
            startNtl(null)
        } else {
            permissionsLauncher.launch(missing.toTypedArray())
        }
    }

    private fun granted(permission: String): Boolean =
        ContextCompat.checkSelfPermission(this, permission) == PackageManager.PERMISSION_GRANTED

    /** The permissions of the battery role without which the radio is unavailable (REQ-S-4). */
    private fun radioPermissions(): Array<String> = NtlPermissions.radio(Role.BATTERY, Build.VERSION.SDK_INT).toTypedArray()

    /**
     * Starts [BatteryService] with [action].
     *
     * @param action one of the actions of [BatteryService], or null to start the service
     */
    private fun startNtl(action: String?) {
        val intent = Intent(this, BatteryService::class.java).setAction(action)
        if (BuildConfig.DEBUG) {
            for (key in NtlExtras.ALL) {
                this.intent?.getStringExtra(key)?.let { intent.putExtra(key, it) }
            }
        }
        try {
            if (radioPermissions().all { granted(it) }) {
                ContextCompat.startForegroundService(this, intent)
            } else {
                // A missing permission: no foreground promotion (API 34 refuses the connectedDevice
                // type without its prerequisite), the service still runs while the activity is
                // visible and a submission reports RADIO instead of a crash.
                startService(intent)
            }
        } catch (e: IllegalStateException) {
            // ForegroundServiceStartNotAllowedException (API 31+) when the app is in the
            // background: the service is not started, the activity says why.
            Log.i(NtlLog.TAG, NtlLog.note("foreground service refused: ${e.javaClass.simpleName}"))
        }
    }

    /**
     * The screen: state, last outcome, peer, counts, the send button and the periodic switch.
     */
    @Suppress("ktlint:standard:function-naming")
    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    fun MainScreen() {
        val ui by BatteryService.ui.collectAsState()
        var periodic by remember { mutableStateOf(false) }

        Scaffold(
            topBar = { TopAppBar(title = { Text("NTL battery") }) },
        ) { paddingValues ->
            Column(
                modifier =
                    Modifier
                        .fillMaxSize()
                        .padding(paddingValues)
                        .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
                horizontalAlignment = Alignment.Start,
            ) {
                Text("state: ${ui.state}")
                Text("outcome: ${ui.outcome}")
                Text("delivery: ${ui.delivery}")
                Text("peer: ${ui.peer}")
                Text("submitted: ${ui.submitted}, ok: ${ui.ok}")
                Text("counts: ${ui.counts}")
                Text("version: ${io.github.maxamiri.link.protocol.Constants.SPEC_VERSION}")
                Text("payload: ${ui.payloadBytes} bytes")
                Text("registry: version ${ui.registryVersion}")
                Text("fetched: number=${ui.fetchNumber} bytes=${ui.fetchBytes} sha256=${ui.fetchSha256}")
                if (ui.message.isNotEmpty()) {
                    Text("message: ${ui.message}")
                }
                if (permissionMessage.isNotEmpty()) {
                    Text("permission: $permissionMessage")
                }
                Button(onClick = { startNtl(BatteryService.ACTION_SEND) }) {
                    Text("Send")
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Periodic send")
                    Switch(
                        checked = periodic,
                        onCheckedChange = { on ->
                            periodic = on
                            startNtl(
                                if (on) BatteryService.ACTION_PERIODIC_ON else BatteryService.ACTION_PERIODIC_OFF,
                            )
                        },
                    )
                }
            }
        }
    }
}
