// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import android.annotation.SuppressLint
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
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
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
 * The wired app's activity: the permissions of the wired role, the foreground service and
 * the minimal screen — the state of DEF-S-1, the sender and the size of the last accepted payload,
 * how many were accepted, the outcome of the last finished session.
 *
 * The activity does no protocol work: it starts [WiredService] and shows [WiredService.ui]. The
 * identity extras of a debug build (`ntl.deviceId`, `ntl.registry`, `ntl.privateKey`) are
 * handed to the service unchanged.
 */
class MainActivity : ComponentActivity() {
    /** the refusal, shown on the screen and logged (not a crash). */
    private var permissionMessage by mutableStateOf("")

    private val permissionsLauncher =
        registerForActivityResult(
            ActivityResultContracts.RequestMultiplePermissions(),
        ) { permissions ->
            // The service is started either way: without a Bluetooth permission it logs that and
            // reports that the radio is unavailable (no advertising, no GATT server).
            val denied = permissions.filterValues { !it }.keys
            if (denied.isNotEmpty()) {
                val line = NtlPermissions.denied(denied)
                Log.i(NtlLog.TAG, NtlLog.note(line))
                permissionMessage = line
            } else {
                permissionMessage = ""
            }
            startNtl()
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            MainScreen()
        }

        checkPermissions()
    }

    private fun checkPermissions() {
        val missing =
            NtlPermissions.missing(NtlPermissions.required(Role.WIRED, Build.VERSION.SDK_INT)) { granted(it) }
        if (missing.isEmpty()) {
            startNtl()
        } else {
            permissionsLauncher.launch(missing.toTypedArray())
        }
    }

    private fun granted(permission: String): Boolean =
        ContextCompat.checkSelfPermission(this, permission) == PackageManager.PERMISSION_GRANTED

    @SuppressLint("UnsafeIntentLaunch")
    private fun startNtl() {
        val intent = Intent(this, WiredService::class.java)
        if (BuildConfig.DEBUG) {
            for (key in NtlExtras.ALL) {
                this.intent?.getStringExtra(key)?.let { intent.putExtra(key, it) }
            }
        }
        try {
            if (radioPermissionsHeld()) {
                ContextCompat.startForegroundService(this, intent)
            } else {
                startService(intent)
            }
        } catch (e: IllegalStateException) {
            Log.i(NtlLog.TAG, NtlLog.note("foreground service refused: ${e.javaClass.simpleName}"))
        }
    }

    private fun radioPermissionsHeld(): Boolean = NtlPermissions.radio(Role.WIRED, Build.VERSION.SDK_INT).all { granted(it) }

    /** The screen: state, peer, last sender and size, count, outcome, message. */
    @Suppress("ktlint:standard:function-naming")
    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    fun MainScreen() {
        val ui by WiredService.ui.collectAsState()
        Scaffold(
            topBar = { TopAppBar(title = { Text("NTL wired") }) },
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
                Text("peer: ${ui.peer}")
                Text("sender: ${ui.sender}, bytes: ${ui.bytes}")
                Text("count: ${ui.count}")
                Text("version: ${io.github.maxamiri.link.protocol.Constants.SPEC_VERSION}")
                Text("registry: version ${ui.registryVersion}")
                Text("offer: number=${ui.offerNumber} bytes=${ui.offerBytes}")
                Text("delivered: ${ui.delivered}")
                Text("outcome: ${ui.outcome}")
                if (ui.message.isNotEmpty()) {
                    Text("message: ${ui.message}")
                }
                if (permissionMessage.isNotEmpty()) {
                    Text("permission: $permissionMessage")
                }
            }
        }
    }
}
