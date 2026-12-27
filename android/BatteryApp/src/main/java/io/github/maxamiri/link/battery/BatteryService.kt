// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanResult
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.SystemClock
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import io.github.maxamiri.link.common.AndroidProvisioning
import io.github.maxamiri.link.common.NtlExtras
import io.github.maxamiri.link.common.NtlLog
import io.github.maxamiri.link.common.NtlPermissions
import io.github.maxamiri.link.common.PayloadPattern
import io.github.maxamiri.link.common.RegistrySessionKeys
import io.github.maxamiri.link.protocol.Advert
import io.github.maxamiri.link.protocol.Aead
import io.github.maxamiri.link.protocol.BatteryCommand
import io.github.maxamiri.link.protocol.BatteryConfig
import io.github.maxamiri.link.protocol.BatteryEvent
import io.github.maxamiri.link.protocol.BatterySession
import io.github.maxamiri.link.protocol.BatteryState
import io.github.maxamiri.link.protocol.BatteryTimer
import io.github.maxamiri.link.protocol.Clock
import io.github.maxamiri.link.protocol.Decoded
import io.github.maxamiri.link.protocol.LocationRecord
import io.github.maxamiri.link.protocol.NtlFetchDecision
import io.github.maxamiri.link.protocol.NtlFetchHandler
import io.github.maxamiri.link.protocol.Outcome
import io.github.maxamiri.link.protocol.RegistryV2
import io.github.maxamiri.link.protocol.Role
import io.github.maxamiri.link.protocol.SecureRandomSource
import io.github.maxamiri.link.protocol.Transport
import io.github.maxamiri.link.protocol.Verdict
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * The battery role of NTL on Android: a **thin adapter** over the protocol core
 * (`protocol/`, [BatterySession]).
 *
 * The service owns one [BatterySession] and drives it with events; it carries out the commands
 * the core returns (a GATT operation through [NtlGattClient], a timer on the session handler, the
 * disconnect, the outcome) and it does no protocol work of its own: the codec, the acceptance
 * rule, the key schedule, the AEAD and the state machine are all from `:protocol`.
 *
 * Each event is fed with `BatterySession.handle` (pure: it returns the commands) and the adapter
 * carries them out itself, so that the `NTL` log shows the state change first and the commands
 * after it ([dispatch]).
 *
 * Threading : **one serial handler thread**, `ntl-session`. Every event — a scan
 * result, a GATT callback, a timer, the radio receiver, the UI's send/cancel — is `post`ed to that
 * handler and the core is called there and nowhere else. No Bluetooth callback touches the core,
 * the crypto or the store: the `BluetoothGattCallback`s and the `ScanCallback` of Android only
 * `Handler.post` (see [NtlGattClient] and [NtlScanner]).
 *
 * The mapping command → Android call → callback → event is; the
 * mapping of the scan results is in §1.5 of the same report.
 */
class BatteryService :
    Service(),
    Transport {
    private val handlerThread = HandlerThread(HANDLER_THREAD_NAME)
    private lateinit var handler: Handler

    private var session: BatterySession? = null
    private var client: NtlGattClient? = null
    private var scanner: NtlScanner? = null
    private var registry: RegistryV2? = null
    private val config = NtlConfig()
    private var ownId: UInt = 0u
    private var payload: ByteArray = NtlExtras.DEFAULT_PAYLOAD.toByteArray()
    private var payloadExtraBytes: Int? = null
    private var registryVersionUi: Int = 0
    private var fetchNumber: Int = 0
    private var fetchBytes: Int = 0
    private var fetchSha: String = "-"

    /** The registry hex the running session was provisioned with: a different one is a re-provisioning. */
    private var registryHex: String? = null

    /**
     * the keys of the running session. They hold the registry the device has now
     * (REQ-R-18: a signed change replaces it), so its version is the one the start line names.
     */
    private var keys: RegistrySessionKeys? = null

    private val seen = SeenBroadcasts()

    /** holds a notification that arrives before the DATA write result. */
    private val hold = AckHold()
    private var duplicates: Int = 0
    private var peer: UInt? = null
    private var submittedAtNanos: Long = 0L
    private var submittedBytes: Int = 0
    private var submittedCount: Int = 0
    private var okCount: Int = 0
    private var periodic: Boolean = false
    private var sendsLeft: Int = 0
    private var started: Boolean = false

    private val timerRunnables = HashMap<BatteryTimer, Runnable>()
    private val runningTimers = HashSet<BatteryTimer>()

    private val periodicRunnable =
        Runnable {
            if (periodic && sendsLeft <= 0 && session?.pending != true) {
                submit()
            }
        }

    private val seriesRunnable = Runnable { submitNextOfSeries() }

    private val radioReceiver =
        object : BroadcastReceiver() {
            override fun onReceive(
                context: Context?,
                intent: Intent?,
            ) {
                if (intent?.action != BluetoothAdapter.ACTION_STATE_CHANGED) {
                    return
                }
                val state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)
                post { onRadioChanged(state) }
            }
        }

    override fun onCreate() {
        super.onCreate()
        try {
            startForegroundCompat()
        } catch (e: SecurityException) {
            // API 34 refuses the connectedDevice type without its prerequisite permission: the
            // service runs without the foreground notification (the activity started it with
            // startService when a permission is missing) and a submission reports RADIO.
            log(NtlLog.note("foreground notification refused: permission"))
        }
        handlerThread.start()
        handler = Handler(handlerThread.looper)
        ContextCompat.registerReceiver(
            this,
            radioReceiver,
            IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(
        intent: Intent?,
        flags: Int,
        startId: Int,
    ): Int {
        when (intent?.action) {
            ACTION_SEND -> post { submit() }
            ACTION_PERIODIC_ON -> post { setPeriodic(true) }
            ACTION_PERIODIC_OFF -> post { setPeriodic(false) }
            else -> startFromExtras(intent)
        }
        return START_NOT_STICKY
    }

    /**
     * The extras of a debug build : the identity of the device and the submission series
     * (`ntl.send`).
     *
     * The extras are read on **every** start, also when the service already runs: an `am start` of
     * the activity while it is open delivers a new intent to a new instance of the activity, and
     * the service then starts the next series without being re-initialised (`started`).
     */
    private fun startFromExtras(intent: Intent?) {
        val bench = benchStrings(intent)
        if (!started) {
            started = true
            post {
                payloadBytesExtra(bench)
                initSession(bench)
            }
        } else if (bench.explicit && bench.registry != null && bench.registry != registryHex) {
            // A new registry named by the bench extras on a running service is a re-provisioning:
            // the session it belonged to is replaced (nothing is stored of an exchange).
            post {
                bench.payload?.let { payload = it.toByteArray(Charsets.UTF_8) }
                initSession(bench)
            }
        } else {
            // a running service takes the command extras of every start without being
            // initialised again (the registry a signed change applied is kept), and it logs the
            // start line — the registry version, no exchange — on every start: with none of the
            // command extras that line is the whole answer.
            post {
                logStart()
                if (bench.payload != null || bench.payloadBytes != null) {
                    payloadBytesExtra(bench)
                }
            }
        }
        val send = bench.send
        if (send != null) {
            post { startSeries(send) }
        }
    }

    /**
     * the start line — the spec version, the role, the own device ID and the registry
     * version the device holds now (DEF-R-3): the keys of the session carry the registry an
     * applied signed change replaced (REQ-R-18). Read by the bench without an exchange.
     */
    private fun logStart() {
        log(NtlLog.start(ROLE, ownId.toString(), registryVersionNow()))
    }

    /** DEF-R-3: the version of the registry the device holds now; 0 before a session exists. */
    private fun registryVersionNow(): Int = keys?.registryVersion() ?: registryVersionUi

    /** the payload to push — a text ([NtlExtras.PAYLOAD]) or the bench pattern of a size. */
    private fun payloadBytesExtra(bench: BenchStrings) {
        val bytes = bench.payloadBytes
        if (bytes != null && bytes in 0..MAX_PAYLOAD) {
            payloadExtraBytes = bytes
            payload = PayloadPattern.of(bytes)
            log(NtlLog.note("payload: $bytes octets of the bench pattern (ntl.payloadBytes)"))
            publish()
        } else {
            payloadExtraBytes = null
            payload = (bench.payload ?: NtlExtras.DEFAULT_PAYLOAD).toByteArray(Charsets.UTF_8)
        }
    }

    /**
     * [count] submissions, one after another: the next one starts after the outcome of the last
     * one and its cooldown (REQ-S-5), so the bench needs no touch of the screen.
     */
    private fun startSeries(count: Int) {
        if (count <= 0) {
            return
        }
        sendsLeft = count
        handler.removeCallbacks(seriesRunnable)
        if (session?.pending != true) {
            submitNextOfSeries()
        }
    }

    private fun submitNextOfSeries() {
        val core = session ?: return
        if (sendsLeft <= 0 || core.pending) {
            return
        }
        sendsLeft -= 1
        submit()
    }

    override fun onDestroy() {
        scanner?.shutdown()
        client?.disconnect()
        try {
            unregisterReceiver(radioReceiver)
        } catch (e: IllegalArgumentException) {
            // not registered (onCreate did not finish): nothing to release
            Log.i(NtlLog.TAG, NtlLog.note("receiver not registered"))
        }
        handler.removeCallbacksAndMessages(null)
        handlerThread.quitSafely()
        super.onDestroy()
    }

    private fun startForegroundCompat() {
        val channel =
            NotificationChannel(
                CHANNEL_ID,
                getString(R.string.app_name),
                NotificationManager.IMPORTANCE_LOW,
            )
        getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        val tap =
            PendingIntent.getActivity(
                this,
                0,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE,
            )
        val notification =
            NotificationCompat
                .Builder(this, CHANNEL_ID)
                .setContentTitle(getString(R.string.app_name))
                .setContentText("NTL battery running")
                .setSmallIcon(R.drawable.ic_launcher_foreground)
                .setContentIntent(tap)
                .setOngoing(true)
                .build()
        val type =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
            } else {
                0
            }
        ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, type)
    }

    // ------------------------------------------------------------ provisioning

    /**
     * the identity of this device — the intent extras of a debug build when they are
     * given, otherwise the debug credentials of the build. A release build has no debug
     * credentials (`DemoCredentials` there is empty) and clears extras: it is provisioned out of
     * band (REQ-R-11).
     */
    private fun benchStrings(intent: Intent?): BenchStrings {
        val payload = intent?.getStringExtra(NtlExtras.PAYLOAD)
        if (!BuildConfig.DEBUG) {
            return BenchStrings(null, null, null, payload, null, null, null, explicit = false)
        }
        val send = intent?.getStringExtra(NtlExtras.SEND)?.trim()?.toIntOrNull()
        val payloadBytes = intent?.getStringExtra(NtlExtras.PAYLOAD_BYTES)?.trim()?.toIntOrNull()
        val platformKey = intent?.getStringExtra(NtlExtras.PLATFORM_KEY)
        val deviceId = intent?.getStringExtra(NtlExtras.DEVICE_ID)
        val registry = intent?.getStringExtra(NtlExtras.REGISTRY)
        val privateKey = intent?.getStringExtra(NtlExtras.PRIVATE_KEY)
        if (deviceId != null || registry != null || privateKey != null) {
            return BenchStrings(deviceId, registry, privateKey, payload, send, payloadBytes, platformKey, explicit = true)
        }
        return BenchStrings(
            DemoCredentials.DEVICE_ID,
            DemoCredentials.REGISTRY,
            DemoCredentials.PRIVATE_KEY,
            payload,
            send,
            payloadBytes,
            platformKey ?: DemoCredentials.PLATFORM_KEY,
            explicit = false,
        )
    }

    private fun initSession(bench: BenchStrings) {
        // the own private key is provisioned into the Android Keystore (API 31+) or
        // the scalar is sealed with its AES-GCM key (API 26-30); a clear key of an earlier debug
        // build is migrated once and deleted; a Keystore failure refuses the configuration.
        val provisioning =
            when (
                val ensured =
                    AndroidProvisioning.ensure(
                        this,
                        Role.BATTERY,
                        bench.deviceId,
                        bench.registry,
                        bench.privateKey,
                        bench.platformKey,
                        ::log,
                        preferStored = !bench.explicit,
                    )
            ) {
                is Decoded.Ok -> ensured.value
                is Decoded.Err -> {
                    log(NtlLog.note("configuration refused: ${ensured.detail}"))
                    publish(message = "no provisioning: ${ensured.detail}")
                    return
                }
            }
        val provisioned = provisioning.registry
        val sessionKeys =
            RegistrySessionKeys(
                provisioned,
                provisioning.ownKey,
                persist = { updated ->
                    val encoded = updated.encode()
                    encoded is Decoded.Ok && AndroidProvisioning.updateRegistry(this, encoded.value)
                },
            )
        keys = sessionKeys
        client?.disconnect()
        scanner?.shutdown()
        // REQ-A-21: the parameters of the battery role are the app's settings, in one place (NtlConfig).
        // REQ-R-14: the platform's public key is kept in the provisioning record, so a restarted
        // app without extras still applies a signed change.
        val platformKey = provisioning.platformPublicKey
        val batteryConfig =
            BatteryConfig(
                provisioning.deviceId,
                sessionKeys,
                config.toProtocol(),
                config.bleConfig(),
                platformKey,
            )
        val core = BatterySession(batteryConfig, this, Clock { SystemClock.elapsedRealtime() }, SecureRandomSource())
        core.setFetchHandler(
            NtlFetchHandler { outcome, number, fetched ->
                onFetch(outcome, number, fetched)
            },
        )
        // REQ-A-25: asked with the number of the ACK, before the read; exactly the number received
        // last is not wanted.
        core.setFetchDecision(NtlFetchDecision { number -> lastNumber.wants(number) })
        ownId = provisioning.deviceId
        registry = provisioned
        registryVersionUi = provisioned.version
        session = core
        registryHex = bench.registry
        client =
            NtlGattClient(
                this,
                handler,
                provisioned,
                ::adapterOrNull,
                ::log,
                { event -> post { dispatch(event) } },
            )
        scanner = NtlScanner(::adapterOrNull, handler, config.scanPolicy, ::log, ::onScanResult)
        logStart()
        log(
            NtlLog.note(
                "config own=$ownId registry_version=${provisioned.version} " +
                    "entries=${provisioned.entries.size} scan=${config.scanPolicy.windowMs}/${config.scanPolicy.periodMs} ms " +
                    "payload_bytes=${payload.size} periodic=false spec=1.0.0",
            ),
        )
        publish(configured = true)
        updateScan()
    }

    // ----------------------------------------------------- transport (commands)

    /**
     * doc/implementing.md §2.3: the core's commands are carried out here — a GATT operation, a timer, a
     * disconnect; `ReportOutcome` is read from the command list in [dispatch] (the core does not
     * pass it to the transport).
     */
    override fun execute(command: BatteryCommand) {
        when (command) {
            is BatteryCommand.StartTimer -> startTimer(command.timer, command.durationMs)
            is BatteryCommand.CancelTimer -> cancelTimer(command.timer)
            BatteryCommand.Disconnect -> client?.finish()
            is BatteryCommand.ReportOutcome -> Unit
            // the scan is stopped before the connection is issued (ConnectOrder).
            is BatteryCommand.Connect -> connect(command)
            // while a write of the data message is outstanding, a
            // notification that the stack delivers before the write result is held (AckHold) and
            // handed to the core straight after it. Only this command arms the hold.
            is BatteryCommand.WriteDataPiece -> {
                hold.arm()
                client?.submit(command)
            }
            is BatteryCommand.FetchReport -> Unit
            is BatteryCommand.BroadcastReport -> Unit
            else -> client?.submit(command)
        }
    }

    /**
     * stops the scan, then hands the `Connect` command to the GATT client. The scan
     * window must not be open while `connectGatt` runs (measured: 5 of 6 timeouts with
     * the scan still running, 3 of 3 without). `setEnabled(false)` cancels the pending window
     * tasks as well, so no window opens between this stop and the connection either.
     *
     * @param command the `Connect` command of the core
     */
    private fun connect(command: BatteryCommand.Connect) {
        ConnectOrder.run(
            stopScan = { scanner?.setEnabled(false) },
            connect = { client?.submit(command) },
        )
    }

    private fun startTimer(
        timer: BatteryTimer,
        durationMs: Long,
    ) {
        val restart = runningTimers.contains(timer)
        val runnable = timerRunnables.getOrPut(timer) { Runnable { onTimerExpired(timer) } }
        handler.removeCallbacks(runnable)
        runningTimers.add(timer)
        handler.postDelayed(runnable, durationMs)
        log(NtlLog.timer(timer.name, durationMs, restart))
    }

    private fun cancelTimer(timer: BatteryTimer) {
        if (!runningTimers.remove(timer)) {
            return
        }
        timerRunnables[timer]?.let { handler.removeCallbacks(it) }
        log(NtlLog.timerCancelled(timer.name))
    }

    private fun onTimerExpired(timer: BatteryTimer) {
        runningTimers.remove(timer)
        log(NtlLog.timerExpired(timer.name))
        dispatch(BatteryEvent.TimerFired(timer))
    }

    // ------------------------------------------------------------ the core

    private fun dispatch(event: BatteryEvent) {
        // a notification that arrives before the DATA write result is held
        // and released straight after it (AckHold); every other event is routed unchanged.
        val routed = hold.route(event)
        if (routed.isEmpty()) {
            val bytes = (event as? BatteryEvent.Notification)?.value?.size ?: 0
            log(NtlLog.note("notification held: it arrived before the write result (bytes=$bytes)"))
            return
        }
        if (routed.size > 1) {
            val bytes = (routed[1] as BatteryEvent.Notification).value.size
            log(NtlLog.note("held notification delivered after the write result (bytes=$bytes)"))
        }
        for (routedEvent in routed) {
            dispatchEvent(routedEvent)
        }
    }

    private fun dispatchEvent(event: BatteryEvent) {
        val core = session ?: return
        val before = core.state
        if (event is BatteryEvent.AttResponse) {
            log(NtlLog.attResponse(before))
        }
        val commands = core.handle(event)
        val after = core.state
        for (command in commands) {
            if (command is BatteryCommand.Connect) {
                peer = command.deviceId
            }
        }
        if (after != before) {
            log(NtlLog.stateChange(before, after, peer))
        }
        for (command in commands) {
            if (command is BatteryCommand.ReportOutcome) {
                onOutcome(command.outcome, Delivery.of(before, event, command.outcome))
            } else {
                execute(command)
            }
        }
        publish()
        updateScan()
    }

    /**
     * REQ-S-6, REQ-A-8: the two cases around the DATA write that the protocol keeps apart are told
     * by [Delivery.of] from the state the outcome was reported in and the event that ended the
     * session — "delivery unknown" (the write was issued: the wired device may or may not have the
     * payload, no retry) against "not sent" (the platform refused the write at once: nothing was on
     * the air). The outcome itself is reported once, as REQ-S-10 requires.
     *
     * @param outcome the outcome of REQ-S-8
     * @param delivery what it says about the payload (REQ-S-6)
     */
    private fun onOutcome(
        outcome: Outcome,
        delivery: Delivery.Case = Delivery.Case.NONE,
    ) {
        val bytes = submittedBytes
        val ms = (System.nanoTime() - submittedAtNanos) / NANOS_PER_MS
        log(NtlLog.outcome(outcome, bytes, ms))
        when (delivery) {
            Delivery.Case.UNKNOWN -> log(NtlLog.deliveryUnknown(outcome))
            Delivery.Case.NOT_SENT -> log(NtlLog.deliveryNotSent(outcome))
            Delivery.Case.NONE -> Unit
        }
        log(NtlLog.result(ownId, peer ?: 0u, outcome, bytes, ms))
        submittedCount += 1
        if (outcome == Outcome.OK) {
            okCount += 1
        }
        publish(outcome = outcome.name, delivery = Delivery.label(delivery))
        if (sendsLeft > 0) {
            // The `ntl.send` series: the next submission after this outcome and its cooldown.
            handler.postDelayed(seriesRunnable, config.cooldownMs + PERIODIC_MARGIN_MS)
        } else if (periodic) {
            handler.postDelayed(periodicRunnable, config.cooldownMs + PERIODIC_MARGIN_MS)
        }
    }

    // ------------------------------------------------------------- the scan

    private fun onScanResult(result: ScanResult) {
        val core = session ?: return
        val provisioned = registry ?: return
        if (core.state != BatteryState.LISTENING) {
            return
        }
        val data = result.scanRecord?.getManufacturerSpecificData(NtlScanner.NTL_COMPANY_ID) ?: return
        val address =
            try {
                result.device.address
            } catch (e: SecurityException) {
                return
            }
        val record = (Advert.decode(data) as? Decoded.Ok)?.value?.record
        if (record != null && seen.seen(record.deviceId, record.time)) {
            duplicates += 1
            log(NtlLog.duplicate(countsText(core)))
            publish()
            return
        }
        // REQ-M-7 in the core (spec 1.0.0): the length, the wired entry, the code — no test of
        // the time and no test of the position.
        val verdict = Advert.accept(data, provisioned)
        if (verdict == Verdict.ACCEPT && record != null) {
            seen.remember(record.deviceId, record.time)
        }
        // A payload that is not 24 octets has no record (REQ-M-3); the verdict is BAD_LENGTH and
        // the core counts it only (REQ-M-8). The zero record is the placeholder it never reads.
        dispatch(BatteryEvent.Broadcast(record ?: NO_RECORD, verdict, address, result.rssi))
        log(NtlLog.verdict(verdict, countsText(core)))
    }

    // --------------------------------------------------------- the submission

    private fun submit() {
        val core = session ?: return
        val immediate = core.beginSubmit(payload)
        submittedAtNanos = System.nanoTime()
        submittedBytes = payload.size
        if (immediate != null) {
            // REQ-A-6: a second submit while one is pending (BAD_STATE). One outcome per call.
            log(NtlLog.note("submit refused: ${immediate.name}"))
            onOutcome(immediate)
            return
        }
        log(NtlLog.submitted(payload.size))
        publish()
        if (!radioReady()) {
            log(NtlLog.note("radio unavailable at submit"))
            dispatch(BatteryEvent.RadioUnavailable)
        }
        updateScan()
    }

    private fun setPeriodic(on: Boolean) {
        periodic = on
        handler.removeCallbacks(periodicRunnable)
        publish()
        if (on && session?.pending != true) {
            submit()
        }
    }

    // ---------------------------------------------------------- the radio/scan

    /**
     * the radio (BluetoothAdapter.ACTION_STATE_CHANGED) in every state of DEF-S-2.
     *
     * Off: the held ACK of the exchange in flight is dropped (AckHold), a pending submission gets
     * the outcome RADIO (REQ-S-4 `any state`) — the core cancels its timer, reports and emits
     * `Disconnect`, and the GATT client closes — and the scan is stopped. With no submission
     * pending nothing changes (the core's own row) and the device stays where it is. On: the scan
     * resumes if the core is `SCANNING` and the permissions are held.
     */
    private fun onRadioChanged(state: Int) {
        when (state) {
            BluetoothAdapter.STATE_ON -> {
                log(NtlLog.note("radio on"))
                updateScan()
            }
            BluetoothAdapter.STATE_OFF, BluetoothAdapter.STATE_TURNING_OFF -> {
                log(NtlLog.note("radio unavailable state=$state"))
                hold.discard()
                if (session?.pending == true) {
                    dispatch(BatteryEvent.RadioUnavailable)
                }
                scanner?.setEnabled(false)
                updateScan()
            }
            else -> updateScan()
        }
    }

    private fun updateScan() {
        val core = session ?: return
        val allowed = core.state == BatteryState.LISTENING && radioReady()
        scanner?.setEnabled(allowed)
    }

    private fun radioReady(): Boolean {
        if (!adapterEnabled()) {
            return false
        }
        // the permissions of the battery role without which the radio is unavailable.
        return NtlPermissions.radio(Role.BATTERY, Build.VERSION.SDK_INT).all { granted(it) }
    }

    private fun adapterEnabled(): Boolean =
        try {
            adapterOrNull()?.isEnabled == true
        } catch (e: SecurityException) {
            false
        }

    private fun adapterOrNull(): BluetoothAdapter? = getSystemService(BluetoothManager::class.java)?.adapter

    private fun granted(permission: String): Boolean =
        ContextCompat.checkSelfPermission(this, permission) == PackageManager.PERMISSION_GRANTED

    // ------------------------------------------------------------- plumbing

    private fun post(action: () -> Unit) {
        handler.post(action)
    }

    private fun log(line: String) {
        Log.i(NtlLog.TAG, line)
    }

    private fun countsText(core: BatterySession): String =
        NtlLog.counts(
            accept = core.verdictCount(Verdict.ACCEPT),
            duplicate = duplicates,
            badLength = core.verdictCount(Verdict.BAD_LENGTH),
            unknownDevice = core.verdictCount(Verdict.UNKNOWN_DEVICE),
            badMac = core.verdictCount(Verdict.BAD_MAC),
            ignoredAcks = core.ignoredAckCount,
        )

    /** REQ-A-25: kept by the service, so a new session (a changed setting) does not forget it. */
    private val lastNumber = LastNumber()

    /** REQ-A-26: the fetched payload — its message number, its size and its SHA-256. */
    private fun onFetch(
        outcome: Outcome,
        number: Int,
        fetched: ByteArray?,
    ) {
        // REQ-A-25: a payload counts as received only when its fetch was OK; the fetch the
        // application received last is not asked for again.
        lastNumber.received(outcome, number)
        fetchNumber = number
        fetchBytes = fetched?.size ?: 0
        fetchSha =
            if (fetched == null) {
                "-"
            } else {
                Aead.sha256(fetched).joinToString(separator = "") { "%02x".format(it) }
            }
        log(NtlLog.fetch(outcome, number, fetchBytes, fetchSha))
        publish()
    }

    private fun publish(
        outcome: String? = null,
        delivery: String? = null,
        message: String? = null,
        configured: Boolean? = null,
    ) {
        val core = session
        val previous = _ui.value
        _ui.value =
            previous.copy(
                state = core?.state?.name ?: BatteryState.LISTENING.name,
                outcome = outcome ?: previous.outcome,
                delivery = delivery ?: previous.delivery,
                peer = peer?.toString() ?: "-",
                submitted = submittedCount,
                ok = okCount,
                counts = if (core != null) countsText(core) else "",
                configured = configured ?: previous.configured,
                message = message ?: previous.message,
                payloadBytes = payload.size,
                registryVersion = registryVersionUi,
                fetchNumber = fetchNumber,
                fetchBytes = fetchBytes,
                fetchSha256 = fetchSha,
            )
    }

    /** The strings a debug build can be given on the bench (and the `ntl.send` series). */
    private class BenchStrings(
        val deviceId: String?,
        val registry: String?,
        val privateKey: String?,
        val payload: String?,
        val send: Int?,
        val payloadBytes: Int?,
        val platformKey: String?,
        /** True when the credentials came from the bench extras; false for the build's demo ones. */
        val explicit: Boolean,
    )

    companion object {
        /** Ask the service to submit the payload now. */
        const val ACTION_SEND = "io.github.maxamiri.link.battery.action.SEND"

        /** Switch the periodic submission on. */
        const val ACTION_PERIODIC_ON = "io.github.maxamiri.link.battery.action.PERIODIC_ON"

        /** Switch the periodic submission off. */
        const val ACTION_PERIODIC_OFF = "io.github.maxamiri.link.battery.action.PERIODIC_OFF"

        /** The notification of the foreground service. */
        const val NOTIFICATION_ID = 1

        /** The notification channel of API 26+. */
        const val CHANNEL_ID = "ntl-battery"

        /** The name of the one serial handler thread. */
        const val HANDLER_THREAD_NAME = "ntl-session"

        /** the role of the start line (`NtlLog.start`). */
        private const val ROLE = "battery"

        /** REQ-K-1: the largest payload of the protocol, 65 535 octets (REQ-M-42). */
        private const val MAX_PAYLOAD = 65_535

        private const val NANOS_PER_MS = 1_000_000L
        private const val MILLIS_PER_SECOND = 1000L
        private const val PERIODIC_MARGIN_MS = 200L

        /**
         * The placeholder record of a payload that is not 24 octets: the verdict is BAD_LENGTH and
         * the core counts it and reads nothing from the record (REQ-M-3, REQ-M-8). Device ID 0 is
         * never a registry entry (REQ-R-3).
         */
        private val NO_RECORD = LocationRecord(0u, 0u, 0, 0)

        private val _ui = MutableStateFlow(NtlUiState())

        /** The state the activity shows. */
        val ui: StateFlow<NtlUiState> = _ui.asStateFlow()
    }
}
