// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.bluetooth.BluetoothAdapter
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import io.github.maxamiri.link.common.AndroidProvisioning
import io.github.maxamiri.link.common.NtlExtras
import io.github.maxamiri.link.common.NtlLog
import io.github.maxamiri.link.common.NtlProvisioning
import io.github.maxamiri.link.common.PayloadPattern
import io.github.maxamiri.link.common.RegistrySessionKeys
import io.github.maxamiri.link.protocol.Advert
import io.github.maxamiri.link.protocol.Clock
import io.github.maxamiri.link.protocol.Decoded
import io.github.maxamiri.link.protocol.EpochClock
import io.github.maxamiri.link.protocol.Outcome
import io.github.maxamiri.link.protocol.PositionInput
import io.github.maxamiri.link.protocol.Role
import io.github.maxamiri.link.protocol.SecureRandomSource
import io.github.maxamiri.link.protocol.WiredSession
import io.github.maxamiri.link.protocol.WiredState
import io.github.maxamiri.link.protocol.WiredTimer
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * The wired role of NTL on Android: a **thin adapter** over the protocol core (`protocol/`,
 * [WiredSession]).
 *
 * The service owns one [WiredSession] and drives it with events; [WiredAdapter] carries out the
 * commands the core returns (the ATT answers through [NtlGattServer], the notification, the
 * timers, the disconnect, the delivery) and it does no protocol work of its own: the state
 * machine, the challenge `W` of a nonce message (from the core's random generator), the
 * DATA validation, the ACK seal, the ATT answers of the NTL operations and the timers are all
 * from `:protocol`. The wired device stores nothing of an exchange.
 *
 * Threading: **one serial handler thread**, `ntl-session`. Every Bluetooth callback of the server
 * ([NtlGattServer]) and of the advertiser ([NtlAdvertiser]), the location fixes ([PositionSource]),
 * the timers of REQ-S-3 and the advertising tick (`HandlerTaskScheduler`) are `post`ed to that
 * handler; the core is called there and nowhere else, and no protocol code runs in a Bluetooth
 * callback. The mapping callback → event → command → Android call is.
 */
class WiredService : Service() {
    private val handlerThread = HandlerThread(HANDLER_THREAD_NAME)
    private lateinit var handler: Handler

    private var session: WiredSession? = null
    private var adapter: WiredAdapter? = null
    private var server: NtlGattServer? = null
    private var advertiser: NtlAdvertiser? = null
    private var scheduler: AdvertScheduler? = null
    private var position: WiredPosition? = null
    private var positions: PositionSource? = null
    private var ownId: UInt = 0u
    private var started: Boolean = false

    /** REQ-A-21, REQ-A-20: the app's settings, in one place (the prototype values of §6). */
    private val config = WiredConfig()

    /**
     * the radio (BluetoothAdapter.ACTION_STATE_CHANGED). Off: the adapter ends the
     * session, drops the timers and stops advertising, and the GATT server is closed. On: the GATT
     * server is opened again and advertising resumes; nothing of the old session is left behind.
     */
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

    private val timerRunnables = HashMap<WiredTimer, Runnable>()
    private var lastSender: Int = 0
    private var lastBytes: Int = 0
    private var delivered: Int = 0
    private var lastPeer: UInt = 0u
    private var lastOutcome: String = "-"

    /** The application's data handler (REQ-A-11): the default records the payload in the UI state. */
    private var dataHandler: NtlDataHandler =
        NtlDataHandler { senderId, payload, registryVersion ->
            log(NtlLog.note("data handler: sender=$senderId bytes=${payload.size} registry_version=$registryVersion"))
        }

    /** REQ-A-27: the delivery handler of the last ACK. */
    private var deliveryHandler: NtlDeliveryHandler =
        NtlDeliveryHandler { batteryId, messageNumber, delivered ->
            log(NtlLog.note("delivery handler: battery=$batteryId number=$messageNumber delivered=$delivered"))
        }

    /** REQ-A-23: the message number and the size of the payload offered now, or 0 for "not ready". */
    private var offerNumber: Int = 0
    private var offerBytes: Int = 0
    private var offerPayload: ByteArray = ByteArray(0)
    private var deliveredText: String = "-"
    private var registryVersion: Int = 0

    override fun onCreate() {
        super.onCreate()
        try {
            startForegroundCompat()
        } catch (e: SecurityException) {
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

    /**
     * the first start reads the identity extras and initialises the session; every later
     * start takes the command extras on the running service — the offer and the list
     * of changes — without starting the session again, so that an open exchange is not dropped
     * and a registry update of an earlier start is kept. Every start logs the start line (the
     * registry version the device holds now, no exchange).
     */
    override fun onStartCommand(
        intent: Intent?,
        flags: Int,
        startId: Int,
    ): Int {
        val command = benchCommand(intent)
        if (!started) {
            started = true
            val extras = benchStrings(intent)
            post { init(extras, command) }
        } else {
            post {
                logStart()
                applyCommand(command)
            }
        }
        return START_NOT_STICKY
    }

    /**
     * Sets the data handler of the application (REQ-A-11). The handler is called on the session
     * handler thread; it MUST NOT call back into the protocol (REQ-A-13).
     *
     * @param handler the data handler
     */
    fun setDataHandler(handler: NtlDataHandler) {
        dataHandler = handler
    }

    /**
     * REQ-A-27: sets the delivery handler of the battery's last ACK (called on the session handler
     * thread; it MUST NOT call back into the protocol).
     *
     * @param handler the delivery handler
     */
    fun setDeliveryHandler(handler: NtlDeliveryHandler) {
        deliveryHandler = handler
    }

    /**
     * REQ-A-23: offers a payload of [bytes] octets for [batteryId] under [messageNumber]; `bytes` = 0
     * announces the number while the payload is not ready ("not ready", REQ-M-54); a negative
     * value withdraws the offer.
     *
     * @param batteryId the battery device ID
     * @param messageNumber the message number, 1 to 65 534
     * @param bytes the payload size, 0 to 65 535
     * @return the outcome note: `OK` or `BAD_STATE` when the number is not one of REQ-A-23
     */
    fun offerFor(
        batteryId: Int,
        messageNumber: Int,
        bytes: Int,
    ): Outcome {
        val answer = arrayOf(Outcome.OK)
        val latch = CountDownLatch(1)
        handler.post {
            answer[0] = offerNow(batteryId, messageNumber, bytes)
            latch.countDown()
        }
        latch.await(SET_POSITION_WAIT_MS, TimeUnit.MILLISECONDS)
        return answer[0]
    }

    /**
     * REQ-A-24: gives the signed registry changes (the octets of a list of changes) to the wired
     * device, which verifies and applies them and keeps them (REQ-R-19).
     *
     * @param signedChanges the list of changes (REQ-R-20)
     * @return `OK`, or the outcome of the first change that failed
     */
    fun giveRegistryChanges(signedChanges: ByteArray): Outcome {
        val answer = arrayOf(Outcome.PROTOCOL)
        val latch = CountDownLatch(1)
        handler.post {
            answer[0] = giveRegistryChangesNow(signedChanges)
            latch.countDown()
        }
        latch.await(SET_POSITION_WAIT_MS, TimeUnit.MILLISECONDS)
        return answer[0]
    }

    /**
     * REQ-A-24 on the session handler thread, with its one answer line
     * (`registry changes: outcome=<name> held=<n>`) — also when the service has no session yet
     * (`BAD_STATE`), so that a bench that waits for the line of its command always gets one.
     */
    private fun giveRegistryChangesNow(signedChanges: ByteArray): Outcome {
        val core = session
        if (core == null) {
            log(NtlLog.note("registry changes: outcome=${Outcome.BAD_STATE.name} held=0"))
            return Outcome.BAD_STATE
        }
        val outcome = core.giveRegistryChanges(signedChanges)
        registryVersion = core.registryVersion
        log(NtlLog.note("registry changes: outcome=${outcome.name} held=${core.heldChangeCount}"))
        publish()
        return outcome
    }

    /**
     * REQ-A-23 on the session handler thread. Every call logs one answer line: `offer: ...`,
     * `offer withdrawn: battery=<id> not ready`, or — when the offer cannot be given —
     * `offer refused: battery=<id> outcome=<name>`.
     */
    private fun offerNow(
        batteryId: Int,
        messageNumber: Int,
        bytes: Int,
    ): Outcome {
        val core = session ?: return refuseOffer(batteryId, Outcome.BAD_STATE, null)
        if (bytes < 0) {
            core.withdrawOffer(batteryId)
            offerNumber = 0
            offerBytes = 0
            offerPayload = ByteArray(0)
            log(NtlLog.note("offer withdrawn: battery=$batteryId not ready"))
        } else {
            if (bytes > MAX_PAYLOAD) {
                return refuseOffer(batteryId, Outcome.BAD_STATE, "size")
            }
            // REQ-A-23: 0 octets announces the message number while the payload is not ready.
            val payload = PayloadPattern.of(bytes)
            core.offer(batteryId, messageNumber, payload)
            offerNumber = messageNumber
            offerBytes = bytes
            offerPayload = payload
            if (bytes == 0) {
                log(NtlLog.note("offer: battery=$batteryId number=$messageNumber bytes=0 (announced, not ready)"))
            } else {
                log(NtlLog.note("offer: battery=$batteryId number=$messageNumber bytes=$bytes"))
            }
        }
        publish()
        return Outcome.OK
    }

    /** the one answer line of an offer that is refused; [reason] is a word, not a value. */
    private fun refuseOffer(
        batteryId: Int,
        outcome: Outcome,
        reason: String?,
    ): Outcome {
        val why = if (reason == null) "" else " reason=$reason"
        log(NtlLog.note("offer refused: battery=$batteryId outcome=${outcome.name}$why"))
        return outcome
    }

    override fun onDestroy() {
        scheduler?.stop()
        positions?.stop()
        adapter?.shutdown()
        server?.close()
        try {
            unregisterReceiver(radioReceiver)
        } catch (e: IllegalArgumentException) {
            // not registered (onCreate did not finish): nothing to release
            log(NtlLog.note("receiver not registered"))
        }
        handler.removeCallbacksAndMessages(null)
        handlerThread.quitSafely()
        super.onDestroy()
    }

    /** the radio state, in every state of the wired role (DEF-S-1). */
    private fun onRadioChanged(state: Int) {
        when (state) {
            BluetoothAdapter.STATE_ON -> {
                log(NtlLog.note("radio on"))
                val reopened = server?.open() == true
                if (reopened) {
                    adapter?.onRadioOn()
                } else {
                    log(NtlLog.note("radio on: the GATT server did not open; advertising not resumed"))
                }
            }
            BluetoothAdapter.STATE_OFF, BluetoothAdapter.STATE_TURNING_OFF -> {
                log(NtlLog.note("radio off state=$state"))
                adapter?.onRadioOff()
                server?.close()
            }
            else -> Unit
        }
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
                .setContentText("NTL wired running")
                .setSmallIcon(R.drawable.ic_launcher_foreground)
                .setContentIntent(tap)
                .setOngoing(true)
                .build()
        // API 34 requires every type the service uses: location (the position of the
        // broadcast) and connectedDevice (advertising and the GATT server); manifest
        // foregroundServiceType="location|connectedDevice", FOREGROUND_SERVICE_CONNECTED_DEVICE.
        val type =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION or ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
            } else {
                0
            }
        ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, type)
    }

    // ------------------------------------------------------------ provisioning

    /**
     * the identity of this device — the intent extras of a debug build when they are
     * given, otherwise the debug credentials of the build (wired 101). A release build has no debug
     * credentials (`DemoCredentials` there is empty) and clears the extras: it is provisioned out
     * of band (REQ-R-11).
     */
    private fun benchStrings(intent: Intent?): BenchStrings {
        if (!BuildConfig.DEBUG) {
            return BenchStrings(null, null, null, null, explicit = false)
        }
        val deviceId = intent?.getStringExtra(NtlExtras.DEVICE_ID)
        val registry = intent?.getStringExtra(NtlExtras.REGISTRY)
        val privateKey = intent?.getStringExtra(NtlExtras.PRIVATE_KEY)
        val platformKey = intent?.getStringExtra(NtlExtras.PLATFORM_KEY)
        if (deviceId != null || registry != null || privateKey != null) {
            return BenchStrings(deviceId, registry, privateKey, platformKey, explicit = true)
        }
        return BenchStrings(
            DemoCredentials.DEVICE_ID,
            DemoCredentials.REGISTRY,
            DemoCredentials.PRIVATE_KEY,
            platformKey ?: DemoCredentials.PLATFORM_KEY,
            explicit = false,
        )
    }

    /**
     * the command extras of this start: `ntl.offerNumber`, `ntl.offerSize`,
     * `ntl.changes`, `ntl.changesFile`. The decision over the four texts is [BenchCommand]'s.
     * A release build takes no extra: the package is provisioned out of band (REQ-R-11).
     */
    private fun benchCommand(intent: Intent?): BenchCommand {
        if (!BuildConfig.DEBUG) {
            return BenchCommand(null, null)
        }
        return BenchCommand.of(
            offerNumber = intent?.getStringExtra(NtlExtras.OFFER_NUMBER),
            offerSize = intent?.getStringExtra(NtlExtras.OFFER_SIZE),
            changes = intent?.getStringExtra(NtlExtras.CHANGES),
            changesFile = intent?.getStringExtra(NtlExtras.CHANGES_FILE),
            readFile = ::readChangesFile,
        )
    }

    /** the start line — the registry version the device holds now (DEF-R-3), no exchange. */
    private fun logStart() {
        log(NtlLog.start(ROLE, ownId.toString(), session?.registryVersion ?: registryVersion))
    }

    /** the command extras of a start on the session handler thread. */
    private fun applyCommand(command: BenchCommand) {
        command.changes?.let { hex -> applyChanges(hex) }
        command.offer?.let { offer -> applyOffer(offer) }
    }

    /** `ntl.changes` / `ntl.changesFile`: exactly one answer line, also when refused. */
    private fun applyChanges(hex: String) {
        when (val decoded = NtlProvisioning.hexToBytes(hex)) {
            is Decoded.Ok -> giveRegistryChangesNow(decoded.value)
            is Decoded.Err ->
                log(
                    NtlLog.note(
                        "registry changes: outcome=${Outcome.PROTOCOL.name} held=${session?.heldChangeCount ?: 0}",
                    ),
                )
        }
    }

    /** `ntl.offerNumber` / `ntl.offerSize`: exactly one answer line, also when refused. */
    private fun applyOffer(offer: BenchCommand.Offer) {
        when (offer) {
            is BenchCommand.Offer.Refused ->
                refuseOffer(OWN_BATTERY_ID, Outcome.BAD_STATE, offer.reason)
            is BenchCommand.Offer.Given ->
                offerNow(OWN_BATTERY_ID, offer.number, offer.size)
        }
    }

    private fun init(
        bench: BenchStrings,
        command: BenchCommand,
    ) {
        // the own private key is provisioned into the Android Keystore (API 31+) or
        // the scalar is sealed with its AES-GCM key (API 26-30); a clear key of an earlier debug
        // build is migrated once and deleted; a Keystore failure refuses the configuration.
        val provisioning =
            when (
                val ensured =
                    AndroidProvisioning.ensure(
                        this,
                        Role.WIRED,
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
        val registry = provisioning.registry
        val entry = registry.lookup(provisioning.deviceId, Role.WIRED)
        val broadcastKey = entry?.broadcastKey
        if (entry == null || broadcastKey == null) {
            // REQ-M-6: a wired entry of the registry carries the broadcast key (DEF-R-2).
            log(NtlLog.note("configuration refused: the own entry has no broadcast key"))
            publish(message = "no broadcast key for the own entry")
            return
        }
        ownId = provisioning.deviceId
        registryVersion = registry.version
        val keys =
            RegistrySessionKeys(
                registry,
                provisioning.ownKey,
                Role.BATTERY,
                persist = { updated -> persistRegistry(updated) },
            )
        // REQ-R-14: the platform's public key is kept in the provisioning record, so a restarted
        // app without extras still applies a signed change.
        val platformKey = provisioning.platformPublicKey
        val core =
            WiredSession(
                ownId = ownId,
                keys = keys,
                clock = Clock { SystemClock.elapsedRealtime() },
                // REQ-A-1, DEF-4: the wired device's own wall clock, in seconds since 1970.
                timeSource = EpochClock { (System.currentTimeMillis() / MILLIS_PER_SECOND).toULong() },
                position = PositionInput(),
                params = config.protocolConfig,
                random = SecureRandomSource(),
                platformPublicKey = platformKey,
            )

        val gattServer = NtlGattServer(this, handler, entry.gattServiceUUID, ::log, gattListener)
        val leAdvertiser = NtlAdvertiser(this, handler, ::log, advertListener, config.advPeriodMs)
        // REQ-A-20: the position is the application's — no demo position, no sentinel; no
        // advertisement is built before the first setPosition (PositionSource → onFix → setPosition).
        val ownPosition =
            WiredPosition(
                ownId = ownId,
                broadcastKey = broadcastKey,
                nowMs = { System.currentTimeMillis() },
            )
        val advScheduler =
            AdvertScheduler(
                platform = leAdvertiser,
                scheduler = HandlerTaskScheduler(handler),
                nowMs = { System.currentTimeMillis() },
                source = ownPosition,
                log = ::log,
                onResult = { ok -> if (ok) adapter?.onAdvertisingStarted() else adapter?.onAdvertisingFailed() },
            )
        val advertiserPort =
            object : AdvertiserPort {
                override fun stopAdvertising() {
                    advScheduler.stop()
                }

                override fun startAdvertisingAfter(delayMs: Long) {
                    advScheduler.startAfter(delayMs)
                }

                override fun retryAdvertisingAfter(delayMs: Long) {
                    advScheduler.retryAfter(delayMs)
                }
            }
        val wiredAdapter =
            WiredAdapter(
                ownId = ownId,
                session = core,
                gatt = gattServer,
                advertiser = advertiserPort,
                scheduleTimer = ::startTimer,
                dropTimer = ::dropTimer,
                deliver = ::deliver,
                onDelivery = { batteryId, number, delivered -> onDelivery(batteryId, number, delivered) },
                onResult = ::onSessionEnded,
                clockMs = { SystemClock.elapsedRealtime() },
                log = ::log,
            )
        session = core
        adapter = wiredAdapter
        server = gattServer
        advertiser = leAdvertiser
        scheduler = advScheduler
        position = ownPosition

        logStart()
        log(
            NtlLog.note(
                "config own=$ownId registry_version=${registry.version} entries=${registry.entries.size} " +
                    "advertising=${leAdvertiser.available()} payload_octets=${Advert.LENGTH} " +
                    "adv_period_ms=${config.advPeriodMs} adv_restart_ms=${config.advRestartAfterDisconnectMs} " +
                    "position_interval_ms=${config.positionUpdateIntervalMs} spec=1.0.0",
            ),
        )
        publish(configured = true)

        val opened = gattServer.open()
        if (!opened) {
            log(NtlLog.note("gatt server not open: the wired device cannot serve a session"))
            publish(message = "gatt server not open")
        }
        if (!leAdvertiser.available()) {
            // The phone cannot advertise — a clear log line, the service stays up.
            log(NtlLog.note("advertising unavailable: no advertiser (isMultipleAdvertisementSupported false)"))
            publish(message = "advertising unavailable: no advertiser")
        } else if (opened) {
            advScheduler.start()
        } else {
            log(NtlLog.note("advertising not started: the GATT service is not registered"))
        }
        val onFix: (Double, Double, Long) -> Unit = { latitude, longitude, timeMs ->
            val hadPosition = ownPosition.hasPosition
            if (ownPosition.onFix(latitude, longitude, timeMs) && !hadPosition) {
                // REQ-A-20, REQ-M-6: the first position — the advertisement may start now.
                log(NtlLog.note("position: the first fix is in, the advertisement may start (REQ-A-20)"))
            }
            core.setPosition(
                io.github.maxamiri.link.protocol.Coordinates
                    .toE4(latitude),
                io.github.maxamiri.link.protocol.Coordinates
                    .toE4(longitude),
            )
        }
        val location = PositionSource(this, handler, ::log, onFix, config.positionUpdateIntervalMs)
        positions = location
        location.start()
        // the command extras of the start that provisioned the service, on the same path as
        // every later start: one answer line each.
        applyCommand(command)
    }

    /**
     * REQ-A-20, `NtlWired.setPosition` (`api.md` §7.4): the position the next advertisement carries,
     * in the E4 encoding of DEF-5. The latest call replaces the previous value; a value outside the
     * ranges of DEF-5 returns false and leaves the previous position in place. Before the first
     * call the device advertises nothing (REQ-A-20, REQ-M-6).
     *
     * The position is read and written on the session handler thread only: a call from another
     * thread is posted there and waits for the answer of the core's `PositionInput`.
     *
     * @param latitudeE4 the latitude, E4
     * @param longitudeE4 the longitude, E4
     * @return true when the position is taken; false when it is outside the ranges of DEF-5, or
     *     when the service is not configured yet
     */
    fun setPosition(
        latitudeE4: Int,
        longitudeE4: Int,
    ): Boolean {
        val own = position ?: return false
        if (Looper.myLooper() == handler.looper) {
            return own.setPosition(latitudeE4, longitudeE4)
        }
        val answer = AtomicBoolean(false)
        val latch = CountDownLatch(1)
        handler.post {
            answer.set(own.setPosition(latitudeE4, longitudeE4))
            latch.countDown()
        }
        latch.await(SET_POSITION_WAIT_MS, TimeUnit.MILLISECONDS)
        if (answer.get()) {
            log(NtlLog.note("position: setPosition taken (REQ-A-20)"))
        }
        return answer.get()
    }

    // ----------------------------------------------------- the adapter's ports

    private val gattListener =
        object : NtlGattServer.Listener {
            override fun onConnected(address: String) {
                adapter?.onConnected(address)
                publish()
            }

            override fun onDisconnected(address: String) {
                adapter?.onDisconnected(address)
                publish()
            }

            override fun onMtuNegotiated(
                address: String,
                mtu: Int,
            ) {
                adapter?.onMtuNegotiated(address, mtu)
            }

            override fun onNotificationSent(
                address: String,
                status: Int,
            ) {
                adapter?.onNotificationSent(address, status)
            }

            override fun onRequest(request: GattRequest) {
                adapter?.onRequest(request)
                publish()
            }
        }

    private val advertListener =
        object : NtlAdvertiser.Listener {
            override fun onAdvertisingStarted() {
                scheduler?.onStarted()
                publish()
            }

            override fun onAdvertisingFailed(status: Int) {
                scheduler?.onFailed(status)
                publish()
            }
        }

    // ------------------------------------------------------------ the timers

    private fun startTimer(
        timer: WiredTimer,
        durationMs: Long,
    ) {
        val runnable = timerRunnables.getOrPut(timer) { Runnable { onTimerExpired(timer) } }
        handler.removeCallbacks(runnable)
        handler.postDelayed(runnable, durationMs)
    }

    private fun dropTimer(timer: WiredTimer) {
        timerRunnables[timer]?.let { handler.removeCallbacks(it) }
    }

    private fun onTimerExpired(timer: WiredTimer) {
        adapter?.onTimerExpired(timer)
        publish()
    }

    // ------------------------------------------------------------ delivery

    private fun deliver(
        senderId: UInt,
        payload: ByteArray,
        registryVersion: Int,
    ) {
        lastSender = senderId.toInt()
        lastBytes = payload.size
        delivered += 1
        val sha = sha256Hex(payload)
        log(NtlLog.note("payload received: sender=$senderId bytes=${payload.size} sha256=$sha registry_version=$registryVersion"))
        dataHandler.onData(senderId.toInt(), payload.copyOf(), registryVersion)
        publish()
    }

    private fun onDelivery(
        batteryId: UInt,
        messageNumber: Int,
        delivered: Boolean,
    ) {
        deliveredText = if (delivered) "delivered number=$messageNumber" else "not delivered number=$messageNumber"
        log(NtlLog.note("payload delivered: battery=$batteryId number=$messageNumber delivered=$delivered"))
        deliveryHandler.onDelivery(batteryId.toInt(), messageNumber, delivered)
        if (delivered) {
            offerNumber = 0
            offerBytes = 0
            offerPayload = ByteArray(0)
        }
        publish()
    }

    /** REQ-R-18: stores the registry of an applied change in the one committed record of the app. */
    private fun persistRegistry(updated: io.github.maxamiri.link.protocol.RegistryV2): Boolean {
        val encoded = updated.encode()
        if (encoded !is Decoded.Ok) {
            return false
        }
        return AndroidProvisioning.updateRegistry(this, encoded.value)
    }

    /** the list of changes of a file (ntl.changesFile): hex text, blanks and lines. */
    private fun readChangesFile(path: String?): String? =
        path?.takeIf { it.isNotBlank() }?.let { name ->
            try {
                java.io
                    .File(name)
                    .readText()
                    .filter { it.isLetterOrDigit() }
            } catch (e: java.io.IOException) {
                log(NtlLog.note("changes file not read: ${e.javaClass.simpleName}"))
                null
            }
        }

    private fun sha256Hex(bytes: ByteArray): String =
        io.github.maxamiri.link.protocol.Aead
            .sha256(bytes)
            .joinToString(separator = "") { "%02x".format(it) }

    private fun onSessionEnded(result: WiredSessionResult) {
        lastPeer = result.peer
        lastOutcome = result.outcome.name
        publish()
    }

    // ------------------------------------------------------------- plumbing

    private fun post(action: () -> Unit) {
        handler.post(action)
    }

    private fun log(line: String) {
        Log.i(NtlLog.TAG, line)
    }

    private fun publish(
        message: String? = null,
        configured: Boolean? = null,
    ) {
        val previous = _ui.value
        _ui.value =
            previous.copy(
                state = session?.state?.name ?: WiredState.BROADCASTING.name,
                peer = if (lastPeer == 0u) "-" else lastPeer.toString(),
                sender = if (delivered > 0) lastSender.toString() else "-",
                bytes = lastBytes,
                count = delivered,
                outcome = lastOutcome,
                configured = configured ?: previous.configured,
                message = message ?: previous.message,
                registryVersion = registryVersion,
                offerNumber = offerNumber,
                offerBytes = offerBytes,
                delivered = deliveredText,
            )
    }

    private class BenchStrings(
        val deviceId: String?,
        val registry: String?,
        val privateKey: String?,
        val platformKey: String?,
        /** True when the credentials came from the bench extras; false for the build's demo ones. */
        val explicit: Boolean,
    )

    companion object {
        /** The notification of the foreground service. */
        const val NOTIFICATION_ID = 1

        /** The notification channel of API 26+. */
        const val CHANNEL_ID = "ntl-wired"

        /** The name of the one serial handler thread. */
        const val HANDLER_THREAD_NAME = "ntl-session"

        private const val MILLIS_PER_SECOND = 1000L

        /** The battery device the bench offer names when the extras give no other. */
        private const val OWN_BATTERY_ID = 202

        /** the role of the start line (`NtlLog.start`). */
        private const val ROLE = "wired"

        /** REQ-K-1: the largest payload of the protocol. */
        private const val MAX_PAYLOAD = 65_535

        /** How long a call of [setPosition] from another thread waits for the session handler. */
        private const val SET_POSITION_WAIT_MS = 1000L

        private val _ui = MutableStateFlow(WiredUiState())

        /** The state the activity shows. */
        val ui: StateFlow<WiredUiState> = _ui.asStateFlow()
    }
}
