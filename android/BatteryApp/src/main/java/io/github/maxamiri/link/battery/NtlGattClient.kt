// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothStatusCodes
import android.content.Context
import android.os.Build
import android.os.Handler
import io.github.maxamiri.link.common.NtlLog
import io.github.maxamiri.link.common.UuidMapping
import io.github.maxamiri.link.protocol.BatteryCommand
import io.github.maxamiri.link.protocol.BatteryEvent
import io.github.maxamiri.link.protocol.RegistryV2
import io.github.maxamiri.link.protocol.Role

/**
 * The GATT client of the battery role (gatt.md §5): connects to the wired device, sends
 * `ATT_EXCHANGE_MTU_REQ`, discovers the NTL service by its UUID and its three derived
 * characteristics, enables notifications and writes the CCC `0x0001`, reads the nonce message, writes the
 * data message in pieces with a response each, and waits for the notification on the ack characteristic.
 *
 * * **One operation at a time** (REQ-G-8): every operation goes through
 *   [GattOperationQueue]; the next platform call is issued only when the callback of the one in
 *   flight has arrived.
 * * **Every return value is checked**: `connectGatt` (null), `requestMtu`, `discoverServices`,
 *   `setCharacteristicNotification`, `writeDescriptor`, `readCharacteristic`, `writeCharacteristic`.
 *   A false is reported at once as the event of [GattFailure], the mapping of the bench-verified
 *   Nordic adapter.
 * * **Both API branches**: from API 33 (TIRAMISU) the callback overloads that carry the value are
 *   used and `writeCharacteristic(characteristic, value, writeType)` /
 *   `writeDescriptor(descriptor, value)`; below API 33 the deprecated `value` field and the older
 *   calls. The test phone (Huawei INE-LX2, API 27/28) is the old branch.
 * * **No protocol logic here**: the UUID derivation ([UuidMapping]), the registry lookup and the
 *   acceptance rule are the core's; the client only carries out commands and reports events.
 *
 * * **A callback of an old connection is dropped.** Each callback body compares the `BluetoothGatt`
 *   it arrived with against the client's current one and returns when they differ: a callback
 *   already posted when a session closes would otherwise be taken as the answer of the next
 *   session, whose characteristics have the same UUIDs.
 *
 * Threading: the `BluetoothGattCallback`s arrive on a binder thread (or the main thread on older
 * releases) and only `Handler.post` to the session handler; the body of each callback runs there
 * ([onConnectionState] etc.), and the events are handed to the adapter's `emit` which posts them
 * to the same handler. No callback body runs inside the Bluetooth callback.
 *
 * @param context the service context (`connectGatt`)
 * @param handler the session handler
 * @param registry the provisioned registry (the wired entry of the peer carries its service UUID)
 * @param adapter the platform adapter, or null when Bluetooth is off
 * @param log the `NTL` log
 * @param emit the event sink of the adapter (it posts to the session handler)
 */
@SuppressLint("MissingPermission")
class NtlGattClient(
    private val context: Context,
    private val handler: Handler,
    private val registry: RegistryV2,
    private val adapter: () -> BluetoothAdapter?,
    private val log: (String) -> Unit,
    private val emit: (BatteryEvent) -> Unit,
) : BluetoothGattCallback() {
    private var gatt: BluetoothGatt? = null
    private var peerId: UInt? = null
    private var nonceCharacteristic: BluetoothGattCharacteristic? = null
    private var dataCharacteristic: BluetoothGattCharacteristic? = null
    private var ackCharacteristic: BluetoothGattCharacteristic? = null
    private var cccDescriptor: BluetoothGattDescriptor? = null

    private val queue = GattOperationQueue(::start, ::refused)

    /**
     * Hands one GATT operation to the queue (A5: one at a time).
     *
     * @param command the command of the core
     */
    fun submit(command: BatteryCommand) {
        queue.submit(command)
    }

    /**
     * REQ-S-7: closes the GATT client and reports [BatteryEvent.Closed] (the `GATT client closed`
     * event of the `DISCONNECT` row of REQ-S-4). The Android client has no "closed" callback, so the
     * event follows the `close()` at once, as the Nordic adapter posts `CLOSED` when it has no
     * connection to close (`nordic/src/app_battery.c`, `NTL_BCMD_DISCONNECT`).
     */
    fun disconnect() {
        queue.clear()
        closeGatt()
        peerId = null
        emit(BatteryEvent.Closed)
    }

    /** The core ends the exchange: [disconnect], but not before a last ACK in flight is written. */
    fun finish() {
        queue.closeAfterLastAck(::disconnect)
    }

    // -------------------------------------------------------------------- start

    private fun start(command: BatteryCommand): Boolean =
        when (command) {
            is BatteryCommand.Connect -> connect(command)
            // REQ-G-8: the Client Rx MTU the application supplies (REQ-A-21, NtlConfig.preferredMtu).
            is BatteryCommand.ExchangeMtu -> gatt?.requestMtu(command.mtu) ?: false
            BatteryCommand.DiscoverServices -> gatt?.discoverServices() ?: false
            BatteryCommand.Subscribe -> subscribe()
            // REQ-M-44, REQ-BC-10: the read (messages 2 and 6) is a plain read of the nonce / fetch
            // characteristic: the nonce message, then one piece of the fetched data per read.
            BatteryCommand.ReadNonce, BatteryCommand.ReadFetched -> readNonceCharacteristic()
            // REQ-M-46, REQ-G-22: one write of the data characteristic per piece (1 to maxPiece(MTU)).
            is BatteryCommand.WriteDataPiece -> {
                log(NtlLog.event("data piece", command.bytes.size))
                writeCharacteristic(dataCharacteristic, command.bytes)
            }
            // REQ-M-59: the 16-octet last ACK is the battery's write of the ack characteristic.
            is BatteryCommand.SendLastAck -> {
                log(NtlLog.event("last ack", command.bytes.size))
                writeCharacteristic(ackCharacteristic, command.bytes)
            }
            // REQ-M-65, REQ-G-3: the 28-octet ACK without a download is a write with response of
            // the ack characteristic, as the last ACK is; the exchange closes only after it.
            is BatteryCommand.SendHeldAck -> {
                log(NtlLog.note("HELD written (${command.bytes.size} octets)"))
                writeCharacteristic(ackCharacteristic, command.bytes)
            }
            else -> false
        }

    private fun refused(command: BatteryCommand) {
        val event = GattFailure.eventFor(command)
        if (command is BatteryCommand.WriteDataPiece) {
            // REQ-S-6: the platform refused the write of the piece at once — no ATT write request.
            log(NtlLog.writeRefused(command.bytes.size))
        }
        log(NtlLog.note("gatt call refused, event=$event"))
        if (event != null) {
            emit(event)
        }
    }

    private fun connect(command: BatteryCommand.Connect): Boolean {
        val platform = adapter() ?: return false
        closeGatt()
        val device =
            try {
                platform.getRemoteDevice(command.address)
            } catch (e: IllegalArgumentException) {
                log(NtlLog.note("connect refused: the address is not a Bluetooth address"))
                return false
            }
        peerId = command.deviceId
        val created = device.connectGatt(context, false, this, BluetoothDevice.TRANSPORT_LE)
        if (created == null) {
            peerId = null
            return false
        }
        gatt = created
        log(NtlLog.note("connecting to peer=${command.deviceId}"))
        return true
    }

    private fun subscribe(): Boolean {
        val current = gatt ?: return false
        val ack = ackCharacteristic ?: return false
        val ccc = cccDescriptor ?: return false
        if (!current.setCharacteristicNotification(ack, true)) {
            return false
        }
        return writeCcc(current, ccc)
    }

    private fun writeCcc(
        current: BluetoothGatt,
        descriptor: BluetoothGattDescriptor,
    ): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            current.writeDescriptor(descriptor, UuidMapping.CCC_NOTIFY) == BluetoothStatusCodes.SUCCESS
        } else {
            writeCccLegacy(current, descriptor)
        }

    @Suppress("DEPRECATION")
    private fun writeCccLegacy(
        current: BluetoothGatt,
        descriptor: BluetoothGattDescriptor,
    ): Boolean {
        descriptor.value = UuidMapping.CCC_NOTIFY
        return current.writeDescriptor(descriptor)
    }

    private fun readNonceCharacteristic(): Boolean {
        val current = gatt ?: return false
        val nonce = nonceCharacteristic ?: return false
        return current.readCharacteristic(nonce)
    }

    private fun writeCharacteristic(
        characteristic: BluetoothGattCharacteristic?,
        value: ByteArray,
    ): Boolean {
        val current = gatt ?: return false
        val target = characteristic ?: return false
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            current.writeCharacteristic(
                target,
                value,
                BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT,
            ) == BluetoothStatusCodes.SUCCESS
        } else {
            writeCharacteristicLegacy(current, target, value)
        }
    }

    @Suppress("DEPRECATION")
    private fun writeCharacteristicLegacy(
        current: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
        value: ByteArray,
    ): Boolean {
        characteristic.value = value
        characteristic.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
        return current.writeCharacteristic(characteristic)
    }

    // --------------------------------------------------------------- callbacks

    override fun onConnectionStateChange(
        gatt: BluetoothGatt?,
        status: Int,
        newState: Int,
    ) {
        handler.post { onConnectionState(gatt, status, newState) }
    }

    override fun onMtuChanged(
        gatt: BluetoothGatt?,
        mtu: Int,
        status: Int,
    ) {
        handler.post { onMtu(gatt, mtu, status) }
    }

    override fun onServicesDiscovered(
        gatt: BluetoothGatt?,
        status: Int,
    ) {
        handler.post { onServices(gatt, status) }
    }

    override fun onDescriptorWrite(
        gatt: BluetoothGatt?,
        descriptor: BluetoothGattDescriptor?,
        status: Int,
    ) {
        handler.post { onDescriptor(gatt, descriptor, status) }
    }

    @Deprecated("Deprecated in Java")
    override fun onCharacteristicRead(
        gatt: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
        status: Int,
    ) {
        val value = if (status == BluetoothGatt.GATT_SUCCESS) characteristic.value else null
        handler.post { onRead(gatt, characteristic, value, status) }
    }

    override fun onCharacteristicRead(
        gatt: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
        value: ByteArray,
        status: Int,
    ) {
        handler.post { onRead(gatt, characteristic, if (status == BluetoothGatt.GATT_SUCCESS) value else null, status) }
    }

    @Deprecated("Deprecated in Java")
    override fun onCharacteristicWrite(
        gatt: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
        status: Int,
    ) {
        handler.post { onWrite(gatt, characteristic, status) }
    }

    @Deprecated("Deprecated in Java")
    override fun onCharacteristicChanged(
        gatt: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
    ) {
        val value = characteristic.value
        handler.post { onNotify(gatt, characteristic, value) }
    }

    override fun onCharacteristicChanged(
        gatt: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
        value: ByteArray,
    ) {
        handler.post { onNotify(gatt, characteristic, value) }
    }

    // ------------------------------------------------------------- the bodies

    private fun onConnectionState(
        g: BluetoothGatt?,
        status: Int,
        newState: Int,
    ) {
        if (g == null || g !== gatt) {
            return
        }
        if (newState == BluetoothGatt.STATE_CONNECTED && status == BluetoothGatt.GATT_SUCCESS) {
            log(NtlLog.event("connected"))
            completeInFlight()
            emit(BatteryEvent.Connected)
            return
        }
        log(NtlLog.note("connection lost status=$status state=$newState"))
        val finishing = queue.closeWaits()
        queue.clear()
        closeGatt()
        emit(if (finishing) BatteryEvent.Closed else BatteryEvent.Disconnected)
    }

    private fun onMtu(
        g: BluetoothGatt?,
        mtu: Int,
        status: Int,
    ) {
        if (g == null || g !== gatt) {
            return
        }
        log(NtlLog.note("mtu $mtu status=$status"))
        completeInFlight()
        emit(BatteryEvent.MtuNegotiated(mtu))
    }

    private fun onServices(
        g: BluetoothGatt?,
        status: Int,
    ) {
        if (g == null || g !== gatt) {
            return
        }
        // REQ-S-9: a discovery response received in DISCOVERING restarts the state's timer.
        emit(BatteryEvent.AttResponse)
        if (status != BluetoothGatt.GATT_SUCCESS) {
            log(NtlLog.note("service discovery failed status=$status"))
            failDiscovery()
            return
        }
        resolveCharacteristics(g)
    }

    private fun resolveCharacteristics(g: BluetoothGatt) {
        val id = peerId
        val entry = id?.let { registry.lookup(it, Role.WIRED) }
        if (entry == null) {
            failDiscovery()
            return
        }
        val serviceUuid = entry.gattServiceUUID
        val service = g.getService(UuidMapping.toUuid(serviceUuid))
        if (service == null) {
            log(NtlLog.note("the NTL service was not found (REQ-G-5)"))
            failDiscovery()
            return
        }
        val nonce =
            service.getCharacteristic(
                UuidMapping.toUuid(UuidMapping.characteristic(serviceUuid, UuidMapping.TAG_NONCE)),
            )
        val data =
            service.getCharacteristic(
                UuidMapping.toUuid(UuidMapping.characteristic(serviceUuid, UuidMapping.TAG_DATA)),
            )
        val ack =
            service.getCharacteristic(
                UuidMapping.toUuid(UuidMapping.characteristic(serviceUuid, UuidMapping.TAG_ACK)),
            )
        val ccc = ack?.getDescriptor(UuidMapping.ccc())
        // REQ-G-1, REQ-G-4, REQ-G-5: exactly the three characteristics and the CCC of the ack
        // characteristic, or this is not an NTL service.
        if (service.characteristics.size != CHARACTERISTIC_COUNT ||
            nonce == null ||
            data == null ||
            ack == null ||
            ccc == null
        ) {
            log(NtlLog.note("the service is not the NTL one (REQ-G-5)"))
            failDiscovery()
            return
        }
        nonceCharacteristic = nonce
        dataCharacteristic = data
        ackCharacteristic = ack
        cccDescriptor = ccc
        // The discovery operation is done; the queued Subscribe starts here (one at a time).
        completeInFlight()
    }

    private fun failDiscovery() {
        queue.clear()
        emit(BatteryEvent.ServicesDiscovered(false))
    }

    private fun onDescriptor(
        g: BluetoothGatt?,
        descriptor: BluetoothGattDescriptor?,
        status: Int,
    ) {
        if (g == null || g !== gatt) {
            return
        }
        if (descriptor == null || descriptor.uuid != UuidMapping.ccc()) {
            return
        }
        log(NtlLog.note("ccc write status=$status"))
        completeInFlight()
        emit(BatteryEvent.ServicesDiscovered(status == BluetoothGatt.GATT_SUCCESS))
    }

    private fun onWrite(
        g: BluetoothGatt?,
        characteristic: BluetoothGattCharacteristic?,
        status: Int,
    ) {
        if (g == null || g !== gatt) {
            return
        }
        if (characteristic == null) {
            return
        }
        if (characteristic.uuid != nonceCharacteristic?.uuid &&
            characteristic.uuid != dataCharacteristic?.uuid &&
            characteristic.uuid != ackCharacteristic?.uuid
        ) {
            return
        }
        log(NtlLog.note("write status=$status"))
        completeInFlight()
        if (gatt == null) {
            return // the last ACK is written and the exchange is closed (finish)
        }
        // an ATT_ERROR_RSP carries its ATT error code (0x0D, 0x80), which the core needs.
        emit(BatteryEvent.WriteResult(status == BluetoothGatt.GATT_SUCCESS, code = status.takeIf { status != BluetoothGatt.GATT_SUCCESS }))
    }

    private fun onRead(
        g: BluetoothGatt?,
        characteristic: BluetoothGattCharacteristic?,
        value: ByteArray?,
        status: Int,
    ) {
        if (g == null || g !== gatt) {
            return
        }
        if (characteristic == null || characteristic.uuid != nonceCharacteristic?.uuid) {
            return
        }
        log(NtlLog.event("read", value?.size))
        completeInFlight()
        emit(BatteryEvent.ReadResponse(value))
    }

    private fun onNotify(
        g: BluetoothGatt?,
        characteristic: BluetoothGattCharacteristic?,
        value: ByteArray?,
    ) {
        if (g == null || g !== gatt) {
            return
        }
        if (characteristic == null || value == null) {
            return
        }
        if (characteristic.uuid != ackCharacteristic?.uuid) {
            return
        }
        log(NtlLog.event("notification", value.size))
        emit(BatteryEvent.Notification(value))
    }

    private fun completeInFlight() {
        val current = queue.inFlight() ?: return
        queue.complete(current)
    }

    private fun closeGatt() {
        val open = gatt
        gatt = null
        nonceCharacteristic = null
        dataCharacteristic = null
        ackCharacteristic = null
        cccDescriptor = null
        if (open != null) {
            try {
                open.disconnect()
            } catch (e: SecurityException) {
                // A permission was revoked: the object is dropped all the same (REQ-S-7).
                log(NtlLog.note("disconnect refused: permission"))
            }
            try {
                open.close()
            } catch (e: SecurityException) {
                log(NtlLog.note("close refused: permission"))
            }
        }
    }

    companion object {
        /** REQ-G-1: the NTL service contains exactly three characteristics. */
        const val CHARACTERISTIC_COUNT: Int = 3
    }
}
