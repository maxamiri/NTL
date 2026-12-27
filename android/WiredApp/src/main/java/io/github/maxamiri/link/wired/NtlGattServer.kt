// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothStatusCodes
import android.content.Context
import android.os.Build
import android.os.Handler
import io.github.maxamiri.link.common.NtlLog
import io.github.maxamiri.link.common.UuidMapping
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * gatt.md §5, REQ-G-1 … REQ-G-6: the GATT server of the wired device.
 *
 * **The attribute table (REQ-G-1 … REQ-G-5).** One primary service, the `gattServiceUUID` of the
 * own registry entry, with exactly three characteristics: the nonce characteristic (`0xF1`, read
 * and write, permission read/write), the data characteristic (`0xF2`, write with response,
 * permission write) and the ack characteristic (`0xF3`, notify, with the CCC descriptor `0x2902`
 * and permission write, REQ-G-4). No name, no other characteristic, no indication. The attribute
 * values are the characteristics' `value` fields (`sendResponse` supplies them per request);
 * Android builds the declarations (`0x2800`, `0x2803`, the value handles and the CCC) itself.
 *
 * **Every request is answered** (REQ-G-11, REQ-G-12) by [GattRules] and the protocol core: this
 * class only hands each request on — the callback copies the device, the request id, the offset
 * and the value and `post`s to the session handler; no protocol code runs in the binder callback.
 * The answer goes back with `sendResponse(device, requestId, status, offset, value)` from
 * [respond] on the session handler thread. `sendResponse` is a synchronous binder call to the
 * Bluetooth process and may be called from any thread: the ATT transaction of the peer waits for
 * it (the ATT transaction timeout of the Core specification is 30 s), the core's answer is
 * computed in microseconds to a few milliseconds (the first ECDH agreement of a peer is cached,
 * REQ-C-4) and the peer is sequential (it waits for the response, REQ-S-4), so the request queue
 * of the handler is at most one deep and the response is in time. See the report §"sendResponse".
 *
 * **Unknown attributes** are never seen here: a read or write of a handle that is not in the
 * service is answered by the GATT database (`0x01` Invalid Handle, REQ-G-12 row 17); the discovery
 * requests (`ATT_READ_BY_TYPE_REQ`, `ATT_FIND_INFORMATION_REQ`) are answered by the database too
 * (row 16) and never reach this callback — which is why neither can restart a timer (§2.3a).
 *
 * **MTU.** Android reports the negotiated ATT MTU of a connection with
 * `BluetoothGattServerCallback.onMtuChanged(device, mtu)` (API 22+), the only view the server
 * app has of the MTU exchange (REQ-G-8); until it arrives the core keeps the default 23 and
 * answers `0x80` (REQ-G-12 last row). The event [Listener.onMtuNegotiated] records it in the
 * core and restarts neither timer (REQ-S-3).
 *
 * **Both API branches.** From API 33 (TIRAMISU) the notification value is passed with
 * `notifyCharacteristicChanged(device, characteristic, false, value)` (an `int` status,
 * `BluetoothStatusCodes.SUCCESS`); below API 33 the deprecated `characteristic.value = value` and
 * `notifyCharacteristicChanged(device, characteristic, false)`. `sendResponse` has one signature.
 *
 * @param context the service context (`openGattServer`)
 * @param handler the session handler
 * @param serviceUuid the `gattServiceUUID` of the own registry entry, 16 octets, RFC 4122 order
 * @param log the `NTL` log
 * @param listener the adapter, called on the session handler thread
 */
@SuppressLint("MissingPermission")
class NtlGattServer(
    private val context: Context,
    private val handler: Handler,
    serviceUuid: ByteArray,
    private val log: (String) -> Unit,
    private val listener: Listener,
) : GattServerPort {
    /** The adapter's side of the server: every method is called on the session handler thread. */
    interface Listener {
        /** A client connection was established. */
        fun onConnected(address: String)

        /** A client disconnected (or the link dropped). */
        fun onDisconnected(address: String)

        /** `onMtuChanged`: the negotiated ATT MTU of the connection. */
        fun onMtuNegotiated(
            address: String,
            mtu: Int,
        )

        /** `onNotificationSent`: the notification of [GattServerPort.notify] is out. */
        fun onNotificationSent(
            address: String,
            status: Int,
        )

        /** A request of a client, to be classified and answered. */
        fun onRequest(request: GattRequest)
    }

    private val serviceUuid: UUID = UuidMapping.toUuid(serviceUuid)
    private val nonceUuid: UUID = UuidMapping.toUuid(UuidMapping.characteristic(serviceUuid, UuidMapping.TAG_NONCE))
    private val dataUuid: UUID = UuidMapping.toUuid(UuidMapping.characteristic(serviceUuid, UuidMapping.TAG_DATA))
    private val ackUuid: UUID = UuidMapping.toUuid(UuidMapping.characteristic(serviceUuid, UuidMapping.TAG_ACK))
    private val cccUuid: UUID = UuidMapping.ccc()

    private var server: BluetoothGattServer? = null
    private var ackCharacteristic: BluetoothGattCharacteristic? = null
    private val devices = ConcurrentHashMap<String, BluetoothDevice>()
    private val pending = ConcurrentHashMap<String, Pending>()

    private class Pending(
        val device: BluetoothDevice,
        val offset: Int,
    )

    /**
     * Opens the GATT server and registers the NTL service.
     *
     * @return true when the server is open and the service was added
     */
    fun open(): Boolean {
        val manager = context.getSystemService(BluetoothManager::class.java)
        if (manager == null) {
            log(NtlLog.note("gatt server: no BluetoothManager"))
            return false
        }
        val adapter = manager.adapter
        if (adapter == null) {
            log(NtlLog.note("gatt server: no Bluetooth adapter"))
            return false
        }
        val enabled =
            try {
                adapter.isEnabled
            } catch (e: SecurityException) {
                false
            }
        if (!enabled) {
            log(NtlLog.note("gatt server: Bluetooth is off"))
            return false
        }
        val opened =
            try {
                manager.openGattServer(context, callback)
            } catch (e: SecurityException) {
                log(NtlLog.note("gatt server: openGattServer refused (permission)"))
                return false
            }
        if (opened == null) {
            log(NtlLog.note("gatt server: openGattServer refused"))
            return false
        }
        server = opened
        val nonce =
            BluetoothGattCharacteristic(
                nonceUuid,
                // REQ-G-1, REQ-G-3: the nonce / fetch characteristic is readable and MUST NOT be
                // writable.
                BluetoothGattCharacteristic.PROPERTY_READ,
                BluetoothGattCharacteristic.PERMISSION_READ,
            )
        val data =
            BluetoothGattCharacteristic(
                dataUuid,
                BluetoothGattCharacteristic.PROPERTY_WRITE,
                BluetoothGattCharacteristic.PERMISSION_WRITE,
            )
        val ack =
            BluetoothGattCharacteristic(
                ackUuid,
                // REQ-G-1, REQ-G-3: notifications (the ACK and the refusal byte) and a write with
                // response (the battery device writes the 16-octet last ACK there, DEF-M-9); its
                // value is write-only (permission write, no read).
                BluetoothGattCharacteristic.PROPERTY_NOTIFY or BluetoothGattCharacteristic.PROPERTY_WRITE,
                BluetoothGattCharacteristic.PERMISSION_WRITE,
            )
        val ccc =
            BluetoothGattDescriptor(
                cccUuid,
                BluetoothGattDescriptor.PERMISSION_WRITE,
            )
        ccc.value = UuidMapping.CCC_NONE
        ack.addDescriptor(ccc)
        ackCharacteristic = ack
        val service = BluetoothGattService(serviceUuid, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        service.addCharacteristic(nonce)
        service.addCharacteristic(data)
        service.addCharacteristic(ack)
        val added =
            try {
                opened.addService(service)
            } catch (e: SecurityException) {
                log(NtlLog.note("gatt service: addService refused (permission)"))
                false
            }
        log(
            NtlLog.note(
                "gatt service ${if (added) "added" else "refused"} characteristics=3 ccc=1",
            ),
        )
        return added
    }

    override fun respond(
        request: GattRequest,
        status: Int,
        value: ByteArray?,
    ) {
        val key = keyOf(request.address, request.id)
        val entry = pending.remove(key) ?: return
        val sent =
            try {
                server?.sendResponse(entry.device, request.id, status, entry.offset, value) ?: false
            } catch (e: SecurityException) {
                log(NtlLog.note("sendResponse refused: permission"))
                false
            }
        if (!sent) {
            log(NtlLog.note("sendResponse refused by the platform"))
        }
    }

    override fun notify(
        address: String,
        value: ByteArray,
    ): Boolean {
        val current = server ?: return false
        val device = devices[address] ?: return false
        val ack = ackCharacteristic ?: return false
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                current.notifyCharacteristicChanged(device, ack, false, value) == BluetoothStatusCodes.SUCCESS
            } else {
                notifyLegacy(current, device, ack, value)
            }
        } catch (e: SecurityException) {
            log(NtlLog.note("notification refused: permission"))
            false
        }
    }

    @Suppress("DEPRECATION")
    private fun notifyLegacy(
        current: BluetoothGattServer,
        device: BluetoothDevice,
        ack: BluetoothGattCharacteristic,
        value: ByteArray,
    ): Boolean {
        ack.value = value
        return current.notifyCharacteristicChanged(device, ack, false)
    }

    override fun disconnect(address: String) {
        val device = devices[address]
        if (device == null) {
            log(NtlLog.note("disconnect: no connection for $address"))
            return
        }
        try {
            server?.cancelConnection(device)
        } catch (e: SecurityException) {
            log(NtlLog.note("cancelConnection refused: permission"))
        }
    }

    /** Closes the server (the service's teardown). */
    fun close() {
        try {
            server?.close()
        } catch (e: SecurityException) {
            log(NtlLog.note("gatt server close refused: permission"))
        }
        server = null
        ackCharacteristic = null
        devices.clear()
        pending.clear()
    }

    // ------------------------------------------------------------- callbacks

    private val callback =
        object : BluetoothGattServerCallback() {
            override fun onConnectionStateChange(
                device: BluetoothDevice?,
                status: Int,
                newState: Int,
            ) {
                val address = addressOf(device) ?: return
                val connected = newState == BluetoothAdapter.STATE_CONNECTED && status == BluetoothGatt.GATT_SUCCESS
                handler.post {
                    if (connected) {
                        devices[address] = device!!
                        listener.onConnected(address)
                    } else if (newState == BluetoothAdapter.STATE_DISCONNECTED || status != BluetoothGatt.GATT_SUCCESS) {
                        devices.remove(address)
                        forget(address)
                        listener.onDisconnected(address)
                    }
                }
            }

            override fun onMtuChanged(
                device: BluetoothDevice?,
                mtu: Int,
            ) {
                val address = addressOf(device) ?: return
                handler.post { listener.onMtuNegotiated(address, mtu) }
            }

            override fun onCharacteristicReadRequest(
                device: BluetoothDevice?,
                requestId: Int,
                offset: Int,
                characteristic: BluetoothGattCharacteristic?,
            ) {
                val address = addressOf(device) ?: return
                val uuid = characteristic?.uuid
                val kind = if (offset > 0) AttRequestKind.READ_BLOB else AttRequestKind.READ
                remember(address, requestId, device!!, offset)
                handler.post {
                    listener.onRequest(
                        GattRequest(requestId, address, kind, attributeOf(uuid), offset, ByteArray(0)),
                    )
                }
            }

            override fun onCharacteristicWriteRequest(
                device: BluetoothDevice?,
                requestId: Int,
                characteristic: BluetoothGattCharacteristic?,
                preparedWrite: Boolean,
                responseNeeded: Boolean,
                offset: Int,
                value: ByteArray?,
            ) {
                val address = addressOf(device) ?: return
                val kind =
                    when {
                        preparedWrite -> AttRequestKind.PREPARE_WRITE
                        !responseNeeded -> AttRequestKind.WRITE_COMMAND
                        else -> AttRequestKind.WRITE
                    }
                val copy = value?.copyOf() ?: ByteArray(0)
                remember(address, requestId, device!!, offset)
                handler.post {
                    listener.onRequest(
                        GattRequest(requestId, address, kind, attributeOf(characteristic?.uuid), offset, copy),
                    )
                }
            }

            override fun onDescriptorReadRequest(
                device: BluetoothDevice?,
                requestId: Int,
                offset: Int,
                descriptor: BluetoothGattDescriptor?,
            ) {
                val address = addressOf(device) ?: return
                val attribute = if (descriptor?.uuid == cccUuid) NtlAttribute.CCC else null
                remember(address, requestId, device!!, offset)
                handler.post {
                    listener.onRequest(
                        GattRequest(requestId, address, AttRequestKind.DESCRIPTOR_READ, attribute, offset, ByteArray(0)),
                    )
                }
            }

            override fun onDescriptorWriteRequest(
                device: BluetoothDevice?,
                requestId: Int,
                descriptor: BluetoothGattDescriptor?,
                preparedWrite: Boolean,
                responseNeeded: Boolean,
                offset: Int,
                value: ByteArray?,
            ) {
                val address = addressOf(device) ?: return
                val attribute = if (descriptor?.uuid == cccUuid) NtlAttribute.CCC else null
                val kind =
                    when {
                        preparedWrite -> AttRequestKind.PREPARE_WRITE
                        !responseNeeded -> AttRequestKind.WRITE_COMMAND
                        else -> AttRequestKind.DESCRIPTOR_WRITE
                    }
                val copy = value?.copyOf() ?: ByteArray(0)
                remember(address, requestId, device!!, offset)
                handler.post {
                    listener.onRequest(GattRequest(requestId, address, kind, attribute, offset, copy))
                }
            }

            override fun onExecuteWrite(
                device: BluetoothDevice?,
                requestId: Int,
                execute: Boolean,
            ) {
                val address = addressOf(device) ?: return
                remember(address, requestId, device!!, 0)
                handler.post {
                    listener.onRequest(
                        GattRequest(requestId, address, AttRequestKind.EXECUTE_WRITE, null, 0, ByteArray(0)),
                    )
                }
            }

            override fun onNotificationSent(
                device: BluetoothDevice?,
                status: Int,
            ) {
                val address = addressOf(device) ?: return
                handler.post { listener.onNotificationSent(address, status) }
            }

            override fun onServiceAdded(
                status: Int,
                service: BluetoothGattService?,
            ) {
                handler.post { log(NtlLog.note("gatt service added status=$status")) }
            }
        }

    private fun attributeOf(uuid: UUID?): NtlAttribute? =
        when (uuid) {
            nonceUuid -> NtlAttribute.NONCE
            dataUuid -> NtlAttribute.DATA
            ackUuid -> NtlAttribute.ACK
            cccUuid -> NtlAttribute.CCC
            else -> null
        }

    private fun addressOf(device: BluetoothDevice?): String? =
        try {
            device?.address
        } catch (e: SecurityException) {
            null
        }

    private fun remember(
        address: String,
        requestId: Int,
        device: BluetoothDevice,
        offset: Int,
    ) {
        pending[keyOf(address, requestId)] = Pending(device, offset)
    }

    private fun forget(address: String) {
        pending.keys.removeAll { it.startsWith("$address#") }
    }

    private fun keyOf(
        address: String,
        requestId: Int,
    ): String = "$address#$requestId"
}
