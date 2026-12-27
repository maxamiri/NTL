// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import io.github.maxamiri.link.protocol.BatteryCommand
import io.github.maxamiri.link.protocol.BatteryEvent

/**
 * REQ-G-2 … REQ-G-4, REQ-M-12 … REQ-M-19: the GATT client performs **one operation at a
 * time** and waits for its callback.
 *
 * The battery state machine emits the commands of one event in the order they must be carried
 * out; [GattOperationQueue] turns them into GATT operations and starts the next one only when the
 * callback of the one in flight has arrived (or when the platform call was refused at once).
 * `DiscoverServices` and `Subscribe` are emitted together by the core (REQ-S-4 `DISCOVERING` row)
 * and are the case the queue exists for: Android refuses a second request while one is
 * outstanding.
 *
 * A platform call that returns `false` (or a null `BluetoothGatt`) never leaves an operation
 * hanging: the queue drops what was waiting and calls [fail], which feeds the event of
 * [GattFailure] — the mapping the bench-verified Nordic adapter uses for the same calls
 * (`nordic/src/app_battery.c`: a failed MTU exchange is a transport loss, a failed read is a
 * failed result, a failed discovery or subscribe is `ServicesDiscovered(false)`), and a write the
 * platform refuses at once (`WriteRefused`, REQ-S-6: the DATA write was not issued).
 *
 * No Android type: the platform calls are the [start] function, a fake in the unit tests.
 *
 * @param start carries out one operation; false when the platform call was refused
 * @param fail reports an operation whose platform call was refused
 */
class GattOperationQueue(
    private val start: (BatteryCommand) -> Boolean,
    private val fail: (BatteryCommand) -> Unit,
) {
    private val waiting = ArrayDeque<BatteryCommand>()
    private var inFlight: BatteryCommand? = null
    private var closeWaiting: (() -> Unit)? = null

    /**
     * Hands [command] to the queue: it starts at once when nothing is in flight, otherwise it
     * waits for the callback of the operation in flight.
     *
     * @param command the command of the core
     */
    fun submit(command: BatteryCommand) {
        if (inFlight != null) {
            waiting.addLast(command)
            return
        }
        begin(command)
    }

    /**
     * The callback of [command] arrived: the operation is done and the next one starts.
     *
     * @param command the operation whose callback arrived
     */
    fun complete(command: BatteryCommand) {
        if (inFlight !== command) {
            return
        }
        inFlight = null
        val close = closeWaiting
        if (close != null) {
            clear()
            close()
            return
        }
        val next = waiting.removeFirstOrNull() ?: return
        begin(next)
    }

    /**
     * The core ends the exchange. It does so right behind the last ACK (REQ-M-59) or the ACK
     * without a download (REQ-M-65), and closing the client at once would cancel that write: the
     * wired device would never learn of the delivery (REQ-A-27). So [close] runs after the
     * callback of a last ACK or an ACK without a download in flight, and at once otherwise.
     *
     * @param close closes the GATT client
     */
    fun closeAfterLastAck(close: () -> Unit) {
        if (inFlight is BatteryCommand.SendLastAck || inFlight is BatteryCommand.SendHeldAck) {
            closeWaiting = close
            return
        }
        clear()
        close()
    }

    /** True while the end of the exchange waits for the callback of the last ACK. */
    fun closeWaits(): Boolean = closeWaiting != null

    /** The operation in flight, or null when the client is idle. */
    fun inFlight(): BatteryCommand? = inFlight

    /** How many operations are waiting for the one in flight. */
    fun waiting(): Int = waiting.size

    /**
     * Drops the operation in flight and everything waiting: the session is ending (REQ-S-7), the
     * `Disconnect` command closes the GATT client.
     */
    fun clear() {
        waiting.clear()
        inFlight = null
        closeWaiting = null
    }

    private fun begin(command: BatteryCommand) {
        inFlight = command
        if (!start(command)) {
            inFlight = null
            waiting.clear()
            fail(command)
        }
    }
}

/**
 * The event of REQ-S-4 that a platform call refused at once (`false`, or a null `BluetoothGatt`)
 * produces, for each operation of the GATT client (A5: "check every return value").
 *
 * The mapping is the one of the Nordic adapter of the same role (`nordic/src/app_battery.c`,
 * `gatt_write`, `gatt_read`, `cmd_connect`, `NTL_BCMD_EXCHANGE_MTU`, `discover_failed_event`),
 * with the rule of REQ-S-6 for a write the platform refuses at once (the write call returns
 * failure and no ATT write request is sent):
 *
 * | Command | Refused call | Event | Outcome in the core |
 * |---|---|---|---|
 * | `Connect` | `connectGatt` returns null | `Disconnected` | `DISCONNECTED` (retry, REQ-S-6) |
 * | `ExchangeMtu` | `requestMtu` false | `Disconnected` | `DISCONNECTED` (retry, REQ-S-6) |
 * | `DiscoverServices` | `discoverServices` false | `ServicesDiscovered(false)` | `PROTOCOL` |
 * | `Subscribe` | `setCharacteristicNotification`/`writeDescriptor` false | `ServicesDiscovered(false)` | `PROTOCOL` |
 * | `ReadNonce`, `ReadFetched` | `readCharacteristic` false | `ReadResponse(null)` | `PROTOCOL` (the read was refused) |
 * | `WriteDataPiece` | `writeCharacteristic` false | **`WriteRefused`** | `DISCONNECTED`, and a retry is allowed for the first piece (REQ-S-6) |
 * | `SendLastAck` | `writeCharacteristic` false | `Disconnected` | `DISCONNECTED` (the fetch ends) |
 * | `SendHeldAck` | `writeCharacteristic` false | `Disconnected` | `DISCONNECTED` (the exchange ends; the push stays `OK`) |
 *
 * `WriteResult(false)` is an
 * `ATT_ERROR_RSP` — the write reached the wired device and was refused — whose `SENDING` row is
 * `PROTOCOL` and final; a refused call never put anything on the air, so it is reported as
 * `WriteRefused` and the core may retry it: a refused write is not a lost write (REQ-S-6).
 */
object GattFailure {
    /**
     * The event that a refused platform call of [command] produces, or null when [command] is not
     * a GATT operation of the client (a timer, `Disconnect`, `ReportOutcome`).
     *
     * @param command the command whose platform call returned false
     * @return the event for `BatterySession.onEvent`
     */
    fun eventFor(command: BatteryCommand): BatteryEvent? =
        when (command) {
            is BatteryCommand.Connect -> BatteryEvent.Disconnected
            is BatteryCommand.ExchangeMtu -> BatteryEvent.Disconnected
            BatteryCommand.DiscoverServices -> BatteryEvent.ServicesDiscovered(false)
            BatteryCommand.Subscribe -> BatteryEvent.ServicesDiscovered(false)
            BatteryCommand.ReadNonce, BatteryCommand.ReadFetched -> BatteryEvent.ReadResponse(null)
            is BatteryCommand.WriteDataPiece -> BatteryEvent.WriteRefused
            is BatteryCommand.SendLastAck -> BatteryEvent.Disconnected
            is BatteryCommand.SendHeldAck -> BatteryEvent.Disconnected
            is BatteryCommand.StartTimer -> null
            is BatteryCommand.CancelTimer -> null
            BatteryCommand.Disconnect -> null
            is BatteryCommand.ReportOutcome -> null
            is BatteryCommand.FetchReport -> null
            is BatteryCommand.BroadcastReport -> null
        }
}
