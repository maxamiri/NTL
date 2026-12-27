// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import io.github.maxamiri.link.common.UuidMapping
import io.github.maxamiri.link.protocol.Constants
import io.github.maxamiri.link.protocol.HeldAck
import io.github.maxamiri.link.protocol.MessageKind
import io.github.maxamiri.link.protocol.WiredEvent
import io.github.maxamiri.link.protocol.WiredState

/*
 * gatt.md §5.4, REQ-G-11 … REQ-G-14: the ATT requests of the NTL service as the
 * wired device sees them, and the one question the adapter asks about each — does the request
 * become an event of the protocol core ([RequestAction.Feed]), is it answered by the adapter
 * itself ([RequestAction.Answer]), or is it a command that gets no answer at all
 * ([RequestAction.Ignore])?
 *
 * **No protocol decision is made here.** The three NTL operations (a read of the nonce
 * characteristic, a write of the nonce characteristic, a write of the data characteristic) are
 * handed to the core as events — the state, the MTU, the value and the length are the core's
 * rules (REQ-S-1, REQ-M-21, REQ-M-22). What is left is the part of the table REQ-G-12
 * that names no NTL operation and no event of `WiredEvent`: the requests on the other attributes
 * (`0x02` Read Not Permitted, `0x03` Write Not Permitted), the prepared and long requests
 * (`0x06`, `0x0B`) and the ATT command, which is never answered (ATT §3.4.1.1).
 */

/** The kind of ATT request, as the Android `BluetoothGattServerCallback` reports it. */
enum class AttRequestKind {
    /** `ATT_READ_REQ` on a characteristic. */
    READ,

    /** `ATT_READ_BLOB_REQ`: a read with a non-zero offset (GATT §4.8.3). */
    READ_BLOB,

    /** `ATT_WRITE_REQ` on a characteristic (`responseNeeded`). */
    WRITE,

    /** `ATT_WRITE_CMD`: a write without a response (REQ-G-12, REQ-M-22). */
    WRITE_COMMAND,

    /** `ATT_PREPARE_WRITE_REQ`: a prepared write (`preparedWrite`). */
    PREPARE_WRITE,

    /** `ATT_EXECUTE_WRITE_REQ`. */
    EXECUTE_WRITE,

    /** `ATT_READ_REQ` on the CCC descriptor. */
    DESCRIPTOR_READ,

    /** `ATT_WRITE_REQ` on the CCC descriptor. */
    DESCRIPTOR_WRITE,
}

/** The attributes of the NTL service (REQ-G-1) and the CCC descriptor of the ack characteristic (REQ-G-4). */
enum class NtlAttribute {
    /** The nonce characteristic, `0xF1`: read, write (REQ-G-1). */
    NONCE,

    /** The data characteristic, `0xF2`: write with response. */
    DATA,

    /** The ack characteristic, `0xF3`: notify (and the CCC descriptor). */
    ACK,

    /** The Client Characteristic Configuration descriptor of the ack characteristic (REQ-G-4). */
    CCC,
}

/**
 * One request that reached the wired device, copied out of the Android callback (`device`, the
 * `requestId`, the values) so that the serial handler thread can work on it.
 *
 * @property id the platform's request id: opaque to the adapter, handed back in
 *     [GattServerPort.respond]
 * @property address the client's link-layer address (the key of the session record, REQ-S-2)
 * @property kind the kind of request
 * @property attribute the attribute it names, or null when it is not an attribute of the service
 * @property offset the offset field of the request (0 for a read or a write request; non-zero for
 *     a prepared write or a long read)
 * @property value the value written (empty for a read request)
 */
class GattRequest(
    val id: Int,
    val address: String,
    val kind: AttRequestKind,
    val attribute: NtlAttribute?,
    val offset: Int,
    val value: ByteArray,
) {
    override fun equals(other: Any?): Boolean =
        other is GattRequest &&
            id == other.id &&
            address == other.address &&
            kind == other.kind &&
            attribute == other.attribute &&
            offset == other.offset &&
            value.contentEquals(other.value)

    override fun hashCode(): Int {
        var result = id.hashCode()
        result = 31 * result + address.hashCode()
        result = 31 * result + kind.hashCode()
        result = 31 * result + (attribute?.hashCode() ?: 0)
        result = 31 * result + offset
        result = 31 * result + value.contentHashCode()
        return result
    }

    override fun toString(): String = "GattRequest(id=$id, kind=$kind, attribute=$attribute, offset=$offset, octets=${value.size})"
}

/** What the adapter does with one request (REQ-G-11, REQ-G-12). */
sealed interface RequestAction {
    /**
     * Feed [event] to the protocol core; the commands the core returns answer the request
     * (`AttWriteResponse`, `AttErrorResponse`, `SendNonce`, `SendInfoResponse`).
     */
    data class Feed(
        val event: WiredEvent,
    ) : RequestAction

    /**
     * Answer the request with [status] and no value.
     *
     * @property status the ATT error code (or 0x00 for the CCC write)
     * @property enableCcc the new state of the CCC when this is a CCC write, otherwise null
     */
    data class Answer(
        val status: Int,
        val enableCcc: Boolean? = null,
    ) : RequestAction

    /** An ATT command: no response by definition and no state change (REQ-G-12, REQ-M-22). */
    data object Ignore : RequestAction
}

/** The ATT error codes of REQ-G-12 (Core v5.4 Vol 3 Part F §3.4.1.1). */
object AttError {
    /** `0x00`: success. */
    const val SUCCESS: Int = 0x00

    /** `0x01`: Invalid Handle. */
    const val INVALID_HANDLE: Int = 0x01

    /** `0x02`: Read Not Permitted. */
    const val READ_NOT_PERMITTED: Int = 0x02

    /** `0x03`: Write Not Permitted. */
    const val WRITE_NOT_PERMITTED: Int = 0x03

    /** `0x06`: Request Not Supported. */
    const val REQUEST_NOT_SUPPORTED: Int = 0x06

    /** `0x0B`: Attribute Not Long. */
    const val ATTRIBUTE_NOT_LONG: Int = 0x0B

    /** `0x0D`: Invalid Attribute Value Length. */
    const val INVALID_ATTRIBUTE_VALUE_LENGTH: Int = 0x0D

    /** `0x80`: Application Error (REQ-G-14). */
    const val APPLICATION_ERROR: Int = 0x80
}

/**
 * REQ-G-12 read as a function of the request: the rows of the table that the adapter answers
 * itself, and the three rows that are NTL operations and go to the core as events.
 *
 * The last row of the table — "any request while the MTU is < 67 other than the MTU exchange:
 * `ATT_ERROR_RSP` `0x80`" — is applied here to every request but the ATT command: the MTU is the
 * value the core records for the connection (`WiredSession.record`), and a conforming
 * client never reaches this branch because it negotiates the MTU before any other request
 * (REQ-G-8); for the three NTL operations the core applies the same rule itself (REQ-G-14).
 * The session state of an NTL operation is the core's check and is not looked at here.
 */
object GattRules {
    /** The default ATT MTU before the exchange (Core v5.4 Vol 3 Part F §3.2.9). */
    const val DEFAULT_MTU: Int = 23

    /** The MTU the piece-length test uses; the adapter sets it from the connection (REQ-G-8). */
    var maxPieceMtu: Int = DEFAULT_MTU

    /**
     * The action for [request].
     *
     * @param request the request that reached the wired device
     * @param mtu the ATT MTU the core records for the connection
     * @param state the state of the exchange record, or null when there is none
     * @param messageNumber the message number the ACK of the exchange carried
     * @return what the adapter does with it
     */
    fun classify(
        request: GattRequest,
        mtu: Int = DEFAULT_MTU,
        state: WiredState? = null,
        messageNumber: Int = 0,
    ): RequestAction =
        when {
            // REQ-G-12 / REQ-M-22: a command is never answered and changes nothing.
            request.kind == AttRequestKind.WRITE_COMMAND -> RequestAction.Ignore
            // REQ-G-12 last row, REQ-G-14: a request while the MTU is below 67 is 0x80.
            mtu < MIN_MTU -> RequestAction.Answer(AttError.APPLICATION_ERROR)
            else -> {
                maxPieceMtu = mtu
                byRequest(request, state, messageNumber)
            }
        }

    private fun byRequest(
        request: GattRequest,
        state: WiredState?,
        messageNumber: Int,
    ): RequestAction =
        when (request.kind) {
            AttRequestKind.WRITE_COMMAND -> RequestAction.Ignore
            // REQ-G-12 row `ATT_READ_BLOB_REQ` any: 0x0B Attribute Not Long (GATT §4.8.3 not used).
            AttRequestKind.READ_BLOB -> RequestAction.Answer(AttError.ATTRIBUTE_NOT_LONG)
            // REQ-G-12 row `ATT_PREPARE_WRITE_REQ` any: 0x06 Request Not Supported.
            AttRequestKind.PREPARE_WRITE -> RequestAction.Answer(AttError.REQUEST_NOT_SUPPORTED)
            AttRequestKind.EXECUTE_WRITE -> RequestAction.Answer(AttError.REQUEST_NOT_SUPPORTED)
            AttRequestKind.READ -> read(request)
            AttRequestKind.WRITE -> write(request, state, messageNumber)
            AttRequestKind.DESCRIPTOR_READ -> read(request)
            AttRequestKind.DESCRIPTOR_WRITE -> writeCcc(request)
        }

    private fun read(request: GattRequest): RequestAction =
        when (request.attribute) {
            NtlAttribute.NONCE -> RequestAction.Feed(WiredEvent.Requested(request.address))
            // REQ-G-12: a read of the data or the ack characteristic, or of the write-only CCC.
            NtlAttribute.DATA, NtlAttribute.ACK, NtlAttribute.CCC -> RequestAction.Answer(AttError.READ_NOT_PERMITTED)
            null -> RequestAction.Answer(AttError.INVALID_HANDLE)
        }

    private fun write(
        request: GattRequest,
        state: WiredState?,
        messageNumber: Int,
    ): RequestAction =
        when (request.attribute) {
            // REQ-G-3, REQ-G-12: the nonce / fetch characteristic is read-only; a write is 0x03.
            NtlAttribute.NONCE -> RequestAction.Answer(AttError.WRITE_NOT_PERMITTED)
            // REQ-B-3, REQ-G-22: every write of the data characteristic is one piece of the data
            // message (1 to maxPiece(MTU) octets); the core concatenates them.
            NtlAttribute.DATA -> {
                if (request.value.isEmpty() || request.value.size > Constants.maxPiece(maxPieceMtu)) {
                    RequestAction.Answer(AttError.INVALID_ATTRIBUTE_VALUE_LENGTH)
                } else {
                    RequestAction.Feed(WiredEvent.MessageReceived(request.address, MessageKind.DATA, request.value))
                }
            }
            // REQ-M-59, REQ-M-65: the battery's two writes of the ack characteristic — the last
            // ACK (16 octets, DEF-M-9) and the ACK without a download (28 octets, DEF-M-10); the
            // 18-octet ACK and the 1-octet refusal byte travel the other way, as notifications.
            // gatt.md §5.4: 28 octets in ACK_SENT after a number of 1 to 65 534 is answered
            // success and goes to the check of REQ-M-66; 16 or 28 octets in any other state is
            // 0x80; any other length is 0x0D.
            NtlAttribute.ACK ->
                when (request.value.size) {
                    HeldAck.LENGTH ->
                        if (state == WiredState.ACK_SENT && messageNumber in 1..Constants.MAX_APP_MESSAGE_NUMBER) {
                            RequestAction.Feed(WiredEvent.MessageReceived(request.address, MessageKind.ACK8, request.value))
                        } else {
                            RequestAction.Answer(AttError.APPLICATION_ERROR)
                        }
                    16 -> RequestAction.Feed(WiredEvent.MessageReceived(request.address, MessageKind.ACK8, request.value))
                    else -> RequestAction.Answer(AttError.INVALID_ATTRIBUTE_VALUE_LENGTH)
                }
            // The CCC descriptor is written through onDescriptorWriteRequest, not as a write request.
            NtlAttribute.CCC, null -> RequestAction.Answer(AttError.INVALID_HANDLE)
        }

    private fun writeCcc(request: GattRequest): RequestAction {
        if (request.attribute != NtlAttribute.CCC) {
            return RequestAction.Answer(AttError.INVALID_HANDLE)
        }
        // REQ-G-4: the CCC value is two octets; 0x0001 enables notifications, 0x0000 disables them.
        if (request.value.contentEquals(UuidMapping.CCC_NOTIFY)) {
            return RequestAction.Answer(AttError.SUCCESS, enableCcc = true)
        }
        if (request.value.contentEquals(UuidMapping.CCC_NONE)) {
            return RequestAction.Answer(AttError.SUCCESS, enableCcc = false)
        }
        // REQ-G-12 row `any other value or length` of a write: 0x0D.
        return RequestAction.Answer(AttError.INVALID_ATTRIBUTE_VALUE_LENGTH)
    }

    /** REQ-K-1, REQ-M-28: the minimum ATT MTU, `Constants.MIN_MTU` = 67. */
    const val MIN_MTU: Int = Constants.MIN_MTU
}
