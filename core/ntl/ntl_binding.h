/*
 * NTL protocol core — the binding contract (spec 1.0.0, protocol.md §1.7,
 * DEF-15, REQ-BC-2 … REQ-BC-10).
 *
 * A *binding* is one radio together with the rules that carry the eight
 * messages of DEF-7 over it. The core names no radio: what it needs from the
 * binding is the structure below (the largest piece, REQ-BC-6, and whether the
 * read is pulled, REQ-BC-10), the message kinds of REQ-BC-2 and the refusal
 * kinds of REQ-BC-7. The bindings of this specification are the BLE binding
 * (gatt.md §5, ntl_ble.h) and the IEEE 802.15.4 binding (ieee802154.md §9,
 * ntl_frame154.h).
 *
 * Pure C: no platform type, no radio API.
 */
#ifndef NTL_BINDING_H
#define NTL_BINDING_H

#include <stdbool.h>
#include <stdint.h>

/* REQ-BC-2 item 3: the kind of a message of DEF-7. The wired device receives
 * READ and DATA (pieces); the battery device receives NONCE_MESSAGE, ACK,
 * FETCHED_DATA (pieces) and ACK8. ACK8 carries the two messages the battery
 * device sends on the ack path, told apart by their length (REQ-M-66): the
 * 16-octet last ACK (DEF-M-9) and the 28-octet ACK without a download
 * (DEF-M-10). REFUSAL is the 1-octet refusal byte (§3.8);
 * READ is the 802.15.4 request (one octet) and the battery's read on a pushed
 * binding. MessageReceived, Requested, MessageDelivered and DeliveryFailed
 * name one of them. */
typedef enum {
	NTL_KIND_READ = 0,
	NTL_KIND_NONCE_MESSAGE,
	NTL_KIND_DATA,
	NTL_KIND_ACK,
	NTL_KIND_FETCHED_DATA,
	NTL_KIND_ACK8,
	NTL_KIND_REFUSAL,
} ntl_kind_t;

/* REQ-BC-7: the refusals of the wired device's state machine. Refuse(NOT_NOW)
 * is carried out by the binding: BLE answers an ATT error response 0x80
 * (gatt.md §5.5), 802.15.4 sends nothing (ieee802154.md §9.6). */
typedef enum {
	NTL_REFUSE_NOT_NOW = 0,
} ntl_refuse_t;

/* REQ-BC-6, REQ-BC-10: the largest piece of the binding (`MAX_PIECE`, octets
 * of a message in one piece) and whether the read travels as a request to a
 * pulled binding. `pulled`: the answers to a read of the battery are the
 * messages of the wired device (BLE: a read of the characteristic, a
 * Requested(kind) event; one piece of the fetched data per read). Not pulled:
 * the read is the one-octet request message (802.15.4, REQ-I-13) and the wired
 * device sends all the pieces of the fetched data back to back. */
struct ntl_binding {
	uint16_t max_piece;
	bool pulled;
};

#endif /* NTL_BINDING_H */
