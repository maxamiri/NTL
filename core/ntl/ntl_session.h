/*
 * NTL protocol core — the two state machines (spec 1.0.0, state.md §6,
 * DEF-S-1, DEF-S-2, REQ-S-1 … REQ-S-12; doc/implementing.md §2).
 *
 * Pure C: no Zephyr type, no radio API, no I/O, no radio word. The core
 * names no radio (protocol.md §1.7, DEF-15): a machine is driven by the
 * binding-neutral events of REQ-BC-2 and returns the list of commands the
 * platform adapter has to carry out. The store (ntl_store.h) is the one
 * synchronous interface: a committed change has returned before the device
 * goes on (REQ-R-18).
 *
 * 1.0.0 adds the messages in pieces (DEF-M-4, DEF-M-8, REQ-B-3), the fetch
 * (messages 6, 7, 8) and the refusal byte (§3.8), and the signed registry
 * changes (§4.6): the wired device has the states RECEIVING and FETCHING, the
 * battery device READ_FETCH. Nothing of an exchange is stored: no time, no counter, no nonce.
 */
#ifndef NTL_SESSION_H
#define NTL_SESSION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ntl_accept.h"
#include "ntl_binding.h"
#include "ntl_registry.h"
#include "ntl_store.h"
#include "ntl_types.h"

/* ---- REQ-A-21: the parameters the application supplies ------------------ */
/* The two time limits of the wired device have a default (REQ-S-3); they are
 * 0 in the configuration when the application supplies no value. Every other
 * parameter has no default. */
#define NTL_SETUP_TIMEOUT_DEFAULT_MS 30000u
#define NTL_IDLE_TIMEOUT_DEFAULT_MS  10000u

struct ntl_wired_config {
	uint32_t broadcast_period_ms;               /* REQ-K-2 */
	uint32_t broadcast_restart_after_exchange_ms; /* REQ-B-8, REQ-K-2 */
	uint32_t setup_timeout_ms;                  /* 0 = 30000 (REQ-S-3) */
	uint32_t idle_timeout_ms;                   /* 0 = 10000 (REQ-S-3) */
};

struct ntl_battery_config {
	uint32_t scan_window_ms;
	uint32_t scan_period_ms;
	uint32_t read_timeout_ms;
	uint32_t write_timeout_ms;
	uint32_t ack_timeout_ms;
	uint32_t cooldown_ms;
	uint32_t retry_max;
	const uint32_t *backoff_ms; /* retry_max values */
	uint32_t not_ready_max;     /* REQ-M-56 */
	uint32_t not_ready_wait_ms;
};

/* REQ-C-12, ntl_types.h: the platform's cryptographic random generator.
 * `ntl_random(out, len)` is the function the core calls; the tests define it.
 * A configuration may not inject one: the spec names ntl_random only. */

/* The key provider of the adapter: K_BW and K_WB of the pair with the peer
 * `peer_id`, a registry entry of the role `role_required` (REQ-C-3, REQ-C-8):
 * ECDH with the device's own private key, HKDF-SHA-256 with the two info
 * strings "NTL-v1 B-to-W" and "NTL-v1 W-to-B". The core never sees the private
 * key. Returns NTL_OK or NTL_ERR_NOT_FOUND / another negative code. */
typedef int (*ntl_key_provider_t)(void *ctx, uint32_t peer_id,
				  uint8_t role_required, uint8_t k_bw[16],
				  uint8_t k_wb[16]);

/* doc/implementing.md §2.1b (implementation note): a failed broadcast start is
 * retried after 1000, 2000, 4000 ms, then every 8000 ms. */
uint32_t ntl_broadcast_retry_ms(uint32_t attempt);

/* REQ-BC-9: the peer identity, opaque to the core, at most 8 octets. */
#define NTL_PEER_LEN 8u

/* The number of battery devices the wired device holds an offer for
 * (REQ-A-23: one offer per battery device at a time). A build option. */
#ifndef NTL_WIRED_OFFERS
#define NTL_WIRED_OFFERS 4
#endif

/* The callbacks of the two roles (api.md §7.2, §7.4). */
typedef void (*ntl_data_handler_t)(void *ctx, uint32_t sender_id,
				   const uint8_t *payload, size_t len,
				   uint16_t registry_version);
typedef void (*ntl_delivery_handler_t)(void *ctx, uint32_t battery_id,
				       uint16_t message_number, bool delivered);
typedef void (*ntl_fetch_handler_t)(void *ctx, uint32_t outcome,
				    uint16_t message_number,
				    const uint8_t *payload, size_t len);
/* REQ-A-25: asked with the message number of the ACK, before the read is sent;
 * false = do not fetch it: the battery device has the payload already and says
 * so (REQ-M-65, the ACK without a download of DEF-M-10). */
typedef bool (*ntl_fetch_decision_t)(void *ctx, uint16_t message_number);
typedef void (*ntl_broadcast_handler_t)(void *ctx, uint32_t time,
					int32_t latitude_e4,
					int32_t longitude_e4);

/* ======================================================================== */
/* The wired device, DEF-S-1, REQ-S-1 … REQ-S-3                              */
/* ======================================================================== */

typedef enum {
	NTL_WIRED_BROADCASTING = 0, /* DEF-S-1: the eight names are normative */
	NTL_WIRED_EXCHANGE_OPEN,
	NTL_WIRED_NONCE_ISSUED,
	NTL_WIRED_RECEIVING,
	NTL_WIRED_VALIDATED,
	NTL_WIRED_ACK_SENT,
	NTL_WIRED_FETCHING,
	NTL_WIRED_REJECTED,
} ntl_wired_state_t;

typedef enum {
	NTL_WTIMER_SETUP = 0, /* REQ-S-3: ExchangeOpened -> the first NTL operation */
	NTL_WTIMER_IDLE,      /* REQ-S-3: from the first NTL operation on */
} ntl_wired_timer_t;

/* REQ-BC-2: the commands the wired device's machine asks the binding (or the
 * adapter) to carry out. */
typedef enum {
	NTL_WCMD_STOP_BROADCAST = 0,  /* stop broadcasting (REQ-S-1 BROADCASTING) */
	NTL_WCMD_RESTART_BROADCAST_IN, /* arg: delay ms before the first broadcast */
	NTL_WCMD_SEND_MESSAGE,        /* kind, data, len: one message or piece */
	NTL_WCMD_REFUSE,              /* code: ntl_refuse_t (REQ-BC-7) */
	NTL_WCMD_START_TIMER,         /* code: ntl_wired_timer_t, arg: ms */
	NTL_WCMD_CANCEL_TIMER,        /* code: ntl_wired_timer_t */
	NTL_WCMD_CLOSE_EXCHANGE,      /* peer: CloseExchange(peer) */
	NTL_WCMD_DELIVER_DATA,        /* REQ-A-12: sender_id, registry_version, payload */
	NTL_WCMD_DELIVERY,            /* REQ-A-27: battery_id, message_number, delivered */
} ntl_wcmd_type_t;

typedef struct {
	ntl_wcmd_type_t type;
	uint8_t kind;        /* NTL_WCMD_SEND_MESSAGE: ntl_kind_t */
	uint32_t code;       /* NTL_WCMD_REFUSE: ntl_refuse_t; timer of the timers */
	uint64_t arg;        /* delay ms (RESTART_BROADCAST_IN, START_TIMER) */
	uint32_t battery_id; /* NTL_WCMD_DELIVERY */
	uint32_t sender_id;  /* NTL_WCMD_DELIVER_DATA */
	uint16_t registry_version; /* NTL_WCMD_DELIVER_DATA */
	uint16_t message_number;   /* NTL_WCMD_DELIVERY */
	bool delivered;            /* NTL_WCMD_DELIVERY */
	uint8_t peer[NTL_PEER_LEN];
	uint8_t peer_len;
	const uint8_t *data;
	size_t len;
} ntl_wcommand_t;

#define NTL_WCMD_MAX 8

typedef struct {
	ntl_wcommand_t cmd[NTL_WCMD_MAX];
	size_t count;
} ntl_wcommands_t;

/* REQ-BC-2: the events a binding reports to the wired device's machine. */
typedef enum {
	NTL_WEV_BROADCAST_STARTED = 0, /* the broadcast start succeeded */
	NTL_WEV_BROADCAST_FAILED,      /* the broadcast start failed */
	NTL_WEV_EXCHANGE_OPENED,       /* peer: ExchangeOpened(peer) */
	NTL_WEV_EXCHANGE_CLOSED,       /* peer: ExchangeClosed(peer) */
	NTL_WEV_MESSAGE_RECEIVED,      /* peer, kind, data, len: MessageReceived */
	NTL_WEV_REQUESTED,             /* kind: Requested(kind), pulled binding only */
	NTL_WEV_MESSAGE_DELIVERED,     /* kind: MessageDelivered(kind) */
	NTL_WEV_DELIVERY_FAILED,       /* kind, issued: DeliveryFailed(kind, issued) */
	NTL_WEV_TIMER_FIRED,           /* timer: ntl_wired_timer_t */
	NTL_WEV_RADIO_UNAVAILABLE,     /* RadioUnavailable */
} ntl_wevent_type_t;

typedef struct {
	ntl_wevent_type_t type;
	const uint8_t *peer;
	uint8_t peer_len;
	uint8_t kind;   /* ntl_kind_t */
	uint8_t timer;  /* ntl_wired_timer_t */
	bool issued;
	const uint8_t *data;
	size_t len;
} ntl_wevent_t;

typedef struct {
	uint32_t own_id;
	/* The registry: a mutable buffer the session holds the provisioned file
	 * in (read through the store at init: REQ-A-1). Its capacity must
	 * have room for the entries a signed change adds (DEF-R-5: a change
	 * holds one or more entries). */
	uint8_t *registry_buf;
	size_t registry_cap;
	ntl_key_provider_t keys;
	void *key_ctx;
	const ntl_store_t *store; /* registry commit, kept changes, platform key */
	/* The wired device's clock (REQ-A-1, DEF-4): the time of the broadcast
	 * record at the moment the broadcast message is built. Required. */
	uint32_t (*time_now)(void *ctx);
	void *time_ctx;
	struct ntl_wired_config params; /* REQ-A-21 */
	struct ntl_binding binding;     /* REQ-BC-6, REQ-BC-10 */
	ntl_data_handler_t on_data;     /* REQ-A-12, or a DELIVER_DATA command */
	void *data_ctx;
	ntl_delivery_handler_t on_delivery; /* REQ-A-27, or a DELIVERY command */
	void *delivery_ctx;
} ntl_wired_config_t;

/* An offer of the application: one payload with its message number for one
 * battery device (REQ-A-23). The payload pointer is the application's and must
 * stay valid until the offer is withdrawn or replaced. */
typedef struct {
	bool used;
	uint32_t battery_id;
	uint16_t message_number;
	const uint8_t *payload;
	size_t len;
} ntl_offer_t;

typedef struct {
	ntl_wired_config_t cfg;

	ntl_registry_holder_t reg; /* the registry file in cfg.registry_buf */
	uint8_t platform_key[NTL_REGISTRY_KEY_LEN];
	bool has_platform_key;

	/* the exchange record of REQ-S-2 (MAX_SESSIONS = 1) */
	bool active;
	uint8_t peer[NTL_PEER_LEN];
	uint8_t peer_len;
	ntl_wired_state_t state;
	bool setup_running;
	bool has_w;
	uint8_t w[NTL_CHALLENGE_LEN]; /* the outstanding (or used) challenge */
	bool nonce_issued;

	/* the accepted data message of the exchange */
	bool has_battery;
	uint32_t battery_id;
	uint16_t registry_version; /* the battery device's, from the data message */
	uint8_t b[NTL_NONCE_LEN];  /* the B of the data message */
	uint8_t payload_hash[NTL_SHA256_LEN]; /* SHA-256 of the pushed payload */

	/* the ACK and the fetched-data message */
	uint16_t ack_number;   /* the message number of the ACK */
	bool fetch_pending;    /* the ACK carried a number other than 0 */
	bool fetch_built;      /* the fetched-data message is in buf */
	uint16_t fetch_number; /* message number of the fetched data */
	uint16_t fetch_n;      /* fetched payload length (0 = not ready) */
	uint8_t fetch_hash[NTL_SHA256_LEN]; /* SHA-256 of the fetched payload */
	uint8_t fetch_nonce[NTL_NONCE_LEN]; /* N of the fetched message */
	size_t fetch_len;      /* octets of the fetched-data message */
	size_t fetch_sent;     /* octets of it sent so far */

	/* the buffer of one message in pieces (REQ-S-2): the data message being
	 * received, then the fetched-data message the push and the fetch follow
	 * each other */
	size_t buf_len;
	uint8_t buf[NTL_DATA_OVERHEAD + NTL_MAX_PAYLOAD];

	uint8_t send_buf[NTL_NONCE_MESSAGE_LEN]; /* the nonce message, ACK or refusal to send */

	ntl_offer_t offers[NTL_WIRED_OFFERS];

	/* REQ-A-20: the position last supplied; no broadcast before it */
	bool has_position;
	int32_t latitude_e4;
	int32_t longitude_e4;

	uint32_t broadcast_failures;
	uint32_t late_confirms; /* REQ-S-11: confirmations older than the state */

	ntl_wcommands_t out;
} ntl_wired_t;

/* Reads the registry through the store (cfg->registry_buf) and enters
 * BROADCASTING. A start without a registry or a usable buffer leaves the
 * registry empty: no exchange can be opened (REQ-R-1). */
void ntl_wired_init(ntl_wired_t *w, const ntl_wired_config_t *cfg);
/* Feeds one event; returns the commands in order. The returned list stays
 * valid until the next call. */
const ntl_wcommands_t *ntl_wired_handle(ntl_wired_t *w, const ntl_wevent_t *ev);
/* The state of DEF-S-1 (BROADCASTING when there is no exchange). */
ntl_wired_state_t ntl_wired_state(const ntl_wired_t *w);
/* REQ-A-20: supply the position the next broadcast carries, in the E4
 * encoding of DEF-5. Returns true when taken, false (no effect, the previous
 * position stays) when a value is outside the ranges of DEF-5. */
bool ntl_wired_set_position(ntl_wired_t *w, int32_t latitude_e4,
			    int32_t longitude_e4);
/* True (and the values) once the application has supplied a position;
 * false before the first value (REQ-M-6: no broadcast). */
bool ntl_wired_get_position(const ntl_wired_t *w, int32_t *latitude_e4,
			    int32_t *longitude_e4);
/* REQ-K-2, DEF-M-1, REQ-M-1: the 24-octet broadcast payload at this moment: the
 * wired device's own ID, its clock (cfg.time_now), the position last supplied
 * and the code under its own broadcastKey. NTL_ERR_STATE when no position was
 * supplied, when the device has no wired entry with a broadcastKey in its
 * registry, or when an exchange is open (REQ-M-6, REQ-K-2). */
int ntl_wired_broadcast_payload(ntl_wired_t *w,
				uint8_t out[NTL_BROADCAST_PAYLOAD_LEN]);
/* REQ-A-23: offer a payload for one battery device with its message number
 * (1..65 534, 0..65 535 octets). A payload of 0 octets announces the message
 * number while its payload is not ready yet: every read is answered "not
 * ready" (REQ-M-54) and a later offer with the same number supplies the
 * payload, also while an exchange is open. NTL_OK, NTL_ERR_PARAM for a number
 * outside 1..65 534 or a length above NTL_MAX_PAYLOAD, NTL_ERR_NO_SPACE when
 * all NTL_WIRED_OFFERS slots are taken by other battery devices. A second
 * offer for the same battery device replaces the first. */
int ntl_wired_offer(ntl_wired_t *w, uint32_t battery_id,
		    uint16_t message_number, const uint8_t *payload, size_t len);
/* REQ-A-23: withdraw the offer of a battery device (no effect if none). */
void ntl_wired_withdraw_offer(ntl_wired_t *w, uint32_t battery_id);
/* REQ-A-24, REQ-R-17, REQ-R-19: the platform gives the wired device a list of
 * signed changes. Each is verified with the platform's public key, applied to
 * the registry and committed with its version (REQ-R-18) and kept (REQ-R-19);
 * the device stops at the first change that fails. Returns NTL_OUTCOME_OK or
 * the outcome of the first change that failed (BAD_TAG: signature or
 * versions; BAD_STATE: the operation or the store). */
int ntl_wired_give_registry_changes(ntl_wired_t *w,
				    const uint8_t *signed_changes, size_t len);
/* The version of the registry the device holds (DEF-R-3). */
uint16_t ntl_wired_registry_version(const ntl_wired_t *w);

/* ======================================================================== */
/* The battery device, DEF-S-2, REQ-S-4 … REQ-S-10                           */
/* ======================================================================== */

typedef enum {
	NTL_BATTERY_LISTENING = 0, /* DEF-S-2: the nine names are normative */
	NTL_BATTERY_CANDIDATE,
	NTL_BATTERY_READ_NONCE,
	NTL_BATTERY_SENDING,
	NTL_BATTERY_WAIT_ACK,
	NTL_BATTERY_READ_FETCH,
	NTL_BATTERY_DONE,
	NTL_BATTERY_END_EXCHANGE,
	NTL_BATTERY_COOLDOWN,
} ntl_battery_state_t;

typedef enum {
	NTL_BTIMER_READ = 0, /* READ_NONCE and READ_FETCH (REQ-S-9) */
	NTL_BTIMER_WRITE,    /* SENDING */
	NTL_BTIMER_ACK,      /* WAIT_ACK */
	NTL_BTIMER_COOLDOWN, /* COOLDOWN */
	NTL_BTIMER_COUNT,
} ntl_battery_timer_t;

/* REQ-BC-2: the commands the battery device's machine asks the binding to
 * carry out. */
typedef enum {
	NTL_BCMD_OPEN_EXCHANGE = 0, /* OpenExchange(peer): addr, device_id */
	NTL_BCMD_CLOSE_EXCHANGE,    /* CloseExchange(peer) */
	NTL_BCMD_SEND_MESSAGE,      /* kind, data, len: one message or piece */
	NTL_BCMD_REQUEST,           /* kind: Requested(kind), pulled binding: the read */
	NTL_BCMD_START_TIMER,       /* code: timer, arg: ms */
	NTL_BCMD_CANCEL_TIMER,      /* code: timer */
	NTL_BCMD_REPORT_OUTCOME,    /* outcome: REQ-S-10 (once per submit) */
} ntl_bcmd_type_t;

typedef struct {
	ntl_bcmd_type_t type;
	uint8_t kind;  /* ntl_kind_t: SEND_MESSAGE, REQUEST */
	uint8_t code;  /* timer of START_TIMER / CANCEL_TIMER (ntl_battery_timer_t) */
	uint64_t arg;  /* duration ms, or the outcome of REPORT_OUTCOME */
	uint32_t device_id; /* NTL_BCMD_OPEN_EXCHANGE: the wired device ID */
	uint8_t peer[NTL_PEER_LEN];
	uint8_t peer_len;
	const uint8_t *data;
	size_t len;
} ntl_bcommand_t;

#define NTL_BCMD_MAX 8

typedef struct {
	ntl_bcommand_t cmd[NTL_BCMD_MAX];
	size_t count;
} ntl_bcommands_t;

/* REQ-BC-2: the events a binding reports to the battery device's machine. */
typedef enum {
	NTL_BEV_BROADCAST = 0,        /* data, len: the 24-octet payload; addr, rssi */
	NTL_BEV_EXCHANGE_OPENED,      /* ExchangeOpened(peer): addr */
	NTL_BEV_EXCHANGE_CLOSED,      /* ExchangeClosed(peer) */
	NTL_BEV_MESSAGE_RECEIVED,     /* kind, data, len: MessageReceived */
	NTL_BEV_MESSAGE_DELIVERED,    /* kind: MessageDelivered(kind) */
	NTL_BEV_DELIVERY_FAILED,      /* kind, issued: DeliveryFailed(kind, issued) */
	NTL_BEV_REFUSED,              /* kind: a read was refused (REQ-BC-7) */
	NTL_BEV_EXCHANGE_FAILED,      /* outcome: a binding-level timeout/failure */
	NTL_BEV_TIMER_FIRED,          /* timer */
	NTL_BEV_CANCEL,               /* REQ-A-6: the caller cancelled */
	NTL_BEV_RADIO_UNAVAILABLE,    /* RadioUnavailable (REQ-S-4 any state) */
} ntl_bevent_type_t;

typedef struct {
	ntl_bevent_type_t type;
	uint8_t kind;
	bool issued;
	uint32_t outcome; /* NTL_BEV_EXCHANGE_FAILED */
	uint8_t timer;
	const uint8_t *data;
	size_t len;
	uint8_t addr[NTL_PEER_LEN];
	uint8_t addr_len;
	int8_t rssi;
} ntl_bevent_t;

typedef struct {
	uint32_t own_id;
	uint8_t *registry_buf; /* as the wired device's */
	size_t registry_cap;
	ntl_key_provider_t keys;
	void *key_ctx;
	const ntl_store_t *store;
	/* The platform's public key (REQ-R-14), 33-octet compressed point; when
	 * NULL the session reads it through the store at init. */
	const uint8_t *platform_key;
	struct ntl_battery_config params; /* REQ-A-21 */
	struct ntl_binding binding;       /* REQ-BC-6, REQ-BC-10 */
	/* REQ-A-25: asked with the message number of an accepted ACK of 1 to
	 * 65 534, before the read is sent; false = do not fetch it — the
	 * payload was received already, and the battery device sends the ACK
	 * without a download (REQ-M-65). NULL: every number is wanted. The
	 * number 65 535 is always fetched and the application is not asked. */
	ntl_fetch_decision_t on_fetch_decision;
	void *decision_ctx;
	ntl_fetch_handler_t on_fetch;     /* REQ-A-26 */
	void *fetch_ctx;
	ntl_broadcast_handler_t on_broadcast; /* REQ-A-22 */
	void *broadcast_ctx;
} ntl_battery_config_t;

typedef struct {
	ntl_battery_config_t cfg;

	ntl_registry_holder_t reg;
	uint8_t platform_key[NTL_REGISTRY_KEY_LEN];
	bool has_platform_key;

	ntl_battery_state_t state;
	bool pending; /* a submission is pending (REQ-A-2) */
	size_t payload_len;

	/* the candidate of the exchange (REQ-S-4 LISTENING) */
	uint32_t wired_id;
	uint8_t peer[NTL_PEER_LEN];
	uint8_t peer_len;
	bool has_peer;
	uint32_t cand_time;
	int32_t cand_latitude_e4;
	int32_t cand_longitude_e4;

	uint8_t w[NTL_CHALLENGE_LEN];        /* the W of the exchange */
	uint8_t b[NTL_NONCE_LEN];            /* the B of the data message */
	uint8_t payload_hash[NTL_SHA256_LEN]; /* SHA-256 of the submitted payload */
	size_t data_len;   /* octets of the data message (36 + n) */
	size_t data_sent;  /* octets of it handed to the binding as pieces */
	bool data_issued;  /* some octet of a data message was issued (REQ-S-6) */

	/* the ACK and the fetch */
	uint16_t ack_number;
	uint16_t fetch_number;
	uint16_t fetch_n;    /* the length n of the fetched payload */
	size_t fetch_recv;   /* octets of the fetched message received */
	size_t fetch_total;  /* 30 + n once n is known */
	bool fetch_has_len;
	uint8_t fetch_nonce[NTL_NONCE_LEN];
	uint8_t ack8[NTL_ACK8_LEN];
	uint8_t held[NTL_HELD_LEN]; /* REQ-M-65: the ACK without a download */
	bool waiting_not_ready; /* waiting notReadyWaitMs before the read again */
	uint32_t not_ready_count;

	uint32_t retry_count;
	uint32_t cooldown_delay_ms;
	uint32_t late_confirms;

	/* the buffer of one message (REQ-B-3, doc/implementing.md §2.3): the pending
	 * payload at offset 20 while it is not sent, the data message after
	 * that; then the fetched-data message being received */
	uint8_t buf[NTL_DATA_OVERHEAD + NTL_MAX_PAYLOAD];

	bool has_outcome;
	uint32_t outcome; /* the one outcome of the pending submit (REQ-S-10) */

	ntl_verdict_t last_verdict;
	uint32_t verdicts[4]; /* counts per verdict (REQ-M-8) */
	uint32_t dropped;     /* REQ-S-12: dropped messages, counted */

	ntl_bcommands_t out;
} ntl_battery_t;

/* Reads the registry through the store (cfg->registry_buf) and enters
 * LISTENING. */
void ntl_battery_init(ntl_battery_t *b, const ntl_battery_config_t *cfg);
/* REQ-A-2, REQ-A-5, REQ-A-6: NTL_OK (accepted, pending), NTL_OUTCOME_BAD_STATE
 * (a submission is pending) or NTL_ERR_LENGTH (len above NTL_MAX_PAYLOAD). The
 * payload is copied before the call returns. */
int ntl_battery_submit(ntl_battery_t *b, const uint8_t *payload, size_t len);
/* REQ-A-6: cancels a pending submission; returns the commands. */
const ntl_bcommands_t *ntl_battery_cancel(ntl_battery_t *b);
const ntl_bcommands_t *ntl_battery_handle(ntl_battery_t *b,
					  const ntl_bevent_t *ev);
/* Feeds one broadcast (the 24-octet payload of DEF-M-1) and returns its
 * verdict (REQ-M-7). The commands are those of ntl_battery_handle() of the
 * NTL_BEV_BROADCAST event. */
ntl_verdict_t ntl_battery_on_broadcast(ntl_battery_t *b, const uint8_t *payload,
				       size_t len, const uint8_t *addr,
				       size_t addr_len, int8_t rssi);
/* True exactly once after an outcome was reported; *outcome is the value. */
bool ntl_battery_take_outcome(ntl_battery_t *b, uint32_t *outcome);
ntl_battery_state_t ntl_battery_state(const ntl_battery_t *b);
uint32_t ntl_battery_verdict_count(const ntl_battery_t *b, ntl_verdict_t v);

#endif /* NTL_SESSION_H */
