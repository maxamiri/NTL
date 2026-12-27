/*
 * NTL firmware, ESP32-C6 (ESP-IDF v6.1.1) — the bench commands of the
 * serial console (CONFIG_NTL_BENCH, spec 1.0.0; the list is
 * doc/bench-commands.md, written first and matched by
 * nordic/tests/bench/check_bench_list.py). the counterpart of
 * nordic/src/app_bench.c; printf and fgets(stdin) take the place of printk
 * and console_getline() of the Nordic image.
 *
 * Only the bench images compile this file (CONFIG_NTL_BENCH=y); the plain images
 * have none of these commands. The console is a line of text; every command
 * prints one line "NTL BENCH result cmd=... outcome=..." with the eight fixed
 * words.
 *
 * The module owns the pattern payload (0xA5 ^ (i & 0xFF)), the
 * console thread and the result lines. The role adapters (app_battery.c,
 * app_battery154.c, app_wired.c, app_wired154.c) own the session: they do the
 * core call and report through the app_bench_note_* hooks of app_bench.h.
 */
#include "app_bench.h"

#include <string.h>

#include <stdio.h>

#include "driver/usb_serial_jtag.h"
#include "driver/usb_serial_jtag_vfs.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "app_demo_registry.h"
#include "app_keys.h"
#include "app_time.h"

#include "ntl/ntl_bytes.h"
#include "ntl/ntl_crypto.h"
#include "ntl/ntl_registry.h"

/* payload[i] = 0xA5 ^ (i & 0xFF). */
#define BENCH_PATTERN 0xA5u

#define BENCH_LINE 96u           /* the longest command text */
#define BENCH_CHANGES_MAX 1024u  /* the signed-change list of "changes" (REQ-R-20) */

static uint8_t g_payload[NTL_MAX_PAYLOAD];
static size_t g_payload_len;

/* the counters of the exchange in progress, reset by "push" and "offer" */
static uint32_t g_pieces;      /* pieces of the data message */
static uint32_t g_fetch_pieces;
static uint32_t g_notready;    /* "not ready" answers of the exchange */
static uint32_t g_tries;       /* retries of the submission (REQ-S-6) */
static bool g_has_outcome;
static uint32_t g_outcome;

#if defined(CONFIG_NTL_ROLE_WIRED)
/* wired: the battery device whose offer is withdrawn at the delivery */
static bool g_armed;
static uint32_t g_armed_battery;

static uint8_t g_changes[BENCH_CHANGES_MAX];
static size_t g_changes_len;
static bool g_changes_open;
static bool g_changes_overflow; /* the list was longer than BENCH_CHANGES_MAX */
#endif

static const char *outcome_name(uint32_t o)
{
	switch (o) {
	case NTL_OUTCOME_OK:
		return "OK";
	case NTL_OUTCOME_BAD_TAG:
		return "BAD_TAG";
	case NTL_OUTCOME_UNKNOWN_DEVICE:
		return "UNKNOWN_DEVICE";
	case NTL_OUTCOME_BAD_STATE:
		return "BAD_STATE";
	case NTL_OUTCOME_BAD_NONCE:
		return "BAD_NONCE";
	case NTL_OUTCOME_UNSUPPORTED_VERSION:
		return "UNSUPPORTED_VERSION";
	case NTL_OUTCOME_NOT_READY:
		return "NOT_READY";
	case NTL_OUTCOME_TIMEOUT:
		return "TIMEOUT";
	case NTL_OUTCOME_DISCONNECTED:
		return "DISCONNECTED";
	case NTL_OUTCOME_CANCELLED:
		return "CANCELLED";
	case NTL_OUTCOME_RADIO:
		return "RADIO";
	case NTL_OUTCOME_PROTOCOL:
		return "PROTOCOL";
	default:
		return "ERR";
	}
}

/* The lowest free stack of the calling task, in bytes. */
static uint32_t stack_free(void)
{
	return (uint32_t)uxTaskGetStackHighWaterMark(NULL) * (uint32_t)sizeof(StackType_t);
}

static char *hex_of(char *out, const uint8_t *d, size_t n)
{
	static const char digits[] = "0123456789abcdef";

	for (size_t i = 0; i < n; i++) {
		out[2 * i] = digits[d[i] >> 4];
		out[2 * i + 1] = digits[d[i] & 0x0fu];
	}
	out[2 * n] = '\0';
	return out;
}

/* The eight fixed words, in order; the caller prints the
 * extra words of the command and the line end. */
static void result(const char *cmd, const char *outcome, uint32_t size,
		   int32_t pieces, int32_t msgnum, const char *sha, uint16_t regver,
		   uint32_t ms)
{
	char p[12];
	char m[12];

	/* pieces and msgnum are the word NONE when the command
	 * is not about an exchange / has no message number (passed as < 0 here) */
	if (pieces < 0) {
		strcpy(p, "NONE");
	} else {
		snprintf(p, sizeof(p), "%d", (int)pieces);
	}
	if (msgnum < 0) {
		strcpy(m, "NONE");
	} else {
		snprintf(m, sizeof(m), "%d", (int)msgnum);
	}
	printf("NTL BENCH result cmd=%s outcome=%s size=%u pieces=%s msgnum=%s sha256=%s regver=%u ms=%u stack=%u",
	       cmd, outcome, (unsigned int)size, p, m, sha,
	       (unsigned int)regver, (unsigned int)ms, (unsigned int)stack_free());
}

/* The SHA-256 of the pattern payload of g_payload_len octets, in hex; "-" for
 * a command without a payload. */
static void payload_sha(char out[65], bool has_payload)
{
	uint8_t h[NTL_SHA256_LEN];

	if (!has_payload) {
		strcpy(out, "-");
		return;
	}
	if (ntl_sha256(g_payload, g_payload_len, h) != NTL_OK) {
		strcpy(out, "-");
		return;
	}
	hex_of(out, h, sizeof(h));
}

void app_bench_sha_hex(const uint8_t *p, size_t len, char out[65])
{
	uint8_t h[NTL_SHA256_LEN];

	if (p == NULL || len == 0u || ntl_sha256(p, len, h) != NTL_OK) {
		strcpy(out, "-");
		return;
	}
	hex_of(out, h, sizeof(h));
}

static bool parse_u32(const char *s, uint32_t *v)
{
	uint32_t x = 0;
	size_t n = 0;

	if (s == NULL || s[0] == '\0') {
		return false;
	}
	for (const char *p = s; *p != '\0'; p++) {
		if (*p < '0' || *p > '9') {
			return false;
		}
		x = x * 10u + (uint32_t)(*p - '0');
		if (++n > 10u) {
			return false;
		}
	}
	*v = x;
	return true;
}

#if defined(CONFIG_NTL_ROLE_WIRED)
static bool parse_i32(const char *s, int32_t *v)
{
	int sign = 1;
	uint32_t x = 0;

	if (s != NULL && (s[0] == '-' || s[0] == '+')) {
		sign = s[0] == '-' ? -1 : 1;
		s++;
	}
	if (!parse_u32(s, &x)) {
		return false;
	}
	*v = (int32_t)(sign * (int32_t)x);
	return true;
}

static int hex_nibble(char c)
{
	if (c >= '0' && c <= '9') {
		return c - '0';
	}
	if (c >= 'a' && c <= 'f') {
		return c - 'a' + 10;
	}
	if (c >= 'A' && c <= 'F') {
		return c - 'A' + 10;
	}
	return -1;
}
#endif /* CONFIG_NTL_ROLE_WIRED */

/* the bench's clean start (the counterpart of
 * nordic/src/app_bench.c): the provisioned registry and the provisioned
 * platform key are written into the store again. The running session keeps the
 * registry it started with: reset the board to start from the provisioned
 * registry again. The kept signed changes of a wired device stay in the store
 * (REQ-R-19). regver is the version of the provisioned registry written. */
static void cmd_clean(void)
{
	ntl_registry_t view;
	uint16_t ver = 0;
	int rc;

	rc = app_keys_provision();
	if (app_provisioned_registry_len != 0u &&
	    ntl_registry_decode(app_provisioned_registry,
				app_provisioned_registry_len,
				&view) == NTL_OK) {
		ver = view.version;
	}
	result("clean", rc == NTL_OK ? "OK" : "ERR", 0, -1, -1, "-", ver, 0);
	printf(" rc=%d\n", rc);
}

/* --------------------------------------------------- the app_bench.h hooks -- */

const uint8_t *app_bench_payload(size_t *len)
{
	if (len != NULL) {
		*len = g_payload_len;
	}
	return g_payload;
}

int app_bench_set_len(size_t n)
{
	if (n > NTL_MAX_PAYLOAD) {
		return NTL_ERR_PARAM;
	}
	g_payload_len = n;
	for (size_t i = 0; i < n; i++) {
		g_payload[i] = (uint8_t)(BENCH_PATTERN ^ (uint8_t)(i & 0xFFu));
	}
	return NTL_OK;
}

void app_bench_note_outcome(uint32_t outcome)
{
	g_has_outcome = true;
	g_outcome = outcome;
}

void app_bench_note_data_piece(void)
{
	g_pieces++;
}

void app_bench_note_fetch_piece(void)
{
	g_fetch_pieces++;
}

void app_bench_note_notready(void)
{
	g_notready++;
}

void app_bench_note_retry(void)
{
	g_tries++;
}

uint32_t app_bench_pieces(void)
{
	return g_pieces;
}

uint32_t app_bench_notready_count(void)
{
	return g_notready;
}

bool app_bench_take_outcome(uint32_t *outcome)
{
	if (!g_has_outcome) {
		return false;
	}
	*outcome = g_outcome;
	g_has_outcome = false;
	return true;
}

#if defined(CONFIG_NTL_ROLE_WIRED)
void app_bench_note_delivered(uint32_t battery_id)
{
	(void)battery_id;
}

bool app_bench_notready_armed(uint32_t battery_id)
{
	return g_armed && g_armed_battery == battery_id;
}

void app_bench_arm(uint32_t battery_id)
{
	g_armed = true;
	g_armed_battery = battery_id;
}

void app_bench_disarm(void)
{
	g_armed = false;
}
#endif /* CONFIG_NTL_ROLE_WIRED */

#if defined(CONFIG_NTL_ROLE_BATTERY)
/* ------------------------------------------------------ the battery role -- */

static void cmd_battery(char *line)
{
	char sha[65];
	char *w = line; /* the first word: bench_thread() has split it off, and
			 * strtok(NULL) goes on with the words after it */

	if (strcmp(w, "push") == 0) {
		char *a = strtok(NULL, " ");
		uint32_t n = 0;
		uint16_t ver = 0;
		uint32_t nmax = 0, nwait = 0;

		if (!parse_u32(a, &n)) {
			result("push", "ERR", 0, -1, -1, "-", 0, 0);
			printf(" rc=-1\n");
			return;
		}
		if (app_bench_set_len((size_t)n) != NTL_OK) {
			result("push", "ERR", n, -1, -1, "-", 0, 0);
			printf(" rc=%d\n", (int)NTL_ERR_PARAM);
			return;
		}
		g_pieces = 0;
		g_fetch_pieces = 0;
		g_notready = 0;
		g_tries = 0;
		g_has_outcome = false;
		app_bench_battery_info(&ver, &nmax, &nwait);
		payload_sha(sha, true);
		result("push", "NONE", n, -1, -1, sha, ver, 0);
		printf(" notready_max=%u notready_wait_ms=%u\n",
		       (unsigned int)nmax, (unsigned int)nwait);
		return;
	}
	if (strcmp(w, "start") == 0) {
		uint32_t outcome = 0, ms = 0, pieces = 0;
		int32_t msgnum = -1;
		uint16_t ver = 0;
		uint32_t nmax = 0, nwait = 0;
		int rc;

		g_pieces = 0;
		g_fetch_pieces = 0;
		g_notready = 0;
		g_tries = 0;
		rc = app_bench_battery_start(&outcome, &ms, &pieces, &msgnum);
		if (rc != NTL_OK) {
			app_bench_battery_info(&ver, &nmax, &nwait);
			payload_sha(sha, true);
			result("start", "ERR", (uint32_t)g_payload_len, -1, -1, sha,
			       ver, 0);
			printf(" rc=%d tries=%u notready=%u notready_max=%u notready_wait_ms=%u sent=%u\n",
			       rc, (unsigned int)g_tries, (unsigned int)g_notready,
			       (unsigned int)nmax, (unsigned int)nwait,
			       (unsigned int)g_payload_len);
			return;
		}
		app_bench_battery_info(&ver, &nmax, &nwait);
		payload_sha(sha, true);
		result("start", outcome_name(outcome), (uint32_t)g_payload_len,
		       (int32_t)pieces, (int32_t)msgnum, sha, ver, ms);
		printf(" tries=%u notready=%u notready_max=%u notready_wait_ms=%u sent=%u\n",
		       (unsigned int)g_tries, (unsigned int)g_notready,
		       (unsigned int)nmax, (unsigned int)nwait,
		       (unsigned int)g_payload_len);
		return;
	}
	if (strcmp(w, "registry") == 0) {
		uint16_t ver = app_bench_battery_registry_version();

		result("registry", "NONE", 0, -1, -1, "-", ver, 0);
		printf("\n");
		return;
	}
	if (strcmp(w, "tries") == 0) {
		uint16_t ver = 0;
		uint32_t nmax = 0, nwait = 0;

		app_bench_battery_info(&ver, &nmax, &nwait);
		result("tries", "NONE", 0, -1, -1, "-", ver, 0);
		printf(" tries=%u notready=%u notready_max=%u notready_wait_ms=%u\n",
		       (unsigned int)g_tries, (unsigned int)g_notready,
		       (unsigned int)nmax, (unsigned int)nwait);
		return;
	}
	result(w, "ERR", 0, -1, -1, "-", 0, 0);
	printf(" rc=-1\n");
}

#endif /* CONFIG_NTL_ROLE_BATTERY */

#if defined(CONFIG_NTL_ROLE_WIRED)
/* -------------------------------------------------------- the wired role -- */

static void cmd_wired(char *line)
{
	char sha[65];
	char *w = line; /* the first word: bench_thread() has split it off, and
			 * strtok(NULL) goes on with the words after it */

	if (strcmp(w, "offer") == 0 || strcmp(w, "notready") == 0) {
		char *a = strtok(NULL, " ");
		char *b = strtok(NULL, " ");
		char *c = strtok(NULL, " ");
		uint32_t id = 0, num = 0, n = 0;
		uint16_t ver = 0;
		uint32_t entries = 0;
		int32_t lat = 0, lon = 0;
		int rc;
		bool nr = strcmp(w, "notready") == 0;

		if (!parse_u32(a, &id) || !parse_u32(b, &num) ||
		    !parse_u32(c, &n) || n > NTL_MAX_PAYLOAD) {
			result(w, "ERR", 0, -1, -1, "-", 0, 0);
			printf(" rc=-1\n");
			return;
		}
		g_pieces = 0;
		g_fetch_pieces = 0;
		g_notready = 0;
		app_bench_set_len((size_t)n);
		payload_sha(sha, true);
		rc = nr ? app_bench_wired_notready(id, (uint16_t)num, (size_t)n)
			: app_bench_wired_offer(id, (uint16_t)num, (size_t)n);
		app_bench_wired_info(&ver, &entries, &lat, &lon);
		if (rc == NTL_OK) {
			result(w, "OK", n, -1, (int32_t)num, sha, ver, 0);
			printf(" battery=%u\n", (unsigned int)id);
		} else {
			result(w, "ERR", n, -1, (int32_t)num, sha, ver, 0);
			printf(" rc=%d battery=%u\n", rc, (unsigned int)id);
		}
		return;
	}
	if (strcmp(w, "withdraw") == 0) {
		char *a = strtok(NULL, " ");
		uint32_t id = 0;
		uint16_t ver = 0;
		uint32_t entries = 0;
		int32_t lat = 0, lon = 0;
		int rc;

		if (!parse_u32(a, &id)) {
			result("withdraw", "ERR", 0, -1, -1, "-", 0, 0);
			printf(" rc=-1\n");
			return;
		}
		rc = app_bench_wired_withdraw(id);
		app_bench_wired_info(&ver, &entries, &lat, &lon);
		result("withdraw", rc == NTL_OK ? "OK" : (rc == NTL_ERR_NOT_FOUND ? "NONE" : "ERR"),
		       0, -1, -1, "-", ver, 0);
		printf(" battery=%u rc=%d\n", (unsigned int)id, rc);
		return;
	}
	if (strcmp(w, "position") == 0) {
		char *a = strtok(NULL, " ");
		char *b = strtok(NULL, " ");
		int32_t lat = 0, lon = 0;
		uint16_t ver = 0;
		uint32_t entries = 0;
		int32_t nlat = 0, nlon = 0;
		int rc;

		if (!parse_i32(a, &lat) || !parse_i32(b, &lon)) {
			result("position", "ERR", 0, -1, -1, "-", 0, 0);
			printf(" rc=-1\n");
			return;
		}
		rc = app_bench_wired_position(lat, lon);
		app_bench_wired_info(&ver, &entries, &nlat, &nlon);
		result("position", rc == NTL_OK ? "OK"
					: (rc == NTL_ERR_NOT_FOUND ? "NONE" : "ERR"),
		       0, -1, -1, "-", ver, 0);
		printf(" lat=%d lon=%d rc=%d\n", (int)nlat, (int)nlon, rc);
		return;
	}
	if (strcmp(w, "changes") == 0) {
		char *a = strtok(NULL, " ");
		uint16_t ver = 0;
		uint32_t entries = 0;
		int32_t lat = 0, lon = 0;
		uint32_t ms = 0;
		int rc;

		if (a != NULL && strcmp(a, "begin") == 0) {
			g_changes_len = 0;
			g_changes_overflow = false;
			g_changes_open = true;
			printf("NTL BENCH changes begin\n");
			return;
		}
		if (a != NULL && strcmp(a, "end") == 0) {
			g_changes_open = false;
			ms = app_uptime_ms();
			if (g_changes_overflow) {
				rc = NTL_ERR_NO_SPACE;
			} else {
				rc = app_bench_wired_changes(g_changes, g_changes_len);
			}
			ms = app_uptime_ms() - ms;
			app_bench_wired_info(&ver, &entries, &lat, &lon);
			if (g_changes_len == 0) {
				strcpy(sha, "-");
			} else {
				uint8_t h[NTL_SHA256_LEN];

				if (ntl_sha256(g_changes, g_changes_len, h) == NTL_OK) {
					hex_of(sha, h, sizeof(h));
				} else {
					strcpy(sha, "-");
				}
			}
			result("changes", rc >= 0 ? outcome_name((uint32_t)rc) : "ERR",
			       (uint32_t)g_changes_len, -1, -1, sha, ver, ms);
			printf(" rc=%d entries=%u\n", rc, (unsigned int)entries);
			return;
		}
		result("changes", "ERR", 0, -1, -1, "-", 0, 0);
		printf(" rc=-1\n");
		return;
	}
	result(w, "ERR", 0, -1, -1, "-", 0, 0);
	printf(" rc=-1\n");
}

/* A line of the "changes" body: hex octets, even number of digits. */
static void changes_line(const char *line)
{
	size_t n = strlen(line);

	if ((n % 2u) != 0u) {
		printf("NTL BENCH error cmd=changes reason=hex\n");
		return;
	}
	for (size_t i = 0; i < n; i += 2u) {
		int hi = hex_nibble(line[i]);
		int lo = hex_nibble(line[i + 1u]);

		if (hi < 0 || lo < 0) {
			printf("NTL BENCH error cmd=changes reason=hex\n");
			return;
		}
		if (g_changes_len >= BENCH_CHANGES_MAX) {
			if (!g_changes_overflow) {
				printf("NTL BENCH error cmd=changes reason=full\n");
			}
			g_changes_overflow = true;
			return;
		}
		g_changes[g_changes_len++] = (uint8_t)((hi << 4) | lo);
	}
}

#endif /* CONFIG_NTL_ROLE_WIRED */

/* ------------------------------------------------------------ the thread -- */

/* One line of the console (the USB port of the chip, USB Serial/JTAG) through
 * its driver, which buffers what arrives. Without the driver stdin does not
 * wait: fgets() returns NULL or a part of a line. */
static size_t console_line(char *out, size_t cap)
{
	size_t n = 0;

	for (;;) {
		char c = 0;

		if (usb_serial_jtag_read_bytes(&c, 1, portMAX_DELAY) != 1) {
			continue;
		}
		if (c == '\r' || c == '\n') {
			if (n > 0u) {
				break;
			}
			continue; /* an empty line */
		}
		if (n + 1u < cap) {
			out[n++] = c;
		}
	}
	out[n] = '\0';
	return n;
}

static void bench_task(void *arg)
{
	usb_serial_jtag_driver_config_t cfg = {
		.tx_buffer_size = 4096,
		.rx_buffer_size = 2048,
	};

	(void)arg;
	if (usb_serial_jtag_driver_install(&cfg) != ESP_OK) {
		printf("NTL BENCH: the console driver could not be installed; no commands\n");
		vTaskDelete(NULL);
		return;
	}
	usb_serial_jtag_vfs_use_driver();

	/* the role's start is done; the console is free for the commands */
	printf("NTL BENCH ready: commands (clean; push, start, registry, tries; offer, notready, withdraw, changes, position)\n");
	for (;;) {
		char line[BENCH_LINE + 1];
		size_t n;
		char *w;

		n = console_line(line, sizeof(line));
		if (n == 0u || n > BENCH_LINE) {
			continue;
		}
#if defined(CONFIG_NTL_ROLE_WIRED)
		if (g_changes_open && strncmp(line, "changes", 7) != 0) {
			changes_line(line);
			continue;
		}
#endif
		w = strtok(line, " ");
		if (w == NULL) {
			continue;
		}
		if (strcmp(w, "clean") == 0) {
			cmd_clean();
		} else if (strcmp(w, "push") == 0 || strcmp(w, "start") == 0 ||
		    strcmp(w, "registry") == 0 || strcmp(w, "tries") == 0) {
#if defined(CONFIG_NTL_ROLE_BATTERY)
			cmd_battery(w);
#else
			printf("NTL BENCH error cmd=%s reason=unknown\n", w);
#endif
#if defined(CONFIG_NTL_ROLE_WIRED)
		} else if (strcmp(w, "offer") == 0 || strcmp(w, "notready") == 0 ||
			   strcmp(w, "withdraw") == 0 || strcmp(w, "changes") == 0 ||
			   strcmp(w, "position") == 0) {
			cmd_wired(w);
#endif
		} else {
			printf("NTL BENCH error cmd=%s reason=unknown\n", w);
		}
	}
}

void app_bench_start(void)
{
	(void)xTaskCreate(bench_task, "ntl_bench", 8192, NULL, 2, NULL);
}
