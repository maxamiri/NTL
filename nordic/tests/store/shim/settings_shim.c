/*
 * the stand-in of the Zephyr settings subsystem (NCS v3.4.3). See
 * shim/zephyr/settings/settings.h for what it copies of the real subsystem.
 *
 * What it does the way the real one does:
 *  - settings_load_subtree(subtree) calls the handler of the subtree for every
 *    entry under it, passes the name relative to the subtree (name_key of
 *    settings_call_set_handler), and reports no error when the handler refuses
 *    the value: settings_call_set_handler() logs and sets the error to 0
 *    ("Ignoring the error", settings.c:226-233) and settings_load_subtree()
 *    ignores the return of csi_load (settings_store.c:56-59). The stand-in
 *    throws the handler's return value away on purpose.
 *  - settings_save_one(name, value, val_len) stores the value under that name
 *    (settings_nvs_save), or returns the code set by shim_settings_save_error().
 */
#include "settings_shim.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/drivers/flash.h>
#include <zephyr/settings/settings.h>
#include <zephyr/storage/flash_map.h>

struct shim_entry {
	bool used;
	char name[SHIM_NAME_MAX];
	size_t len;                   /* the length the handler is told */
	size_t nbytes;                /* octets a successful read gives */
	int read_rc;                  /* non-zero: what the read returns */
	uint8_t value[SHIM_VALUE_MAX];
};

static struct shim_entry g_entries[SHIM_STORE_MAX];
static int g_save_err;
static int g_save_calls;
static int g_delete_calls;
static int g_init_err;
static int g_handler_calls;
static int g_handler_refused;

/* the settings partition of the stand-in: 0xff = erased */
static uint8_t g_part[SHIM_PARTITION_SIZE];
static const struct flash_parameters g_fp = { .write_block_size = 4,
					      .erase_value = 0xff };

void shim_flash_touch(void)
{
	g_part[0] = 0x5a;
	g_part[SHIM_PARTITION_SIZE - 1] = 0xa5;
}

bool shim_flash_blank(void)
{
	for (size_t i = 0; i < sizeof(g_part); i++) {
		if (g_part[i] != 0xff) {
			return false;
		}
	}
	return true;
}

const struct flash_parameters *flash_get_parameters(const struct device *dev)
{
	(void)dev;
	return &g_fp;
}

int flash_area_open(uint8_t id, const struct flash_area **fa)
{
	static struct flash_area a;

	a.fa_id = id;
	a.fa_off = 0;
	a.fa_size = SHIM_PARTITION_SIZE;
	a.fa_dev = NULL;
	*fa = &a;
	return 0;
}

int flash_area_read(const struct flash_area *fa, off_t off, void *dst,
		    size_t len)
{
	(void)fa;
	if (off < 0 || (size_t)off + len > SHIM_PARTITION_SIZE) {
		return -22;
	}
	memcpy(dst, &g_part[off], len);
	return 0;
}

void flash_area_close(const struct flash_area *fa)
{
	(void)fa;
}

static struct settings_handler_static *g_handlers[8];
static int g_nhandlers;

static char g_console[16384];
static size_t g_console_len;

/* ---- the console ---------------------------------------------------------- */

int printk(const char *fmt, ...)
{
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(g_console + g_console_len, sizeof(g_console) - g_console_len,
		      fmt, ap);
	va_end(ap);
	if (n > 0) {
		size_t room = sizeof(g_console) - 1u - g_console_len;

		g_console_len += ((size_t)n < room) ? (size_t)n : room;
	}
	return n;
}

const char *shim_console(void)
{
	return g_console;
}

void shim_console_clear(void)
{
	g_console[0] = '\0';
	g_console_len = 0;
}

/* ---- the table ------------------------------------------------------------ */

void shim_settings_clear(void)
{
	memset(g_entries, 0, sizeof(g_entries));
	memset(g_part, 0xff, sizeof(g_part)); /* a blank partition */
	g_save_err = 0;
	g_save_calls = 0;
	g_delete_calls = 0;
	g_init_err = 0;
	g_handler_calls = 0;
	g_handler_refused = 0;
}

static struct shim_entry *entry_find(const char *name)
{
	for (int i = 0; i < SHIM_STORE_MAX; i++) {
		if (g_entries[i].used && strcmp(g_entries[i].name, name) == 0) {
			return &g_entries[i];
		}
	}
	return NULL;
}

static struct shim_entry *entry_new(const char *name)
{
	struct shim_entry *e = entry_find(name);

	shim_flash_touch();
	if (e != NULL) {
		return e;
	}
	for (int i = 0; i < SHIM_STORE_MAX; i++) {
		if (!g_entries[i].used) {
			e = &g_entries[i];
			memset(e, 0, sizeof(*e));
			e->used = true;
			snprintf(e->name, sizeof(e->name), "%s", name);
			return e;
		}
	}
	return NULL;
}

bool shim_settings_add_damaged(const char *name, size_t len, size_t nbytes,
			       int read_rc, const uint8_t *value)
{
	struct shim_entry *e = entry_new(name);

	if (e == NULL) {
		return false;
	}
	if (len > SHIM_VALUE_MAX || nbytes > SHIM_VALUE_MAX) {
		return false;
	}
	e->len = len;
	e->nbytes = nbytes;
	e->read_rc = read_rc;
	memset(e->value, 0, sizeof(e->value));
	if (value != NULL) {
		memcpy(e->value, value, nbytes);
	}
	return true;
}

bool shim_settings_add_value(const char *name, const uint8_t *value, size_t len)
{
	return shim_settings_add_damaged(name, len, len, 0, value);
}

bool shim_settings_add(const char *name, uint64_t value)
{
	uint8_t buf[8];

	for (int i = 0; i < 8; i++) {
		buf[i] = (uint8_t)(value >> (56 - 8 * i));
	}
	return shim_settings_add_damaged(name, 8u, 8u, 0, buf);
}

bool shim_settings_has(const char *name, uint64_t *value)
{
	const struct shim_entry *e = entry_find(name);

	if (e == NULL || e->len != 8u) {
		return false;
	}
	if (value != NULL) {
		uint64_t v = 0;

		for (int i = 0; i < 8; i++) {
			v = (v << 8) | e->value[i];
		}
		*value = v;
	}
	return true;
}

bool shim_settings_get(const char *name, uint8_t *buf, size_t cap, size_t *len)
{
	const struct shim_entry *e = entry_find(name);

	if (e == NULL || e->len != e->nbytes || e->read_rc != 0) {
		return false;
	}
	if (len != NULL) {
		*len = e->len;
	}
	if (e->len > cap || (buf == NULL && e->len != 0u)) {
		return false;
	}
	if (buf != NULL) {
		memcpy(buf, e->value, e->len);
	}
	return true;
}

int shim_settings_stored(void)
{
	int n = 0;

	for (int i = 0; i < SHIM_STORE_MAX; i++) {
		if (g_entries[i].used) {
			n++;
		}
	}
	return n;
}

void shim_settings_save_error(int rc)
{
	g_save_err = rc;
}

int shim_settings_save_calls(void)
{
	return g_save_calls;
}

int shim_settings_delete_calls(void)
{
	return g_delete_calls;
}

int shim_handler_calls(void)
{
	return g_handler_calls;
}

int shim_handler_refused(void)
{
	return g_handler_refused;
}

/* ---- the settings API ----------------------------------------------------- */

void shim_settings_handler_add(struct settings_handler_static *h)
{
	if (g_nhandlers < (int)(sizeof(g_handlers) / sizeof(g_handlers[0]))) {
		g_handlers[g_nhandlers++] = h;
	}
}

/* The longest handler name that is a prefix of the key
 * (settings_parse_and_lookup). */
static struct settings_handler_static *handler_lookup(const char *name)
{
	struct settings_handler_static *best = NULL;
	size_t best_len = 0;

	for (int i = 0; i < g_nhandlers; i++) {
		struct settings_handler_static *h = g_handlers[i];
		size_t n = strlen(h->name);

		if (strncmp(name, h->name, n) != 0) {
			continue;
		}
		if (name[n] != '/' && name[n] != '\0') {
			continue;
		}
		if (best == NULL || n > best_len) {
			best = h;
			best_len = n;
		}
	}
	return best;
}

struct shim_read_arg {
	const struct shim_entry *e;
};

static ssize_t shim_read(void *cb_arg, void *data, size_t len)
{
	const struct shim_entry *e = ((const struct shim_read_arg *)cb_arg)->e;
	size_t n;

	if (e->read_rc != 0) {
		return (ssize_t)e->read_rc;
	}
	n = e->nbytes;
	if (n > len) {
		n = len;
	}
	if (n > sizeof(e->value)) {
		n = sizeof(e->value);
	}
	memcpy(data, e->value, n);
	return (ssize_t)n;
}

int settings_subsys_init(void)
{
	return g_init_err;
}

void shim_settings_init_error(int rc)
{
	g_init_err = rc;
}

int settings_load_subtree(const char *subtree)
{
	size_t sl = (subtree != NULL) ? strlen(subtree) : 0u;

	for (int i = 0; i < SHIM_STORE_MAX; i++) {
		const struct shim_entry *e = &g_entries[i];
		struct settings_handler_static *h;
		const char *rel;
		struct shim_read_arg arg;
		int rc;

		if (!e->used) {
			continue;
		}
		if (subtree != NULL) {
			if (strncmp(e->name, subtree, sl) != 0 ||
			    e->name[sl] != '/') {
				continue;
			}
			rel = e->name + sl + 1;
		} else {
			rel = e->name;
		}
		h = handler_lookup(e->name);
		if (h == NULL || h->h_set == NULL) {
			continue;
		}
		arg.e = e;
		g_handler_calls++;
		rc = h->h_set(rel, e->len, shim_read, &arg);
		/* Zephyr: settings_call_set_handler() logs the error of the
		 * handler and sets it to 0 (settings.c:226-233); the load goes
		 * on and settings_load_subtree() returns the commit's 0
		 * (settings_store.c:56-59). The stand-in does the same on
		 * purpose: the error of the handler never reaches the caller. */
		if (rc != 0) {
			g_handler_refused++;
		}
	}
	return 0;
}

int settings_load_subtree_direct(const char *subtree,
				 int (*cb)(const char *name, size_t len,
					   settings_read_cb read_cb,
					   void *cb_arg, void *param),
				 void *param)
{
	size_t sl = (subtree != NULL) ? strlen(subtree) : 0u;

	for (int i = 0; i < SHIM_STORE_MAX; i++) {
		const struct shim_entry *e = &g_entries[i];
		struct shim_read_arg arg;

		if (!e->used) {
			continue;
		}
		if (subtree != NULL) {
			if (strncmp(e->name, subtree, sl) != 0 ||
			    e->name[sl] != '/') {
				continue;
			}
		}
		if (cb == NULL) {
			continue;
		}
		arg.e = e;
		(void)cb((subtree != NULL) ? e->name + sl + 1 : e->name,
			 e->len, shim_read, &arg, param);
	}
	return 0;
}

int settings_save_one(const char *name, const void *value, size_t val_len)
{
	struct shim_entry *e;

	g_save_calls++;
	if (g_save_err != 0) {
		return g_save_err;
	}
	if (name == NULL || value == NULL || val_len == 0u ||
	    val_len > SHIM_VALUE_MAX) {
		return -22; /* -EINVAL */
	}
	e = entry_new(name);
	if (e == NULL) {
		return -28; /* -ENOSPC */
	}
	memset(e->value, 0, sizeof(e->value));
	memcpy(e->value, value, val_len);
	e->len = val_len;
	e->nbytes = val_len;
	e->read_rc = 0;
	return 0;
}

/* settings_delete() (settings_store.c:228-231: settings_save_one with
 * a NULL value and length 0). The entry is removed from the table; the save
 * error of the stand-in applies to it as it does to settings_save_one(). */
int settings_delete(const char *name)
{
	struct shim_entry *e;

	g_delete_calls++;
	if (g_save_err != 0) {
		return g_save_err;
	}
	if (name == NULL) {
		return -22; /* -EINVAL */
	}
	e = entry_find(name);
	if (e != NULL) {
		memset(e, 0, sizeof(*e));
	}
	return 0;
}
