/*
 * host stand-in of the Zephyr settings subsystem (<zephyr/settings/
 * settings.h>), only what nordic/src/app_store.c uses: the static handler
 * macro, settings_subsys_init(), settings_load_subtree() and
 * settings_save_one(), on the small table of settings_shim.c.
 *
 * The load behaves the way the real subsystem of NCS v3.4.3 does
 * (zephyr/subsys/settings/src/): the handler is called for every entry of the
 * subtree; the error it returns is logged and then set to 0 ("Ignoring the
 * error", settings.c:226-233); the return of the store's csi_load is not used
 * (settings_store.c:56-59). settings_load_subtree() therefore returns 0 and
 * a rejected entry leaves no value behind (the fault).
 *
 * Nothing here is firmware code.
 */
#ifndef SHIM_ZEPHYR_SETTINGS_SETTINGS_H
#define SHIM_ZEPHYR_SETTINGS_SETTINGS_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* The read callback of a setting: copy at most `len` octets of the value to
 * `data` and return the number of octets read, or a negative error code
 * (nvs_read returns -EIO for a damaged value with CONFIG_NVS_DATA_CRC). */
typedef ssize_t (*settings_read_cb)(void *cb_arg, void *data, size_t len);

struct settings_handler_static {
	const char *name;
	int cprio;
	int (*h_get)(const char *name, char *val, int val_len_max);
	int (*h_set)(const char *name, size_t len, settings_read_cb read_cb,
		     void *cb_arg);
	int (*h_commit)(void);
	int (*h_export)(int (*export)(const char *name, const void *val,
				      size_t val_len));
};

/* The registry of the handlers of the stand-in (settings_shim.c). */
void shim_settings_handler_add(struct settings_handler_static *h);

/* The real macro (include/zephyr/settings/settings.h) puts the struct
 * settings_handler_static settings_handler_<name> in an iterable section; here
 * it is the same struct, registered into the table of the stand-in before
 * main() runs. */
#define SETTINGS_STATIC_HANDLER_DEFINE(_hname, _tree, _get, _set, _commit,    \
				       _export)                               \
	struct settings_handler_static settings_handler_##_hname = {          \
		.name = _tree,                                                \
		.cprio = 0,                                                   \
		.h_get = _get,                                                \
		.h_set = _set,                                                \
		.h_commit = _commit,                                          \
		.h_export = _export,                                          \
	};                                                                    \
	static void __attribute__((constructor))                              \
		settings_handler_##_hname##_shim_add(void)                    \
	{                                                                     \
		shim_settings_handler_add(&settings_handler_##_hname);        \
	}

int settings_subsys_init(void);
int settings_load_subtree(const char *subtree);
int settings_save_one(const char *name, const void *value, size_t val_len);
/* settings_delete() is settings_save_one(name, NULL, 0) in the real
 * subsystem (settings_store.c:228-231); the stand-in removes the entry. */
int settings_delete(const char *name);
int settings_load_subtree_direct(const char *subtree,
				 int (*cb)(const char *name, size_t len,
					   settings_read_cb read_cb,
					   void *cb_arg, void *param),
				 void *param);

#endif /* SHIM_ZEPHYR_SETTINGS_SETTINGS_H */
