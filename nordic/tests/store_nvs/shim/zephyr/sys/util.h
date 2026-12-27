#ifndef SHIM_ZEPHYR_SYS_UTIL_H
#define SHIM_ZEPHYR_SYS_UTIL_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#ifndef MIN
#define MIN(a, b) (((a) < (b)) ? (a) : (b))
#endif
#ifndef MAX
#define MAX(a, b) (((a) > (b)) ? (a) : (b))
#endif
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define CONTAINER_OF(ptr, type, field) ((type *)(((char *)(ptr)) - offsetof(type, field)))
#define BIT(n) (1UL << (n))
#define BIT64(n) (1ULL << (n))
#define ROUND_UP(x, align) (((x) + ((align) - 1)) & ~((align) - 1))
#define ROUND_DOWN(x, align) ((x) & ~((align) - 1))
/* IS_ENABLED(CONFIG_X): 1 when CONFIG_X is defined to 1 (as the Kconfig
 * headers do); the config macros used with it here: CONFIG_NVS_DATA_CRC (1),
 * CONFIG_SETTINGS_DYNAMIC_HANDLERS (not set) */
#define _SHIM_CAT(a, b) a##b
#define SHIM_CAT(a, b) _SHIM_CAT(a, b)
#define SHIM_IS_ENABLED_1 1
#define SHIM_IS_ENABLED_0 0
#define SHIM_IS_ENABLED_CONFIG_SETTINGS_DYNAMIC_HANDLERS 0
#define IS_ENABLED(x) SHIM_CAT(SHIM_IS_ENABLED_, x)
#define COND_CODE_1(_flag, _if_1_code, _else_code) _else_code
#define likely(x) (x)
#define unlikely(x) (x)
#define ceiling_fraction(n, d) (((n) + (d) - 1) / (d))
#define STRINGIFY(s) Z_STRINGIFY(s)
#define Z_STRINGIFY(s) #s
#define POPCOUNT(x) __builtin_popcount(x)
#ifndef KB
#define KB(x) ((x) << 10)
#endif
#ifndef MB
#define MB(x) ((x) << 20)
#endif
#define BUILD_ASSERT(cond, ...) _Static_assert(cond, #__VA_ARGS__)
#define ZTESTABLE_STATIC static
#endif
