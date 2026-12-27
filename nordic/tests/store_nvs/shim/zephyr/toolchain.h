#ifndef SHIM_ZEPHYR_TOOLCHAIN_H
#define SHIM_ZEPHYR_TOOLCHAIN_H
#define __packed __attribute__((__packed__))
#define __aligned(x) __attribute__((__aligned__(x)))
#define __maybe_unused __attribute__((__unused__))
#define __unused __attribute__((__unused__))
#define __weak __attribute__((__weak__))
#define __deprecated
#define __must_check __attribute__((__warn_unused_result__))
#define __fallthrough
#define ARG_UNUSED(x) (void)(x)
#endif
