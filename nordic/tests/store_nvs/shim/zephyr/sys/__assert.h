#ifndef SHIM_ZEPHYR_SYS___ASSERT_H
#define SHIM_ZEPHYR_SYS___ASSERT_H
#include <stdio.h>
#include <stdlib.h>
#define __ASSERT(cond, ...) do { if (!(cond)) { fprintf(stderr, "ASSERT %s:%d: %s\n", __FILE__, __LINE__, #cond); abort(); } } while (0)
#define __ASSERT_NO_MSG(cond) __ASSERT(cond)
#define __ASSERT_EVAL(expr, ...) (expr)
#endif
