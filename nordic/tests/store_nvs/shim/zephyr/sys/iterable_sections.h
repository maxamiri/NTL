#ifndef SHIM_ZEPHYR_SYS_ITERABLE_SECTIONS_H
#define SHIM_ZEPHYR_SYS_ITERABLE_SECTIONS_H
#include <zephyr/sys/util.h>
#define STRUCT_SECTION_ITERABLE(struct_type, varname) 	struct struct_type varname __attribute__((__section__(#struct_type), __used__))
#define STRUCT_SECTION_FOREACH(struct_type, iter) 	extern char __start_##struct_type[]; 	extern char __stop_##struct_type[]; 	for (struct struct_type *iter = (struct struct_type *)&__start_##struct_type; 	     iter < (struct struct_type *)&__stop_##struct_type; iter++)
#endif
