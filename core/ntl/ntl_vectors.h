/*
 * NTL conformance vectors — the exact octets of spec/conformance.md.
 *
 * One function per test case. The functions return 0 on pass and -1 on fail;
 * ntl_vector_fail_reason() names the failing step. They print nothing: the
 * ztest suite (tests/protocol) and the on-target self-test (CONFIG_NTL_SELFTEST)
 * both run the same code.
 */
#ifndef NTL_VECTORS_H
#define NTL_VECTORS_H

#include <stddef.h>

typedef struct {
	const char *name;
	int (*fn)(void);
} ntl_vector_t;

/* The table of the vector functions. */
const ntl_vector_t *ntl_vectors_table(size_t *count);

/* Run the vector named (e.g. "TC-1"); returns 0 pass, -1 fail and -2 when the
 * name is not in the table. */
int ntl_vector_run(const char *name);

/* Why the last failing vector failed; a short literal message. */
const char *ntl_vector_fail_reason(void);

/* TC-95(c): the test runners' ntl_random() asks here, once per draw, whether
 * that draw must fail (the state is in the vectors: the platform's own
 * ntl_random never calls this). Without a configured failure it returns 0. */
int ntl_vector_random_fail(void);

#endif /* NTL_VECTORS_H */
