/*
 * Host test of the NTL 1.0.0 core's sessions (state.md §6) with the
 * deterministic crypto stand-in of the host tests: address and
 * undefined-behaviour checks (-fsanitize=address,undefined, run.sh).
 *
 * It runs the S-* cases of ntl_vectors.c — the two state machines driven
 * against each other through their commands and events. The octet vectors
 * (V*, TC-*) need the real PSA primitives and run in the ztest suite on
 * qemu_cortex_m3; S-08, S-09 and S-10 verify an ECDSA signature of the real
 * platform key and are left out here (the stand-in cannot verify one).
 */
#include <stdio.h>
#include <string.h>

#include "ntl_crypto.h"
#include "ntl_vectors.h"

static int selected(const char *name)
{
	static const char *const extra[] = {
		"REQ-A-27", "TC-84", "TC-109", "TC-110", "TC-111", "TC-106", "TC-94",
		"TC-98", "TC-99", "TC-100", "TC-85",
		"TC-86", "TC-103", "TC-95(c)", "TC-81", "AD (REQ-M-2)",
		/* the further cases of the test table that need no real
		 * ECDSA signature, and the new cases TC-79 and TC-96 */
		"TC-10 (1.0.0)", "TC-23 (1.0.0)",
		"TC-39 (1.0.0)", "TC-63 (1.0.0)", "TC-64 (1.0.0)",
		"V6 (1.0.0)", "TC-79", "TC-96",
		/* the new layout of a signed change (V7: four entries in
		 * one change) without any ECDSA check */
		"V7-parse", "V7-struct",
		/* a change that stops short (no ECDSA check) */
		"T280-truncated",
		"TC-12 (1.0.0)", "TC-22 (1.0.0)", "TC-23 (session) (1.0.0)",
		"TC-24 (1.0.0)", "REQ-S-6 (1.0.0)", "REQ-K-2 (1.0.0)",
		"TC-28 (1.0.0)", "TC-29 (1.0.0)", "TC-30 (1.0.0)",
		"TC-35 (1.0.0)", "TC-40 (1.0.0)", "TC-52 (1.0.0)",
		"TC-53 (1.0.0)", "TC-54 (1.0.0)", "TC-55 (1.0.0)",
		"TC-62 (1.0.0)", "TC-97",
		"TC-41 (1.0.0)", "TC-42 (1.0.0)", "TC-43 (1.0.0)",
		"TC-44 (1.0.0)", "TC-45 (1.0.0)", "TC-46 (1.0.0)",
		"TC-47 (1.0.0)", "TC-48 (1.0.0)", "TC-49 (1.0.0)",
		"TC-50 (1.0.0)", "TC-56 (1.0.0)" };

	if (name[0] == 'S') {
		return 1;
	}
	for (size_t i = 0; i < sizeof(extra) / sizeof(extra[0]); i++) {
		if (strcmp(name, extra[i]) == 0) {
			return 1;
		}
	}
	return 0;
}

static int skipped(const char *name)
{
	return strcmp(name, "S-08") == 0 || strcmp(name, "S-09") == 0 ||
	       strcmp(name, "S-10") == 0 || strcmp(name, "S-16") == 0;
}

int main(void)
{
	size_t n = 0;
	const ntl_vector_t *t = ntl_vectors_table(&n);
	int run = 0;
	int fail = 0;
	int skip = 0;

	if (ntl_crypto_init() != 0) {
		printf("host: crypto init failed\n");
		return 2;
	}
	for (size_t i = 0; i < n; i++) {
		if (!selected(t[i].name)) {
			continue;
		}
		if (skipped(t[i].name)) {
			printf("%s: SKIP (ECDSA signature: ztest only)\n",
			       t[i].name);
			skip++;
			continue;
		}
		int rc = t[i].fn();

		if (rc == 0) {
			printf("%s: PASS\n", t[i].name);
			run++;
		} else {
			printf("%s: FAIL at: %s\n", t[i].name,
			       ntl_vector_fail_reason());
			run++;
			fail++;
		}
	}
	printf("host: %d cases run, %d failed, %d skipped\n", run, fail, skip);
	return fail == 0 ? 0 : 1;
}
