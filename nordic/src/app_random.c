/*
 * NTL firmware — the platform's cryptographic random generator on the nRF
 * boards (int ntl_random(uint8_t *out, size_t len), 0 = filled).
 *
 * The protocol core (src/ntl/) names ntl_random() (ntl_types.h) and never
 * uses a fixed or a partly filled value: a non-zero return and an all-zero W
 * or B are both a failure of the generator. On the nRF boards the
 * generator is PSA Crypto's psa_generate_random() (nrf_security; the PSA
 * Crypto API is initialised by ntl_crypto_init() in main.c before any role
 * starts). The return value of the PSA call is passed on: a failure is a
 * failure, with no fallback value and no retry here.
 */
#include <stddef.h>
#include <stdint.h>

#include <psa/crypto.h>

#include <zephyr/sys/printk.h>

#include "ntl/ntl_types.h"

int ntl_random(uint8_t *out, size_t len)
{
	psa_status_t st;

	if (out == NULL || len == 0u) {
		return -1;
	}
	st = psa_generate_random(out, len);
	if (st != PSA_SUCCESS) {
		printk("NTL: psa_generate_random failed (%d); no value drawn\r\n",
		       (int)st);
		return -1;
	}
	return 0;
}
