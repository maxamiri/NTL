/* NTL protocol core — P-256 compressed point decompression (REQ-R-6). */

#include "ntl_p256.h"

#include <stdbool.h>
#include <string.h>

#include "ntl_bytes.h"

#define NL 8 /* 256 bits, 32-bit limbs, little-endian limb order */

/* P-256 domain parameters (SEC 2, FIPS 186-4). */
static const uint32_t P256_P[NL] = {
	0xffffffffu, 0xffffffffu, 0xffffffffu, 0x00000000u,
	0x00000000u, 0x00000000u, 0x00000001u, 0xffffffffu,
};
static const uint32_t P256_B[NL] = {
	0x27d2604bu, 0x3bce3c3eu, 0xcc53b0f6u, 0x651d06b0u,
	0x769886bcu, 0xb3ebbd55u, 0xaa3a93e7u, 0x5ac635d8u,
};
/* 2^512 mod p: the Montgomery factor for conversion into the Montgomery domain. */
static const uint32_t P256_R2[NL] = {
	0x00000003u, 0x00000000u, 0xffffffffu, 0xfffffffbu,
	0xfffffffeu, 0xffffffffu, 0xfffffffdu, 0x00000004u,
};
/* R mod p = 2^256 mod p: the Montgomery form of 1. */
static const uint32_t P256_ONE_M[NL] = {
	0x00000001u, 0x00000000u, 0x00000000u, 0xffffffffu,
	0xffffffffu, 0xffffffffu, 0xfffffffeu, 0x00000000u,
};
/* (p + 1) / 4: the square-root exponent (p = 3 mod 4). */
static const uint32_t P256_E[NL] = {
	0x00000000u, 0x00000000u, 0x40000000u, 0x00000000u,
	0x00000000u, 0x40000000u, 0xc0000000u, 0x3fffffffu,
};

/*
 * Working storage of the decompression and of the Montgomery multiply.
 *
 * These arrays used to be automatic (the decompress frame alone was 416 bytes
 * of a 4096-byte work-thread stack on the bench image) and the decompression
 * ran on the radio RX thread before. They are file-scope here:
 * the core has one wired session at a time (REQ-G-6, MAX_SESSIONS = 1) and the
 * adapters call it under one lock (g_lock of app_wired.c / app_battery.c),
 * the boot self-test and the vectors call it from one thread. The
 * decompression is therefore not reentrant; nothing calls it from two
 * contexts at once.
 */
static uint32_t g_x[NL];
static uint32_t g_xm[NL];
static uint32_t g_x2[NL];
static uint32_t g_x3[NL];
static uint32_t g_three_x[NL];
static uint32_t g_bm[NL];
static uint32_t g_rhs[NL];
static uint32_t g_y[NL];
static uint32_t g_y2[NL];
static uint32_t g_t[NL];
static const uint32_t P256_ONE[NL] = { 1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u };

/* mont_mul()'s temporaries: also file-scope (mont_mul is a leaf of the
 * decompression, never nested in another decompression). */
static uint32_t g_mont_t[NL + 2];
static uint32_t g_mont_a[NL];
static uint32_t g_mont_b[NL];

static bool fe_zero(const uint32_t a[NL])
{
	uint32_t acc = 0;

	for (int i = 0; i < NL; i++) {
		acc |= a[i];
	}
	return acc == 0;
}

static bool fe_equal(const uint32_t a[NL], const uint32_t b[NL])
{
	uint32_t diff = 0;

	for (int i = 0; i < NL; i++) {
		diff |= a[i] ^ b[i];
	}
	return diff == 0;
}

/* a >= b, unsigned 256 bits. */
static bool fe_ge(const uint32_t a[NL], const uint32_t b[NL])
{
	for (int i = NL - 1; i >= 0; i--) {
		if (a[i] != b[i]) {
			return a[i] > b[i];
		}
	}
	return true;
}

/* r = a - b - borrow_in, returning the borrow out (all at 256 bits). */
static uint32_t fe_sub_raw(uint32_t r[NL], const uint32_t a[NL], const uint32_t b[NL])
{
	uint64_t borrow = 0;

	for (int i = 0; i < NL; i++) {
		uint64_t d = (uint64_t)a[i] - (uint64_t)b[i] - borrow;

		r[i] = (uint32_t)d;
		borrow = (d >> 63) & 1u;
	}
	return (uint32_t)borrow;
}

/* r = (a + b) mod p; r may alias a or b. */
static void fe_add(uint32_t r[NL], const uint32_t a[NL], const uint32_t b[NL])
{
	uint32_t t[NL];
	uint64_t c = 0;

	for (int i = 0; i < NL; i++) {
		uint64_t s = (uint64_t)a[i] + (uint64_t)b[i] + c;

		t[i] = (uint32_t)s;
		c = s >> 32;
	}
	if (c != 0 || fe_ge(t, P256_P)) {
		(void)fe_sub_raw(t, t, P256_P);
	}
	memcpy(r, t, sizeof(t));
}

/* r = (a - b) mod p; r may alias a or b. */
static void fe_sub(uint32_t r[NL], const uint32_t a[NL], const uint32_t b[NL])
{
	uint32_t t[NL];
	uint64_t c = 0;

	if (fe_sub_raw(t, a, b) != 0) {
		for (int i = 0; i < NL; i++) {
			uint64_t s = (uint64_t)t[i] + (uint64_t)P256_P[i] + c;

			t[i] = (uint32_t)s;
			c = s >> 32;
		}
	}
	memcpy(r, t, sizeof(t));
}

/* r = p - a mod p (the negation; 0 stays 0). r may alias a. */
static void fe_neg(uint32_t r[NL], const uint32_t a[NL])
{
	uint32_t t[NL];

	if (fe_zero(a)) {
		memset(r, 0, NL * sizeof(uint32_t));
		return;
	}
	(void)fe_sub_raw(t, P256_P, a);
	memcpy(r, t, sizeof(t));
}

/*
 * Montgomery multiplication: r = a * b * R^-1 mod p, R = 2^256 (CIOS).
 * p[0] = 2^32 - 1 = -1 mod 2^32, so -p^-1 mod 2^32 = 1 and the multiplier of
 * the reduction step is simply t[0]. r may alias a or b. The result is fully
 * reduced (t < 2p after the loop, one conditional subtraction).
 */
static void mont_mul(uint32_t r[NL], const uint32_t a[NL], const uint32_t b[NL])
{
	uint32_t *const t = g_mont_t;
	uint32_t *const a_copy = g_mont_a;
	uint32_t *const b_copy = g_mont_b;

	memcpy(a_copy, a, sizeof(g_mont_a));
	memcpy(b_copy, b, sizeof(g_mont_b));
	memset(t, 0, sizeof(g_mont_t));

	for (int i = 0; i < NL; i++) {
		uint64_t s;
		uint64_t carry = 0;
		uint32_t m;

		/* t += a * b[i] */
		for (int j = 0; j < NL; j++) {
			s = (uint64_t)t[j] + (uint64_t)a_copy[j] * b_copy[i] + carry;
			t[j] = (uint32_t)s;
			carry = s >> 32;
		}
		s = (uint64_t)t[NL] + carry;
		t[NL] = (uint32_t)s;
		t[NL + 1] = (uint32_t)(s >> 32);

		/* t += m * p, then shift one limb down */
		m = t[0];
		s = (uint64_t)t[0] + (uint64_t)m * P256_P[0];
		carry = s >> 32; /* the low 32 bits are zero by construction */
		for (int j = 1; j < NL; j++) {
			s = (uint64_t)t[j] + (uint64_t)m * P256_P[j] + carry;
			t[j - 1] = (uint32_t)s;
			carry = s >> 32;
		}
		s = (uint64_t)t[NL] + carry;
		t[NL - 1] = (uint32_t)s;
		t[NL] = t[NL + 1] + (uint32_t)(s >> 32);
		t[NL + 1] = 0;
	}

	if (t[NL] != 0 || fe_ge(t, P256_P)) {
		(void)fe_sub_raw(t, t, P256_P);
	}
	memcpy(r, t, NL * sizeof(uint32_t));
}

/* out = a^e mod p with a in the Montgomery domain; out in the Montgomery domain. */
static void mont_pow_e(uint32_t out[NL], const uint32_t a[NL])
{
	uint32_t y[NL];
	uint32_t t[NL];

	memcpy(y, P256_ONE_M, sizeof(y));
	for (int bit = 253; bit >= 0; bit--) {
		mont_mul(t, y, y);
		memcpy(y, t, sizeof(y));
		if ((P256_E[bit / 32] >> (bit % 32)) & 1u) {
			mont_mul(t, y, a);
			memcpy(y, t, sizeof(y));
		}
	}
	memcpy(out, y, sizeof(y));
}

int ntl_p256_decompress(const uint8_t compressed[NTL_P256_COMPRESSED_LEN],
			uint8_t out[NTL_P256_UNCOMPRESSED_LEN])
{
	uint32_t *const x = g_x;
	uint32_t *const xm = g_xm;
	uint32_t *const x2 = g_x2;
	uint32_t *const x3 = g_x3;
	uint32_t *const three_x = g_three_x;
	uint32_t *const bm = g_bm;
	uint32_t *const rhs = g_rhs;
	uint32_t *const y = g_y;
	uint32_t *const y2 = g_y2;
	uint32_t *const t = g_t;
	const uint32_t *const one = P256_ONE;
	uint8_t prefix;

	if (compressed == NULL || out == NULL) {
		return NTL_ERR_PARAM;
	}
	prefix = compressed[0];
	if (prefix != 0x02u && prefix != 0x03u) {
		return NTL_ERR_FORMAT;
	}
	for (int i = 0; i < NL; i++) {
		const uint8_t *q = compressed + 1 + (NL - 1 - i) * 4;

		x[i] = ((uint32_t)q[0] << 24) | ((uint32_t)q[1] << 16) |
		       ((uint32_t)q[2] << 8) | (uint32_t)q[3];
	}
	if (fe_ge(x, P256_P)) {
		return NTL_ERR_FORMAT;
	}

	/* rhs = x^3 - 3x + b, in the Montgomery domain */
	mont_mul(xm, x, P256_R2);
	mont_mul(x2, xm, xm);
	mont_mul(x3, x2, xm);
	fe_add(three_x, xm, xm);
	fe_add(three_x, three_x, xm);
	mont_mul(bm, P256_B, P256_R2);
	fe_sub(rhs, x3, three_x);
	fe_add(rhs, rhs, bm);

	/* y = rhs^((p+1)/4); the point is on the curve iff y^2 == rhs */
	mont_pow_e(y, rhs);
	mont_mul(y2, y, y);
	if (!fe_equal(y2, rhs)) {
		return NTL_ERR_FORMAT;
	}

	/* back to the ordinary domain: y * 1 * R^-1 */
	mont_mul(t, y, one);
	if ((t[0] & 1u) != (uint32_t)(prefix & 1u)) {
		fe_neg(t, t);
	}

	out[0] = 0x04u;
	for (int i = 0; i < NL; i++) {
		uint8_t *q = out + 1 + (NL - 1 - i) * 4;

		q[0] = (uint8_t)(x[i] >> 24);
		q[1] = (uint8_t)(x[i] >> 16);
		q[2] = (uint8_t)(x[i] >> 8);
		q[3] = (uint8_t)x[i];
	}
	for (int i = 0; i < NL; i++) {
		uint8_t *q = out + 33 + (NL - 1 - i) * 4;

		q[0] = (uint8_t)(t[i] >> 24);
		q[1] = (uint8_t)(t[i] >> 16);
		q[2] = (uint8_t)(t[i] >> 8);
		q[3] = (uint8_t)t[i];
	}
	/* The working arrays are file-scope now (see the top of the file): clear
	 * the intermediates the way the automatic ones were cleared. */
	ntl_memzero(g_xm, sizeof(g_xm));
	ntl_memzero(g_x2, sizeof(g_x2));
	ntl_memzero(g_x3, sizeof(g_x3));
	ntl_memzero(g_three_x, sizeof(g_three_x));
	ntl_memzero(g_bm, sizeof(g_bm));
	ntl_memzero(g_rhs, sizeof(g_rhs));
	ntl_memzero(g_y, sizeof(g_y));
	ntl_memzero(g_y2, sizeof(g_y2));
	ntl_memzero(g_mont_a, sizeof(g_mont_a));
	ntl_memzero(g_mont_b, sizeof(g_mont_b));
	return NTL_OK;
}
