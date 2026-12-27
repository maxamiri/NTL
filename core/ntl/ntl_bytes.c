/* NTL protocol core — byte-order helpers and constant-time compare. */

#include "ntl_bytes.h"

#include <string.h>

uint16_t ntl_get_u16be(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

uint16_t ntl_get_u16le(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

uint32_t ntl_get_u32le(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
	       ((uint32_t)p[3] << 24);
}

uint32_t ntl_get_u32be(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

uint64_t ntl_get_u64be(const uint8_t *p)
{
	uint64_t v = 0;

	for (size_t i = 0; i < 8; i++) {
		v = (v << 8) | (uint64_t)p[i];
	}
	return v;
}

int32_t ntl_get_i32le(const uint8_t *p)
{
	uint32_t u = ntl_get_u32le(p);
	int32_t v;

	memcpy(&v, &u, sizeof(v));
	return v;
}

void ntl_put_u16be(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)(v & 0xffu);
}

void ntl_put_u16le(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
}

void ntl_put_u32le(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

void ntl_put_u32be(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)((v >> 24) & 0xffu);
	p[1] = (uint8_t)((v >> 16) & 0xffu);
	p[2] = (uint8_t)((v >> 8) & 0xffu);
	p[3] = (uint8_t)(v & 0xffu);
}

void ntl_put_u64be(uint8_t *p, uint64_t v)
{
	for (size_t i = 0; i < 8; i++) {
		p[7 - i] = (uint8_t)((v >> (8 * i)) & 0xffu);
	}
}

void ntl_put_i32le(uint8_t *p, int32_t v)
{
	uint32_t u;

	memcpy(&u, &v, sizeof(u));
	ntl_put_u32le(p, u);
}

bool ntl_ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
	volatile uint8_t acc = 0;

	if (a == NULL || b == NULL) {
		return false;
	}
	for (size_t i = 0; i < n; i++) {
		acc = (uint8_t)(acc | (uint8_t)(a[i] ^ b[i]));
	}
	return acc == 0;
}

void ntl_memzero(void *p, size_t n)
{
	volatile uint8_t *q = (volatile uint8_t *)p;

	if (q == NULL) {
		return;
	}
	while (n-- > 0) {
		*q++ = 0;
	}
}
