/*
 * NTL protocol core — byte-order helpers and constant-time compare.
 * All multi-byte fields follow REQ-B-1 / DEF-2.
 */
#ifndef NTL_BYTES_H
#define NTL_BYTES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

uint16_t ntl_get_u16be(const uint8_t *p);
uint16_t ntl_get_u16le(const uint8_t *p);
uint32_t ntl_get_u32le(const uint8_t *p);
uint32_t ntl_get_u32be(const uint8_t *p);
uint64_t ntl_get_u64be(const uint8_t *p);
int32_t ntl_get_i32le(const uint8_t *p);

void ntl_put_u16be(uint8_t *p, uint16_t v);
void ntl_put_u16le(uint8_t *p, uint16_t v);
void ntl_put_u32le(uint8_t *p, uint32_t v);
void ntl_put_u32be(uint8_t *p, uint32_t v);
void ntl_put_u64be(uint8_t *p, uint64_t v);
void ntl_put_i32le(uint8_t *p, int32_t v);

/* True when a and b hold the same n octets; every octet is examined
 * whatever the values are (no early exit). */
bool ntl_ct_equal(const uint8_t *a, const uint8_t *b, size_t n);

/* Overwrite n octets of p with zero (secret material). */
void ntl_memzero(void *p, size_t n);

#endif /* NTL_BYTES_H */
