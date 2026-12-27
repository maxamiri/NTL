/*
 * The registry file the firmware is provisioned with (the demo registry
 * of TC-21; see app_demo_registry.c). A deployment installs its own file here
 * (REQ-R-11).
 */
#ifndef APP_DEMO_REGISTRY_H
#define APP_DEMO_REGISTRY_H

#include <stddef.h>
#include <stdint.h>

extern const uint8_t app_provisioned_registry[];
extern const size_t app_provisioned_registry_len;

/* This device's own private scalar (32 octets). the demo private key of
 * the role's device of TC-3 (wired 101 or battery 202), test credentials
 * (SEC-14). A deployment provisions its own key out of band. */
extern const uint8_t app_provisioned_private_key[32];

/* The platform's public key this image is provisioned with (REQ-R-14), the
 * 33-octet compressed point of the P-256 signing key: the demo platform key of
 * the vectors (conformance.md TC-3; V_PLATFORM_PUB of ntl_vectors.c), test
 * credentials (SEC-14). written to the store at a first start, when
 * the store holds no platform key (app_keys_init(), app_keys_provision()). */
extern const uint8_t app_provisioned_platform_key[33];

#endif /* APP_DEMO_REGISTRY_H */
