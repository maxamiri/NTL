// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

/**
 * The demo registry of spec 1.0.0 (version 5, 134 octets) as a parsed [RegistryV2], with its
 * entries' fields (`conformance.md` §3, TC-21). Values from `spec/scripts/ntl-vectors.json` and
 * `DEMO_REGISTRY_HEX` of `TestSupport.kt`.
 */
internal val DEMO_BROADCAST_KEY: ByteArray = hex("00112233445566778899aabbccddeeff")

internal val DEMO_SERVICE_UUID: ByteArray = hex("00112233445566778899aabbccddeeff")

internal val DEMO_WIRED_PUBLIC_KEY: ByteArray =
    hex("021c4e364de9b0dae6d5cfd5f1aee849548c982529a17187ef4144828db1154f24")

internal val DEMO_BATTERY_PUBLIC_KEY: ByteArray =
    hex("034081abe6356bd585b3fe8a764fe0c2fa5a3b3c232a8a041f9b9b2e4f092ba758")

/** The 24-octet broadcast payload of [record] under the demo broadcast key (REQ-M-1). */
internal fun demoPayload(record: LocationRecord): ByteArray = Advert.encodeWithKey(record, DEMO_BROADCAST_KEY).ok()

/** The demo registry of §3: version 5, the wired entry 101 and the battery entry 202. */
internal fun demoRegistry(): RegistryV2 =
    RegistryV2(
        5,
        listOf(
            RegistryEntry(101u, Role.WIRED, DEMO_WIRED_PUBLIC_KEY, DEMO_SERVICE_UUID, DEMO_BROADCAST_KEY),
            RegistryEntry(202u, Role.BATTERY, DEMO_BATTERY_PUBLIC_KEY, ByteArray(16), null),
        ),
    )
