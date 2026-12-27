// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

/**
 * The demo credentials of the public repository — **test credentials, SEC-14, REQ-R-11**: wired
 * device 101 and the 134-octet demo registry of conformance.md §3 (TC-21: wired device 101 with
 * registry version 5, broadcast key `2b7e1516…`; battery device 202). The private scalar of wired
 * device 101 is the one of `nordic/src/app_demo_registry.c` (TC-3).
 *
 * This file exists **only in the debug source set** (`src/debug/java`). The release source set has
 * a stub with empty strings, so a release build carries no key and no registry: it is provisioned
 * out of band (REQ-R-11) and refuses to start before that.
 */
object DemoCredentials {
    /** The own device ID, wired device 101 of the demo registry. */
    const val DEVICE_ID: String = "101"

    /** The own private scalar of wired device 101 of the 1.0.0 vectors (test credentials). */
    const val PRIVATE_KEY: String = "000000001a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5"

    /** The demo registry of spec 1.0.0 (version 5, `broadcastKey` of V2), 134 octets, hex. */
    val REGISTRY: String =
        listOf(
            "4e544c520200000500020000006500021c4e364de9b0dae6d5cfd5f1aee84954",
            "8c982529a17187ef4144828db1154f2400112233445566778899aabbccddeeff",
            "00112233445566778899aabbccddeeff000000ca01034081abe6356bd585b3fe",
            "8a764fe0c2fa5a3b3c232a8a041f9b9b2e4f092ba75800000000000000000000",
            "000000000000",
        ).joinToString("")

    /** REQ-R-14: the platform's public key of the 1.0.0 vectors (test credential). */
    const val PLATFORM_KEY: String = "03bd629835defd5cb0f5470b7c8e34147b2baa6f2fdb61ce578f271c921b9f48f7"
}
