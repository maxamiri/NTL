// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

/**
 * The release stub of the demo credentials: **empty on purpose**.
 *
 * The debug source set carries the demo registry and the demo private scalar of wired device 101
 * (SEC-14 test credentials); a release build must not contain them. This stub is what the release
 * variant compiles against: `NtlProvisioning.parse` refuses the empty strings, so an unprovisioned
 * release build starts no session and logs why (REQ-R-11).
 */
object DemoCredentials {
    /** No device ID in a release build. */
    const val DEVICE_ID: String = ""

    /** No private scalar in a release build. */
    const val PRIVATE_KEY: String = ""

    /** No registry in a release build. */
    const val REGISTRY: String = ""

    /** No platform public key in a release build. */
    const val PLATFORM_KEY: String = ""
}
