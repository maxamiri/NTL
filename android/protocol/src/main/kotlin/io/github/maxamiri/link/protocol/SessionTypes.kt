// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

/**
 * The role octet of a registry entry (DEF-R-2, §4.2): `0` wired device, `1` battery device.
 *
 * @property value the octet on the wire and in the registry
 */
enum class Role(
    val value: Int,
) {
    /** The wired device (sink): broadcasts, hosts the GATT server, serves the fetch. */
    WIRED(0),

    /** The battery device (tag): listens, pushes its payload, reads the fetched data. */
    BATTERY(1),
}

/**
 * REQ-A-16, REQ-R-18: the registry a device holds, with the atomic commit of an applied change.
 *
 * A signed change is stored together with its version in one commit (REQ-R-18): [replace] either
 * stores the whole new registry or fails, and after a power loss the device holds the old or the
 * new one.
 */
interface RegistryKeeper {
    /**
     * The registry the device holds now.
     *
     * @return the registry
     */
    fun registry(): RegistryV2

    /**
     * REQ-R-18: stores [registry] in one atomic write and returns only after it is durable.
     *
     * @param registry the new registry (its header carries the new version)
     * @return true if it is durable, false if the store failed
     */
    fun replace(registry: RegistryV2): Boolean
}

/**
 * What a session needs from the provisioned registry and the key agreement (REQ-A-1, REQ-R-7):
 * the role of a device ID, the two directional keys of the pair, the broadcast key of a wired
 * device and the registry itself.
 */
interface SessionKeys : RegistryKeeper {
    /**
     * REQ-R-7: the role of [deviceId] in the registry, or null if the device is absent.
     *
     * @param deviceId the device ID
     * @return the role, or null
     */
    fun roleOf(deviceId: UInt): Role?

    /**
     * The two keys of the pair with [deviceId] (REQ-C-3), or null if the device is absent or its
     * public key is not valid (REQ-C-1).
     *
     * @param deviceId the other device's ID
     * @return the keys, or null
     */
    fun keysFor(deviceId: UInt): DirectionalKeys?

    /**
     * REQ-M-1: the `broadcastKey` of the wired device [deviceId], or null when the ID is absent or
     * its entry is a battery entry.
     *
     * @param deviceId the wired device ID
     * @return the 16-octet `K_bc`, or null
     */
    fun broadcastKeyOf(deviceId: UInt): ByteArray?

    /**
     * The device's own registry version (DEF-R-3): the version in the registry it holds.
     *
     * @return the u16 registry version
     */
    fun registryVersion(): Int = registry().version
}

/**
 * A time source in milliseconds (monotonic). The protocol core never reads a system clock
 * directly; the platform adapter supplies one.
 */
fun interface Clock {
    /** The current time in milliseconds. */
    fun nowMs(): Long
}

/**
 * REQ-A-1, DEF-4: the wired device's clock in seconds since 1970-01-01T00:00:00Z, u32 on the air.
 * The protocol asks nothing else of it: the time of a broadcast is the value
 * the clock gives at the moment the broadcast is built.
 */
fun interface EpochClock {
    /** Seconds since 1970-01-01T00:00:00Z (DEF-4). */
    fun nowSeconds(): ULong
}

/**
 * REQ-R-8: the 16-bit serial-number comparison of RFC 1982 §3.2 used for the registry version:
 * [candidate] is newer than [current] iff `(candidate − current) mod 2^16` is in `1..2^15 − 1`;
 * equality and exactly `2^15` are not newer.
 *
 * @param candidate the version to test
 * @param current the version the device holds
 * @return true if [candidate] is strictly newer
 */
fun isNewerRegistryVersion(
    candidate: Int,
    current: Int,
): Boolean {
    val difference = ((candidate and 0xFFFF) - (current and 0xFFFF)) and 0xFFFF
    return difference != 0 && difference < 0x8000
}
