// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import io.github.maxamiri.link.protocol.Decoded
import io.github.maxamiri.link.protocol.DirectionalKeys
import io.github.maxamiri.link.protocol.KeyDerivation
import io.github.maxamiri.link.protocol.RegistryV2
import io.github.maxamiri.link.protocol.Role
import io.github.maxamiri.link.protocol.SessionKeys

/**
 * REQ-R-7, REQ-C-3, REQ-A-1: the registry lookup and the two keys of the pair (`K_BW`, `K_WB`),
 * over the decoded v2 binary registry and the device's own key ([OwnKey]).
 *
 * Spec 1.0.0: the registry the device holds can change by a signed registry update
 * (REQ-R-17): [replace] stores the new registry in one commit (REQ-R-18) through the optional
 * [persist] callback and swaps it in; [broadcastKeyOf] serves the broadcast key of the wired
 * entry (REQ-M-1).
 *
 * `keysFor(d)` is the entry `d` of the other role ([peerRole] — a wired entry for the battery
 * device, a battery entry for the wired device) and the HKDF key schedule of the shared secret
 * between that entry's public key and the own key (REQ-C-2, REQ-C-3): the registry, the curve
 * check, the decompression and the HKDF are the protocol core's ([KeyDerivation], [RegistryV2]);
 * this class only joins them. An entry of the own role, an absent ID or a public key the core
 * refuses gives null (REQ-R-7: a lookup "returns the entry only if it exists with the role the
 * caller needs").
 *
 * The result is cached per device ID: REQ-C-4 allows the keys to be stored, and the ECDH agreement
 * plus the HKDF are otherwise repeated on every ACK verification of a session and on every
 * exchange. The cache is per process and never written anywhere.
 *
 * Shared by both apps (`Common`).
 *
 * @param registry the provisioned registry
 * @param ownKey the device's own private key by handle
 * @param peerRole the role of the devices this device pairs with (the other role)
 * @param persist REQ-R-18: stores the new registry file in one commit, or null when this device
 *   keeps the registry it was provisioned with
 */
class RegistrySessionKeys(
    registry: RegistryV2,
    private val ownKey: OwnKey,
    private val peerRole: Role = Role.WIRED,
    private val persist: ((RegistryV2) -> Boolean)? = null,
) : SessionKeys {
    private var current: RegistryV2 = registry
    private val cached = HashMap<UInt, DirectionalKeys>()

    override fun registry(): RegistryV2 = current

    override fun replace(registry: RegistryV2): Boolean {
        if (persist != null && !persist.invoke(registry)) {
            return false
        }
        current = registry
        cached.clear()
        return true
    }

    override fun broadcastKeyOf(deviceId: UInt): ByteArray? = current.lookup(deviceId, Role.WIRED)?.broadcastKey

    override fun roleOf(deviceId: UInt): Role? = current.entries.firstOrNull { it.deviceId == deviceId }?.role

    override fun keysFor(deviceId: UInt): DirectionalKeys? {
        cached[deviceId]?.let { return it }
        val entry = current.lookup(deviceId, peerRole) ?: return null
        val z =
            when (val agreed = ownKey.agree(entry.publicKey)) {
                is Decoded.Ok -> agreed.value
                is Decoded.Err -> return null
            }
        val keys =
            when (val derived = KeyDerivation.directionalKeys(z)) {
                is Decoded.Ok -> derived.value
                is Decoded.Err -> return null
            }
        cached[deviceId] = keys
        return keys
    }
}
