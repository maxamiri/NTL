// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

/**
 * The registry unit of §4: the binary codec of DEF-R-1 and DEF-R-2 with the validation of
 * REQ-R-1 … REQ-R-6 (TC-11, TC-21) as [decodeV2]. The version comparison of REQ-R-8 is
 * [isNewerRegistryVersion].
 */
object Registry {
    /**
     * Decodes a binary registry file (DEF-R-1, DEF-R-2): the header, the entries, and the
     * validation of REQ-R-1 … REQ-R-6 on the whole file (TC-11, TC-21). The codec is
     * [RegistryV2.decode].
     *
     * @param bytes the octets of the file
     * @return the registry, or the reason it was refused
     */
    fun decodeV2(bytes: ByteArray): Decoded<RegistryV2> = RegistryV2.decode(bytes)
}
