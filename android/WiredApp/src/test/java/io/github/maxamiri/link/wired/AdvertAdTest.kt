// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import io.github.maxamiri.link.protocol.Advert
import io.github.maxamiri.link.protocol.Decoded
import io.github.maxamiri.link.protocol.LocationRecord
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * REQ-M-2, REQ-G-16: the 31 octets of the legacy advertising data — the Flags AD `02 01 06`, the
 * one manufacturer AD structure of company `0xFFFF` (`1B FF FF FF`) and the 24-octet payload of the
 * core's encoder. The payload is the conformance vector TC-11 (wired 101, time 1767225600,
 * -393176 / 173840, `K_bc = 00112233…`), so the test pins the octets the Nordic reference
 * (`ntl_adv.c`, `ntl_ad_encode`) puts on the air.
 */
class AdvertAdTest {
    private val broadcastKey = hex(DemoTestData.BROADCAST_KEY)

    @Test
    fun theThirtyOneOctetsAreTheFlagsAndTheOneManufacturerStructure() {
        val record = LocationRecord(101u, 1767225600u, DemoTestData.DEMO_LATITUDE_E4, DemoTestData.DEMO_LONGITUDE_E4)
        val payload = (Advert.encodeWithKey(record, broadcastKey) as Decoded.Ok).value
        // TC-11 of conformance.md: MAC8 d29a03ad1e01cc13, the 24-octet payload as printed there.
        assertEquals("6500000000b955692800faff10a70200d2f054be9b525df0", payload.toHex())

        val ad = AdvertAd.build(payload)
        assertEquals(31, ad.size)
        assertEquals("0201061bffff", ad.copyOfRange(0, 6).toHex())
        assertEquals("ff", ad.copyOfRange(6, 7).toHex())
        assertEquals("0201061bffffff" + payload.toHex(), ad.toHex())
        assertArrayEquals(payload, AdvertAd.payloadOf(ad))
    }

    @Test
    fun theCompanyIdentifierIsTheNtlOne() {
        assertEquals(0xFFFF, AdvertAd.COMPANY_ID)
        assertEquals(31, AdvertAd.LENGTH)
        assertEquals(7, AdvertAd.PAYLOAD_OFFSET)
    }

    @Test
    fun theManufacturerAdStructureIsTheOneOfTheCore() {
        // REQ-M-2: `Advert.adStructure(payload24)` is the 28-octet manufacturer
        // AD structure `1B FF FF FF || payload`; the 31 octets are the Flags AD and that structure.
        val record = LocationRecord(101u, 1767225600u, DemoTestData.DEMO_LATITUDE_E4, DemoTestData.DEMO_LONGITUDE_E4)
        val payload = (Advert.encodeWithKey(record, broadcastKey) as Decoded.Ok).value
        val structure = (Advert.adStructure(payload) as Decoded.Ok).value
        assertEquals(28, structure.size)
        assertArrayEquals(AdvertAd.MANUFACTURER_HEADER + payload, structure)
        assertArrayEquals(AdvertAd.FLAGS + structure, AdvertAd.build(payload))
    }

    @Test(expected = IllegalArgumentException::class)
    fun aPayloadOfAnotherLengthIsRefused() {
        AdvertAd.build(ByteArray(16))
    }

    @Test(expected = IllegalArgumentException::class)
    fun anAdOfAnotherLengthHasNoPayload() {
        AdvertAd.payloadOf(ByteArray(30))
    }

    private fun hex(text: String): ByteArray {
        val out = ByteArray(text.length / 2)
        for (index in out.indices) {
            out[index] = text.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
        return out
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
}
