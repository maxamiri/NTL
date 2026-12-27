// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

/**
 * TC-13 (T11): the broadcast code of REQ-M-1 (`code` = the first 8 octets of the AES-128-CMAC
 * of the 16-octet record) and the CMAC self-check against NIST SP 800-38B Appendix D.1.
 *
 * At spec 1.0.0 the demo broadcast key is `00112233445566778899aabbccddeeff` and the record of the
 * vectors is `6500000000b955692800faff10a70200` (time 1767225600, latitude −393176, longitude
 * 173840); the CMAC is `d2f054be9b525df00a0112916b66d91e` and its first 8 octets are the code of
 * vector V2's `broadcast`. The four SP 800-38B examples use the standard's own key.
 */
class Tc13BroadcastMacTest {
    private val broadcastKey = hex("00112233445566778899aabbccddeeff")
    private val sp800Key = hex("2b7e151628aed2a6abf7158809cf4f3c")
    private val record16 = hex("6500000000b955692800faff10a70200")
    private val payload24 = hex("6500000000b955692800faff10a70200d2f054be9b525df0")
    private val locationRecord = LocationRecord(101u, 1767225600u, -393176, 173840)

    @Test
    fun tc13_cmacSelfCheckExample1_emptyMessage() {
        assertEquals("bb1d6929e95937287fa37d129b756746", Cmac.mac(sp800Key, ByteArray(0)).ok().toHex())
    }

    @Test
    fun tc13_cmacSelfCheckExample2_oneBlock() {
        val message = hex("6bc1bee22e409f96e93d7e117393172a")
        assertEquals("070a16b46b4d4144f79bdd9dd04a287c", Cmac.mac(sp800Key, message).ok().toHex())
    }

    @Test
    fun tc13_cmacSelfCheckExample3_paddedLastBlock() {
        val message =
            hex(
                "6bc1bee22e409f96e93d7e117393172a" +
                    "ae2d8a571e03ac9c9eb76fac45af8e51" +
                    "30c81c46a35ce411",
            )
        assertEquals("dfa66747de9ae63030ca32611497c827", Cmac.mac(sp800Key, message).ok().toHex())
    }

    @Test
    fun tc13_cmacSelfCheckExample4_fourBlocks() {
        val message =
            hex(
                "6bc1bee22e409f96e93d7e117393172a" +
                    "ae2d8a571e03ac9c9eb76fac45af8e51" +
                    "30c81c46a35ce411e5fbc1191a0a52ef" +
                    "f69f2445df4f9b17ad2b417be66c3710",
            )
        assertEquals("51f0bebf7e3b9d92fc49741779363cfe", Cmac.mac(sp800Key, message).ok().toHex())
    }

    @Test
    fun tc13_theFullCmacOfTheRecord() {
        assertEquals(
            "d2f054be9b525df00a0112916b66d91e",
            Cmac.mac(broadcastKey, record16).ok().toHex(),
        )
    }

    @Test
    fun tc13_mac8IsTheFirstEightOctetsOfTheCmac() {
        assertEquals("d2f054be9b525df0", Cmac.mac8(broadcastKey, record16).ok().toHex())
        assertArrayEquals(
            Cmac.mac(broadcastKey, record16).ok().copyOf(8),
            Cmac.mac8(broadcastKey, record16).ok(),
        )
    }

    @Test
    fun tc13_advertMac8IsTheCmacOfTheSixteenOctetRecord() {
        assertArrayEquals(hex("d2f054be9b525df0"), Advert.code(broadcastKey, record16).ok())
    }

    @Test
    fun tc13_theBroadcastPayloadIsTheRecordFollowedByMac8() {
        val payload = Advert.encodeWithKey(locationRecord, broadcastKey).ok()
        assertEquals(24, payload.size)
        assertArrayEquals(payload24, payload)
        assertArrayEquals(record16, Advert.encodeRecord(locationRecord))
        assertArrayEquals(hex("d2f054be9b525df0"), payload.copyOfRange(16, 24))
    }

    @Test
    fun tc13_thePayloadDecodesToTheRecordAndItsMac8() {
        val decoded = Advert.decode(payload24).ok()
        assertEquals(locationRecord, decoded.record)
        assertArrayEquals(hex("d2f054be9b525df0"), decoded.code)
        assertArrayEquals(payload24, Advert.encodeWithKey(decoded.record, broadcastKey).ok())
    }

    @Test
    fun tc13_anotherKeyGivesAnotherMac8() {
        val otherKey = hex("000102030405060708090a0b0c0d0e0f")
        assertFalse(
            Advert
                .code(otherKey, record16)
                .ok()
                .contentEquals(Advert.code(broadcastKey, record16).ok()),
        )
    }

    @Test
    fun tc13_mac8RefusesAnotherRecordLength() {
        assertEquals(DecodeError.BAD_LENGTH, Advert.code(broadcastKey, ByteArray(15)).err())
        assertEquals(DecodeError.BAD_LENGTH, Advert.code(broadcastKey, ByteArray(17)).err())
        assertEquals(DecodeError.BAD_LENGTH, Advert.code(ByteArray(15), record16).err())
    }

    @Test
    fun tc13_cmacRefusesAKeyThatIsNotSixteenOctets() {
        assertEquals(DecodeError.BAD_LENGTH, Cmac.mac(ByteArray(0), record16).err())
        assertEquals(DecodeError.BAD_LENGTH, Cmac.mac(ByteArray(15), record16).err())
        assertEquals(DecodeError.BAD_LENGTH, Cmac.mac(ByteArray(17), record16).err())
    }
}
