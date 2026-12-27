// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import io.github.maxamiri.link.protocol.DecodeError
import io.github.maxamiri.link.protocol.Decoded
import io.github.maxamiri.link.protocol.RegistryV2
import io.github.maxamiri.link.protocol.Role
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The provisioning of a device (REQ-A-1, REQ-R-1, REQ-R-11, REQ-R-13), shared by both apps
 * : the registry file of conformance.md §3 and the own private scalar,
 * parsed from the extras of a debug build; the own entry must have the role of the device.
 */
class NtlProvisioningTest {
    @Test
    fun theDemoCredentialsParse() {
        val parsed = parse(SharedTestData.BATTERY_ID, SharedTestData.REGISTRY, SharedTestData.BATTERY_SCALAR, Role.BATTERY)
        assertEquals(202u, parsed.deviceId)
        assertEquals(5, parsed.registry.version)
        assertEquals(2, parsed.registry.entries.size)
        assertEquals(32, parsed.privateScalar.size)
        assertEquals(101u, parsed.registry.entries[0].deviceId)
        assertEquals(Role.WIRED, parsed.registry.entries[0].role)
        assertEquals(202u, parsed.registry.entries[1].deviceId)
        assertEquals(Role.BATTERY, parsed.registry.entries[1].role)
    }

    @Test
    fun theWiredDeviceIsProvisionedWithItsOwnRoleAndScalar() {
        val parsed =
            parse(SharedTestData.WIRED_ID_TEXT, SharedTestData.REGISTRY, SharedTestData.WIRED_SCALAR, Role.WIRED)
        assertEquals(101u, parsed.deviceId)
        assertEquals(Role.WIRED, parsed.registry.entries[0].role)
        assertEquals(SharedTestData.WIRED_SCALAR, parsed.privateScalar.joinToString("") { "%02x".format(it) })
    }

    @Test
    fun theRoleParameterDefaultsToTheBatteryDevice() {
        // The battery app calls parse without the role (its behaviour is unchanged).
        val parsed = parse(SharedTestData.BATTERY_ID, SharedTestData.REGISTRY, SharedTestData.BATTERY_SCALAR, Role.BATTERY)
        val defaulted = NtlProvisioning.parse(SharedTestData.BATTERY_ID, SharedTestData.REGISTRY, SharedTestData.BATTERY_SCALAR)
        assertTrue(defaulted is Decoded.Ok)
        assertEquals(parsed.deviceId, (defaulted as Decoded.Ok).value.deviceId)
    }

    @Test
    fun hexIsAcceptedInEitherCaseAndWithSeparators() {
        val plain = NtlProvisioning.hexToBytes("4e544c52")
        val upper = NtlProvisioning.hexToBytes("4E544C52")
        val spaced = NtlProvisioning.hexToBytes("4e 54:4c-52")
        assertTrue(plain is Decoded.Ok)
        assertTrue(upper is Decoded.Ok)
        assertTrue(spaced is Decoded.Ok)
        assertEquals("NTLR", String((plain as Decoded.Ok).value, Charsets.US_ASCII))
        assertEquals(plain.value.toList(), (upper as Decoded.Ok).value.toList())
        assertEquals(plain.value.toList(), (spaced as Decoded.Ok).value.toList())
    }

    @Test
    fun oddLengthIsRefused() {
        assertError(DecodeError.BAD_FORMAT, NtlProvisioning.hexToBytes("4e5"))
    }

    @Test
    fun aNonHexCharacterIsRefused() {
        assertError(DecodeError.BAD_FORMAT, NtlProvisioning.hexToBytes("4eZZ"))
    }

    @Test
    fun anEmptyRegistryIsRefused() {
        assertParseError(DecodeError.MISSING_FIELD, SharedTestData.BATTERY_ID, "", SharedTestData.BATTERY_SCALAR)
    }

    @Test
    fun aMissingDeviceIdIsRefused() {
        assertParseError(DecodeError.MISSING_FIELD, null, SharedTestData.REGISTRY, SharedTestData.BATTERY_SCALAR)
    }

    @Test
    fun aDeviceIdOfZeroIsRefused() {
        assertParseError(DecodeError.BAD_VALUE, "0", SharedTestData.REGISTRY, SharedTestData.BATTERY_SCALAR)
    }

    @Test
    fun aDeviceIdThatIsNotDecimalIsRefused() {
        assertParseError(DecodeError.BAD_VALUE, "20a", SharedTestData.REGISTRY, SharedTestData.BATTERY_SCALAR)
    }

    @Test
    fun aWiredDeviceIdIsNotABatteryEntry() {
        // REQ-R-13: the own entry must be a battery entry for the battery role; wired 101 is not.
        assertParseError(DecodeError.BAD_VALUE, "101", SharedTestData.REGISTRY, SharedTestData.BATTERY_SCALAR)
    }

    @Test
    fun aBatteryDeviceIdIsNotAWiredEntry() {
        // the same rule for the wired role: battery 202 is not a wired entry.
        assertError(
            DecodeError.BAD_VALUE,
            NtlProvisioning.parse(
                SharedTestData.BATTERY_ID,
                SharedTestData.REGISTRY,
                SharedTestData.BATTERY_SCALAR,
                Role.WIRED,
            ),
        )
    }

    @Test
    fun aDeviceIdAbsentFromTheRegistryIsRefused() {
        assertParseError(DecodeError.BAD_VALUE, "303", SharedTestData.REGISTRY, SharedTestData.BATTERY_SCALAR)
    }

    @Test
    fun aRegistryWithAWrongMagicIsRefused() {
        val broken = "00" + SharedTestData.REGISTRY.substring(2)
        assertParseError(DecodeError.BAD_FORMAT, SharedTestData.BATTERY_ID, broken, SharedTestData.BATTERY_SCALAR)
    }

    @Test
    fun aTruncatedRegistryIsRefused() {
        val truncated = SharedTestData.REGISTRY.substring(0, SharedTestData.REGISTRY.length - 4)
        assertParseError(DecodeError.BAD_LENGTH, SharedTestData.BATTERY_ID, truncated, SharedTestData.BATTERY_SCALAR)
    }

    @Test
    fun aScalarOfTheWrongLengthIsRefused() {
        assertParseError(
            DecodeError.BAD_LENGTH,
            SharedTestData.BATTERY_ID,
            SharedTestData.REGISTRY,
            SharedTestData.BATTERY_SCALAR.substring(2),
        )
    }

    @Test
    fun aMissingScalarIsRefused() {
        assertParseError(DecodeError.MISSING_FIELD, SharedTestData.BATTERY_ID, SharedTestData.REGISTRY, null)
    }

    @Test
    fun theRegistryDecodesToTheSameObjectAsTheCore() {
        val parsed = parse(SharedTestData.BATTERY_ID, SharedTestData.REGISTRY, SharedTestData.BATTERY_SCALAR, Role.BATTERY)
        val bytes = (NtlProvisioning.hexToBytes(SharedTestData.REGISTRY) as Decoded.Ok).value
        val core = (RegistryV2.decode(bytes) as Decoded.Ok).value
        assertEquals(core, parsed.registry)
    }

    private fun parse(
        deviceId: String?,
        registry: String?,
        scalar: String?,
        role: Role,
    ): NtlProvisioning =
        when (val parsed = NtlProvisioning.parse(deviceId, registry, scalar, role)) {
            is Decoded.Ok -> parsed.value
            is Decoded.Err -> throw AssertionError("parse refused: ${parsed.error} ${parsed.detail}")
        }

    private fun assertError(
        error: DecodeError,
        result: Decoded<*>,
    ) {
        assertTrue("expected $error, got $result", result is Decoded.Err && result.error == error)
    }

    private fun assertParseError(
        error: DecodeError,
        deviceId: String?,
        registry: String?,
        scalar: String?,
    ) {
        assertError(error, NtlProvisioning.parse(deviceId, registry, scalar))
    }
}
