// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import io.github.maxamiri.link.protocol.Role
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * the runtime permissions of the two roles by API level, the
 * "ask only for what is missing" rule and the text of a refusal.
 */
class NtlPermissionsTest {
    @Test
    fun theBatteryRoleAsksForTheLegacyPermissionsAndLocationBelowApi31() {
        assertEquals(
            listOf(
                NtlPermissions.BLUETOOTH,
                NtlPermissions.ACCESS_FINE_LOCATION,
                NtlPermissions.ACCESS_COARSE_LOCATION,
            ),
            NtlPermissions.required(Role.BATTERY, 26),
        )
        assertEquals(
            listOf(
                NtlPermissions.BLUETOOTH,
                NtlPermissions.ACCESS_FINE_LOCATION,
                NtlPermissions.ACCESS_COARSE_LOCATION,
            ),
            NtlPermissions.required(Role.BATTERY, 30),
        )
    }

    @Test
    fun theBatteryRoleAsksForNoLocationFromApi31() {
        assertEquals(
            listOf(NtlPermissions.BLUETOOTH_SCAN, NtlPermissions.BLUETOOTH_CONNECT),
            NtlPermissions.required(Role.BATTERY, 31),
        )
        assertEquals(
            listOf(NtlPermissions.BLUETOOTH_SCAN, NtlPermissions.BLUETOOTH_CONNECT),
            NtlPermissions.required(Role.BATTERY, 32),
        )
    }

    @Test
    fun theBatteryRoleAddsTheNotificationPermissionFromApi33() {
        assertEquals(
            listOf(
                NtlPermissions.BLUETOOTH_SCAN,
                NtlPermissions.BLUETOOTH_CONNECT,
                NtlPermissions.POST_NOTIFICATIONS,
            ),
            NtlPermissions.required(Role.BATTERY, 33),
        )
        assertEquals(NtlPermissions.required(Role.BATTERY, 33), NtlPermissions.required(Role.BATTERY, 34))
    }

    @Test
    fun theBatteryRoleNeverAsksToAdvertise() {
        for (sdk in 26..34) {
            assertFalse(NtlPermissions.required(Role.BATTERY, sdk).contains(NtlPermissions.BLUETOOTH_ADVERTISE))
        }
    }

    @Test
    fun theWiredRoleAsksForThePositionOnEveryApiLevel() {
        for (sdk in 26..34) {
            assertTrue(NtlPermissions.required(Role.WIRED, sdk).contains(NtlPermissions.ACCESS_FINE_LOCATION))
        }
    }

    @Test
    fun theWiredRoleAsksToAdvertiseFromApi31AndNeverToScan() {
        assertEquals(
            listOf(
                NtlPermissions.ACCESS_FINE_LOCATION,
                NtlPermissions.ACCESS_COARSE_LOCATION,
                NtlPermissions.BLUETOOTH_ADVERTISE,
                NtlPermissions.BLUETOOTH_CONNECT,
            ),
            NtlPermissions.required(Role.WIRED, 31),
        )
        for (sdk in 26..34) {
            assertFalse(NtlPermissions.required(Role.WIRED, sdk).contains(NtlPermissions.BLUETOOTH_SCAN))
        }
    }

    @Test
    fun theLegacyWiredRoleAsksForBluetoothAndNoAdmin() {
        assertEquals(
            listOf(
                NtlPermissions.ACCESS_FINE_LOCATION,
                NtlPermissions.ACCESS_COARSE_LOCATION,
                NtlPermissions.BLUETOOTH,
            ),
            NtlPermissions.required(Role.WIRED, 30),
        )
        assertFalse(NtlPermissions.required(Role.WIRED, 30).contains(NtlPermissions.BLUETOOTH_ADMIN))
    }

    @Test
    fun onlyTheMissingPermissionsAreAskedFor() {
        val required = NtlPermissions.required(Role.BATTERY, 33)
        val held = setOf(required[0], NtlPermissions.POST_NOTIFICATIONS)
        assertEquals(listOf(required[1]), NtlPermissions.missing(required) { it in held })
        assertEquals(required, NtlPermissions.missing(required) { false })
        assertEquals(emptyList<String>(), NtlPermissions.missing(required) { true })
    }

    @Test
    fun theRadioPermissionsExcludeTheNotificationPermission() {
        assertEquals(
            listOf(NtlPermissions.BLUETOOTH_SCAN, NtlPermissions.BLUETOOTH_CONNECT),
            NtlPermissions.radio(Role.BATTERY, 33),
        )
        assertEquals(
            listOf(
                NtlPermissions.ACCESS_FINE_LOCATION,
                NtlPermissions.ACCESS_COARSE_LOCATION,
                NtlPermissions.BLUETOOTH,
            ),
            NtlPermissions.radio(Role.WIRED, 30),
        )
    }

    @Test
    fun aRefusalNamesThePermissionsAndSaysTheRadioIsUnavailable() {
        val line = NtlPermissions.denied(listOf(NtlPermissions.BLUETOOTH_SCAN, NtlPermissions.BLUETOOTH_CONNECT))
        assertEquals(
            "permission denied: BLUETOOTH_SCAN, BLUETOOTH_CONNECT; the radio is unavailable until granted (REQ-S-4 RADIO)",
            line,
        )
    }
}
