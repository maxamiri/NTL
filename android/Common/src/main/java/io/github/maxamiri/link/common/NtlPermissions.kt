// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.common

import io.github.maxamiri.link.protocol.Role

/**
 * the runtime permissions of the two roles, by API level, in one
 * place. The manifests declare the same sets (`BatteryApp/src/main/AndroidManifest.xml`,
 * `WiredApp/src/main/AndroidManifest.xml`) — the legacy permissions and the location permission of
 * the battery role with `maxSdkVersion="30"`, `BLUETOOTH_SCAN` of the battery role with
 * `neverForLocation` — and the activities ask at run time for **only the ones that are missing**.
 *
 * | Role | API 26–30 | API 31–32 | API 33+ |
 * |---|---|---|---|
 * | battery | `BLUETOOTH`, `ACCESS_FINE_LOCATION`, `ACCESS_COARSE_LOCATION` | `BLUETOOTH_SCAN`, `BLUETOOTH_CONNECT` | + `POST_NOTIFICATIONS` |
 * | wired | `BLUETOOTH`, `ACCESS_FINE_LOCATION`, `ACCESS_COARSE_LOCATION` | `BLUETOOTH_ADVERTISE`, `BLUETOOTH_CONNECT`, `ACCESS_FINE_LOCATION`, `ACCESS_COARSE_LOCATION` | + `POST_NOTIFICATIONS` |
 *
 * (`BLUETOOTH_ADMIN` is a normal permission: declared with `maxSdkVersion="30"`, never asked for
 * at run time. The wired role has no `BLUETOOTH_SCAN`: it never scans. The battery role has no
 * `BLUETOOTH_ADVERTISE`: it never advertises.)
 *
 * A refusal is not a crash: the activity logs [denied] and shows it; the service starts, finds the
 * radio unavailable and a submission reports `RADIO` (REQ-S-4 `any state`).
 *
 * Pure: the permission names are strings, so the unit tests check the table on the JVM
 * (`NtlPermissionsTest`).
 */
object NtlPermissions {
    /** `android.Manifest.permission.BLUETOOTH` (normal; API 30 and below). */
    const val BLUETOOTH: String = "android.permission.BLUETOOTH"

    /** `android.Manifest.permission.BLUETOOTH_ADMIN` (normal; API 30 and below). */
    const val BLUETOOTH_ADMIN: String = "android.permission.BLUETOOTH_ADMIN"

    /** `android.Manifest.permission.BLUETOOTH_SCAN` (dangerous; API 31+, battery only). */
    const val BLUETOOTH_SCAN: String = "android.permission.BLUETOOTH_SCAN"

    /** `android.Manifest.permission.BLUETOOTH_CONNECT` (dangerous; API 31+). */
    const val BLUETOOTH_CONNECT: String = "android.permission.BLUETOOTH_CONNECT"

    /** `android.Manifest.permission.BLUETOOTH_ADVERTISE` (dangerous; API 31+, wired only). */
    const val BLUETOOTH_ADVERTISE: String = "android.permission.BLUETOOTH_ADVERTISE"

    /** `android.Manifest.permission.ACCESS_FINE_LOCATION` (dangerous). */
    const val ACCESS_FINE_LOCATION: String = "android.permission.ACCESS_FINE_LOCATION"

    /** `android.Manifest.permission.ACCESS_COARSE_LOCATION` (dangerous; with FINE, Android 12 rule). */
    const val ACCESS_COARSE_LOCATION: String = "android.permission.ACCESS_COARSE_LOCATION"

    /** `android.Manifest.permission.POST_NOTIFICATIONS` (dangerous; API 33+). */
    const val POST_NOTIFICATIONS: String = "android.permission.POST_NOTIFICATIONS"

    /** API 31, Android 12 (`Build.VERSION_CODES.S`). */
    const val API_S: Int = 31

    /** API 33, Android 13 (`Build.VERSION_CODES.TIRAMISU`). */
    const val API_TIRAMISU: Int = 33

    /**
     * The runtime permissions of [role] at [sdkInt].
     *
     * @param role the role of the app
     * @param sdkInt the API level (`Build.VERSION.SDK_INT`)
     * @return the permissions the app asks for, in the order the dialog lists them
     */
    fun required(
        role: Role,
        sdkInt: Int,
    ): List<String> {
        val permissions = ArrayList<String>()
        when (role) {
            Role.BATTERY -> {
                if (sdkInt >= API_S) {
                    permissions.add(BLUETOOTH_SCAN)
                    permissions.add(BLUETOOTH_CONNECT)
                } else {
                    permissions.add(BLUETOOTH)
                    permissions.add(ACCESS_FINE_LOCATION)
                    permissions.add(ACCESS_COARSE_LOCATION)
                }
            }
            Role.WIRED -> {
                permissions.add(ACCESS_FINE_LOCATION)
                permissions.add(ACCESS_COARSE_LOCATION)
                if (sdkInt >= API_S) {
                    permissions.add(BLUETOOTH_ADVERTISE)
                    permissions.add(BLUETOOTH_CONNECT)
                } else {
                    permissions.add(BLUETOOTH)
                }
            }
        }
        if (sdkInt >= API_TIRAMISU) {
            permissions.add(POST_NOTIFICATIONS)
        }
        return permissions
    }

    /**
     * The permissions of [role] without which the radio is unavailable (REQ-S-4 `any state`); the
     * notification permission is not one of them.
     *
     * @param role the role of the app
     * @param sdkInt the API level
     * @return the radio permissions
     */
    fun radio(
        role: Role,
        sdkInt: Int,
    ): List<String> = required(role, sdkInt).filter { it != POST_NOTIFICATIONS }

    /**
     * The permissions of [required] that are not held: what the activity asks for.
     *
     * @param required the permissions the role needs at this API level
     * @param granted whether one permission is held
     * @return the missing ones, in the order of [required]
     */
    fun missing(
        required: List<String>,
        granted: (String) -> Boolean,
    ): List<String> = required.filter { !granted(it) }

    /**
     * The line the activity logs and shows when permissions were refused. It names the
     * permissions only (no secret, no value); the session reports `RADIO`.
     *
     * @param denied the permissions that were refused (short names as the dialog shows them)
     * @return the line
     */
    fun denied(denied: Collection<String>): String =
        "permission denied: " +
            denied.joinToString(", ") { it.substringAfterLast('.') } +
            "; the radio is unavailable until granted (REQ-S-4 RADIO)"
}
