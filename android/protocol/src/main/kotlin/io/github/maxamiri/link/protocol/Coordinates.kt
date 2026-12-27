// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.protocol

import kotlin.math.ceil
import kotlin.math.floor

/**
 * DEF-5: the E4 encoding of a latitude or a longitude (`x · 10^4`, an `i32le` on the air).
 *
 * The rule is DEF-5 and messages.md §3.1: "the latitude and longitude MUST be rounded to nearest
 * (halves away from zero), not truncated" (`toInt()` alone would bias the southern and western hemispheres toward
 * zero). The range is
 * latitude `[-900000, 900000]`, longitude `[-1800000, 1800000]`; every value in it fits an `Int`.
 *
 * Pure and platform-free, so that both Android and the conformance tests use the one rule: the
 * wired adapter calls [toE4] for the coordinates of the record it advertises (messages.md §3.1:
 * "the record ... at the moment the advertisement is built").
 */
object Coordinates {
    /** The number of E4 units in one degree of latitude or longitude (DEF-5). */
    const val E4_PER_DEGREE: Int = 10_000

    /** The largest latitude in E4 units, 90° (DEF-5). */
    const val MAX_LATITUDE_E4: Int = 900_000

    /** The largest longitude in E4 units, 180° (DEF-5). */
    const val MAX_LONGITUDE_E4: Int = 1_800_000

    /**
     * DEF-5: rounds [degrees] to its E4 value, to nearest, halves away from zero:
     * `floor(x · 10^4 + 0.5)` for `x >= 0` and `ceil(x · 10^4 − 0.5)` for `x < 0`.
     *
     * @param degrees the coordinate in degrees; a finite value
     * @return the E4 value
     * @throws IllegalArgumentException if [degrees] is not finite
     */
    fun toE4(degrees: Double): Int {
        require(degrees.isFinite()) { "a coordinate is a finite number, not $degrees" }
        val scaled = degrees * E4_PER_DEGREE
        return if (scaled >= 0.0) {
            floor(scaled + 0.5).toInt()
        } else {
            ceil(scaled - 0.5).toInt()
        }
    }

    /**
     * The inverse of [toE4]: the degrees of an E4 value.
     *
     * @param e4 the E4 value
     * @return the coordinate in degrees
     */
    fun fromE4(e4: Int): Double = e4.toDouble() / E4_PER_DEGREE

    /**
     * DEF-5: whether [e4] is a latitude in the range of the record.
     *
     * @param e4 the latitude in E4 units
     * @return true if it is in `[-900000, 900000]`
     */
    fun isLatitudeE4(e4: Int): Boolean = e4 in -MAX_LATITUDE_E4..MAX_LATITUDE_E4

    /**
     * DEF-5: whether [e4] is a longitude in the range of the record.
     *
     * @param e4 the longitude in E4 units
     * @return true if it is in `[-1800000, 1800000]`
     */
    fun isLongitudeE4(e4: Int): Boolean = e4 in -MAX_LONGITUDE_E4..MAX_LONGITUDE_E4
}
