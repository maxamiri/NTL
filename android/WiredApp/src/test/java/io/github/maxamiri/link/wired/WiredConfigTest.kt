// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * "parameters reach the core" (REQ-A-21): the one
 * place of the wired app where the parameters are set ([WiredConfig]) carries the prototype values
 * of `doc/implementing.md` §6, hands them unchanged to the core's `NtlWiredConfig`, and gives the
 * controller's advertising interval in units of 0.625 ms (REQ-K-2).
 */
class WiredConfigTest {
    @Test
    fun theAppConfigCarriesThePrototypeValuesOfImplementingSectionSix() {
        val config = WiredConfig()
        assertEquals(1000L, config.advPeriodMs)
        assertEquals(2000L, config.advRestartAfterDisconnectMs)
        assertEquals(1000L, config.positionUpdateIntervalMs)
        // The same values in the object the core is given — no default and no conversion.
        assertEquals(1000L, config.protocolConfig.broadcastPeriodMs)
        assertEquals(2000L, config.protocolConfig.broadcastRestartAfterExchangeMs)
        assertEquals(config.advPeriodMs, config.protocolConfig.broadcastPeriodMs)
        assertEquals(config.advRestartAfterDisconnectMs, config.protocolConfig.broadcastRestartAfterExchangeMs)
    }

    @Test
    fun theAdvertisingIntervalIsThePeriodInUnitsOf0625Ms() {
        // REQ-K-2, doc/implementing.md §6: 1000 ms = 1600 units of 0.625 ms (the Nordic reference
        // writes 1600 × 0.625 ms); the builder's range is 0x0020 (20 ms) to 0x4000 (10.24 s).
        assertEquals(1600, WiredConfig().advIntervalUnits)
        assertEquals(1600, WiredConfig.intervalUnits(1000L))
        assertEquals(32, WiredConfig.intervalUnits(20L))
        assertEquals(16384, WiredConfig.intervalUnits(10240L))
        assertEquals(1600, NtlAdvertiser.intervalUnits(1000L))
    }

    @Test(expected = IllegalArgumentException::class)
    fun aPeriodBelowTwentyMillisecondsIsRefused() {
        WiredConfig.intervalUnits(19L)
    }

    @Test(expected = IllegalArgumentException::class)
    fun aPeriodAboveTheLegacyAdvertisingRangeIsRefused() {
        WiredConfig.intervalUnits(10250L)
    }
}
