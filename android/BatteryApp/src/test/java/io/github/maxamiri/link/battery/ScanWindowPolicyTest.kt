// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * the scan-window policy of REQ-K-3 — the app's scan window in every
 * scan period, and the proof that it stays inside Android's limit of 5 scan starts per 30 s.
 *
 * The values are the application's (REQ-A-21, REQ-K-3): [NtlConfig] is the one
 * place of the app, with the prototype values of `doc/implementing.md` §6; the policy takes them as
 * constructor arguments and has no default of its own.
 */
class ScanWindowPolicyTest {
    private fun policy(
        windowMs: Long = 1000L,
        periodMs: Long = 10000L,
    ): ScanWindowPolicy = ScanWindowPolicy(windowMs, periodMs)

    @Test
    fun theAppConfigCarriesThePrototypeValuesOfImplementingSectionSix() {
        // doc/implementing.md §6 (informative), REQ-A-21: the values the prototype uses, in one place
        // of the app (NtlConfig), and the same values in the object the core is given.
        val config = NtlConfig()
        assertEquals(1000L, config.scanWindowMs)
        assertEquals(10000L, config.scanPeriodMs)
        assertEquals(10000L, config.connectTimeoutMs)
        assertEquals(10000L, config.discoverTimeoutMs)
        assertEquals(5000L, config.readTimeoutMs)
        assertEquals(5000L, config.writeTimeoutMs)
        assertEquals(5000L, config.ackTimeoutMs)
        assertEquals(8000L, config.cooldownMs)
        assertEquals(2, config.retryMax)
        assertEquals(listOf(2000L, 4000L), config.backoffMs)
        assertEquals(247, config.preferredMtu)
        assertEquals(247, config.bleConfig().preferredMtu)
        assertEquals(2, config.notReadyMax)
        assertEquals(2000L, config.notReadyWaitMs)
        val protocol = config.toProtocol()
        assertEquals(config.scanWindowMs, protocol.scanWindowMs)
        assertEquals(config.cooldownMs, protocol.cooldownMs)
        assertEquals(config.retryMax, protocol.retryMax)
        assertEquals(config.backoffMs, protocol.backoffMs.toList())
        assertEquals(config.notReadyMax, protocol.notReadyMax)
        assertEquals(config.notReadyWaitMs, protocol.notReadyWaitMs)
        // The policy of the scan values is the app's, and the period is the 10 s one.
        assertEquals(1000L, config.scanPolicy.windowMs)
        assertEquals(10000L, config.scanPolicy.periodMs)
        assertEquals(3, config.scanPolicy.maxStartsPer30s())
    }

    @Test
    fun theFirstWindowIsAllowedAtOnce() {
        val policy = policy()
        assertEquals(0L, policy.nextStartDelayMs(null, 0L))
        assertEquals(0L, policy.nextStartDelayMs(null, 123456L))
    }

    @Test
    fun aWindowDoesNotReopenBeforeThePeriodHasPassed() {
        val policy = policy()
        // A window started at t = 1000 ms: the next may start at t = 11000 ms.
        assertEquals(10000L, policy.nextStartDelayMs(1000L, 1000L))
        assertEquals(1L, policy.nextStartDelayMs(1000L, 10999L))
        assertEquals(0L, policy.nextStartDelayMs(1000L, 11000L))
        assertEquals(0L, policy.nextStartDelayMs(1000L, 20000L))
    }

    @Test
    fun thePeriodIsMeasuredFromTheStartNotFromTheStop() {
        val policy = policy()
        // The scan window of a session stopped early must not shorten the period.
        assertEquals(9500L, policy.nextStartDelayMs(1000L, 1500L))
    }

    @Test
    fun theDefaultPolicyStartsThreeScansInThirtySeconds() {
        val policy = policy()
        assertEquals(3, policy.maxStartsPer30s())
        assertTrue(policy.maxStartsPer30s() <= ScanWindowPolicy.ANDROID_SCAN_START_LIMIT)
    }

    @Test
    fun theSlowestAdmissiblePeriodIsTheLimitOfFiveStartsPerThirtySeconds() {
        val policy = ScanWindowPolicy(1000L, ScanWindowPolicy.MIN_PERIOD_MS)
        assertEquals(ScanWindowPolicy.ANDROID_SCAN_START_LIMIT, policy.maxStartsPer30s())
    }

    @Test(expected = IllegalArgumentException::class)
    fun aPeriodThatWouldExceedTheLimitIsRefused() {
        ScanWindowPolicy(1000L, 1000L)
    }

    @Test(expected = IllegalArgumentException::class)
    fun aContinuousScanIsRefused() {
        // REQ-K-3: the scan MUST NOT be a continuous scan.
        ScanWindowPolicy(10000L, 10000L)
    }

    @Test
    fun fiveMinutesOfWindowsStayInsideTheLimitInEveryThirtySeconds() {
        val policy = policy()
        val starts = ArrayList<Long>()
        var now = 0L
        var lastStart: Long? = null
        while (now < 300_000L) {
            val delay = policy.nextStartDelayMs(lastStart, now)
            if (delay > 0) {
                now += delay
                continue
            }
            starts.add(now)
            lastStart = now
            now += policy.windowMs
        }
        assertEquals(30, starts.size)
        for (start in starts) {
            val inWindow = starts.count { it >= start && it < start + ScanWindowPolicy.ANDROID_SCAN_START_WINDOW_MS }
            assertTrue("$inWindow starts in 30 s at $start", inWindow <= ScanWindowPolicy.ANDROID_SCAN_START_LIMIT)
        }
    }
}
