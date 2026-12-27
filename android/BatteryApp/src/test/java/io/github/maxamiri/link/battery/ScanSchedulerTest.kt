// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * the scan scheduling of REQ-K-3 — the chain of windows must
 * continue on its own (a window in every period), a session, a `COOLDOWN`, a double enable, a
 * disable inside a period, a refused start and a failed scan must not break it, and the 5 starts
 * per 30 s of Android must hold.
 *
 * The virtual environment: a clock the test moves, a scheduler that keeps the pending tasks and
 * runs them in due order, and a fake platform scan that counts its starts and stops.
 */
class ScanSchedulerTest {
    private class Env(
        val policy: ScanWindowPolicy = NtlConfig().scanPolicy,
    ) {
        var now: Long = 0L
        var scanning: Boolean = false
        var startCalls: Int = 0
        var stopCalls: Int = 0
        var refuseStart: Boolean = false
        val openedAt: MutableList<Long> = ArrayList()
        val closedAt: MutableList<Long> = ArrayList()
        val log: MutableList<String> = ArrayList()
        private val tasks: MutableList<Task> = ArrayList()
        private var order: Int = 0

        private inner class Task(
            val tag: String,
            val due: Long,
            val sequence: Int,
            val action: () -> Unit,
        )

        val scheduler: ScanScheduler =
            ScanScheduler(
                policy = policy,
                clock = { now },
                scheduler =
                    object : ScanScheduler.Scheduler {
                        override fun post(
                            tag: String,
                            delayMs: Long,
                            action: () -> Unit,
                        ) {
                            tasks.removeAll { it.tag == tag }
                            tasks.add(Task(tag, now + delayMs, order++, action))
                        }

                        override fun cancel(tag: String) {
                            tasks.removeAll { it.tag == tag }
                        }
                    },
                startScan = {
                    startCalls += 1
                    if (refuseStart) {
                        false
                    } else {
                        scanning = true
                        openedAt.add(now)
                        true
                    }
                },
                stopScan = {
                    stopCalls += 1
                    scanning = false
                    closedAt.add(now)
                },
                log = { log.add(it) },
            )

        /** Advances the clock to [target], running every task that falls due on the way. */
        fun advanceTo(target: Long) {
            while (true) {
                val next =
                    tasks
                        .filter { it.due <= target }
                        .minWithOrNull(compareBy({ it.due }, { it.sequence }))
                        ?: break
                tasks.remove(next)
                now = maxOf(now, next.due)
                next.action()
            }
            now = maxOf(now, target)
        }

        fun advance(ms: Long) {
            advanceTo(now + ms)
        }

        fun pending(tag: String): Int = tasks.count { it.tag == tag }
    }

    @Test
    fun anIdleMinuteGivesSixWindows() {
        val env = Env()
        env.scheduler.setEnabled(true)
        env.advance(59_999)
        // t = 0, 10, 20, 30, 40, 50 s: six windows, one period apart, each 1 s long.
        assertEquals(6, env.scheduler.starts)
        assertEquals(listOf(0L, 10_000L, 20_000L, 30_000L, 40_000L, 50_000L), env.openedAt)
        assertEquals(listOf(1_000L, 11_000L, 21_000L, 31_000L, 41_000L, 51_000L), env.closedAt)
        assertFalse(env.scanning)
        // The chain has not stopped: the seventh window is already posted.
        assertEquals(1, env.pending(ScanScheduler.TAG_NEXT))
        env.advance(1)
        assertEquals(7, env.scheduler.starts)
        assertEquals(60_000L, env.openedAt[6])
    }

    @Test
    fun aWindowIsOpenedForTheWindowLengthAndStopped() {
        val env = Env()
        env.scheduler.setEnabled(true)
        assertTrue(env.scanning)
        env.advanceTo(999)
        assertTrue(env.scanning)
        env.advanceTo(1_000)
        assertFalse(env.scanning)
        assertEquals(1, env.startCalls)
        assertEquals(1, env.stopCalls)
        assertTrue(env.log.contains("scan window start 1000/10000 ms starts=1"))
        assertTrue(env.log.contains("scan window stop starts=1"))
    }

    @Test
    fun aSessionBetweenTwoWindowsStopsTheScanAndResumesAfterIt() {
        val env = Env()
        env.scheduler.setEnabled(true)
        env.advanceTo(500)
        // A session starts: the adapter disables the scanner inside the first window.
        env.scheduler.setEnabled(false)
        assertFalse(env.scanning)
        assertEquals(1, env.stopCalls)
        env.advanceTo(25_000)
        assertEquals(1, env.scheduler.starts)
        assertEquals(0, env.pending(ScanScheduler.TAG_NEXT))
        env.scheduler.setEnabled(true)
        // The period of the last start is long over: the next window opens at once.
        assertEquals(2, env.scheduler.starts)
        assertEquals(25_000L, env.openedAt[1])
        env.advanceTo(59_999)
        assertEquals(listOf(0L, 25_000L, 35_000L, 45_000L, 55_000L), env.openedAt)
    }

    @Test
    fun enablingTwiceInsideAWindowStartsNothingMore() {
        val env = Env()
        env.scheduler.setEnabled(true)
        env.advanceTo(400)
        env.scheduler.setEnabled(true)
        env.scheduler.setEnabled(true)
        assertEquals(1, env.scheduler.starts)
        assertEquals(1, env.startCalls)
        env.advanceTo(59_999)
        assertEquals(6, env.scheduler.starts)
        assertEquals(listOf(0L, 10_000L, 20_000L, 30_000L, 40_000L, 50_000L), env.openedAt)
    }

    @Test
    fun disablingAndEnablingInsideAPeriodKeepsThePeriod() {
        val env = Env()
        env.scheduler.setEnabled(true)
        env.advanceTo(2_000)
        env.scheduler.setEnabled(false)
        env.advanceTo(4_000)
        env.scheduler.setEnabled(true)
        // The last start was at 0: the next window may not open before 10 000.
        assertEquals(1, env.scheduler.starts)
        env.advanceTo(9_999)
        assertEquals(1, env.scheduler.starts)
        env.advanceTo(10_000)
        assertEquals(2, env.scheduler.starts)
        assertEquals(10_000L, env.openedAt[1])
    }

    @Test
    fun aRefusedStartIsRetriedAFullPeriodLater() {
        val env = Env()
        env.refuseStart = true
        env.scheduler.setEnabled(true)
        env.advanceTo(25_000)
        // Attempts at 0, 10 000 and 20 000: one per period, no burst, no window opened.
        assertEquals(3, env.startCalls)
        assertEquals(0, env.scheduler.starts)
        assertTrue(env.openedAt.isEmpty())
        env.refuseStart = false
        env.advanceTo(30_000)
        assertEquals(1, env.scheduler.starts)
        assertEquals(30_000L, env.openedAt[0])
    }

    @Test
    fun aFailedPlatformScanDropsItsStopAndWaitsAFullPeriod() {
        val env = Env()
        env.scheduler.setEnabled(true)
        env.advanceTo(100)
        assertEquals(1, env.pending(ScanScheduler.TAG_STOP))
        env.scheduler.onScanFailed(2)
        assertEquals(0, env.pending(ScanScheduler.TAG_STOP))
        assertFalse(env.scheduler.isScanning())
        // The failed window schedules the next start a full period later (not at once).
        assertEquals(1, env.pending(ScanScheduler.TAG_NEXT))
        env.advanceTo(10_099)
        assertEquals(1, env.scheduler.starts)
        env.advanceTo(10_100)
        assertEquals(2, env.scheduler.starts)
        assertEquals(10_100L, env.openedAt[1])
        assertTrue(env.log.contains("scan failed code=2"))
        // No stop was logged for the failed window (the platform had stopped it).
        assertEquals(0, env.closedAt.size)
    }

    @Test
    fun aFailedPlatformScanWithNoWindowPendingSchedulesOne() {
        val env = Env()
        env.scheduler.setEnabled(true)
        env.advanceTo(10_500)
        // Window 2 is open (10 000..11 000).
        env.scheduler.onScanFailed(2)
        assertFalse(env.scheduler.isScanning())
        env.advanceTo(20_500)
        assertEquals(3, env.scheduler.starts)
        assertEquals(20_500L, env.openedAt[2])
    }

    @Test
    fun aDisabledScannerOpensNoWindow() {
        val env = Env()
        env.scheduler.setEnabled(true)
        env.advanceTo(2_000)
        env.scheduler.setEnabled(false)
        env.advance(120_000)
        assertEquals(1, env.scheduler.starts)
        assertEquals(0, env.pending(ScanScheduler.TAG_NEXT))
        assertEquals(0, env.pending(ScanScheduler.TAG_STOP))
        assertEquals(1, env.stopCalls)
    }

    @Test
    fun shutdownStopsTheScannerAndDropsThePendingWindow() {
        val env = Env()
        env.scheduler.setEnabled(true)
        env.advanceTo(500)
        env.scheduler.shutdown()
        assertFalse(env.scanning)
        assertEquals(0, env.pending(ScanScheduler.TAG_STOP))
        assertEquals(0, env.pending(ScanScheduler.TAG_NEXT))
        env.advance(60_000)
        assertEquals(1, env.scheduler.starts)
    }

    @Test
    fun neverMoreThanFiveStartsInAnyThirtySeconds() {
        val env = Env()
        env.scheduler.setEnabled(true)
        env.advanceTo(300_000)
        assertTrue(env.openedAt.size >= 30)
        for (start in env.openedAt) {
            val inWindow = env.openedAt.count { it >= start && it < start + 30_000 }
            assertTrue("$inWindow starts in 30 s at $start", inWindow <= ScanWindowPolicy.ANDROID_SCAN_START_LIMIT)
        }
        assertEquals(3, env.openedAt.count { it >= 0 && it < 30_000 })
    }

    @Test
    fun aSessionInTheMiddleOfTheMinuteKeepsTheWindowsInsideTheLimit() {
        val env = Env()
        env.scheduler.setEnabled(true)
        env.advanceTo(12_500)
        env.scheduler.setEnabled(false)
        env.advanceTo(18_000)
        env.scheduler.setEnabled(true)
        env.advanceTo(9_000 + 60_000)
        for (start in env.openedAt) {
            val inWindow = env.openedAt.count { it >= start && it < start + 30_000 }
            assertTrue("$inWindow starts in 30 s at $start", inWindow <= ScanWindowPolicy.ANDROID_SCAN_START_LIMIT)
        }
    }
}
