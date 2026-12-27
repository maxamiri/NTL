// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * the scan is stopped before `connectGatt` is issued.
 *
 * Measured on an Android 9 phone: `connectGatt` while the scan window was
 * still open timed out in 5 of 6 attempts with the DK; with the scan stopped before `connectGatt`
 * 3 of 3 succeeded. The test drives the real [ScanScheduler] (what `NtlScanner.setEnabled(false)`
 * calls) through [ConnectOrder] and records the order of the platform calls: the window is closed
 * before the connection is issued, and no window opens afterwards until the adapter enables the
 * scanner again.
 */
class ConnectOrderTest {
    private var now: Long = 0L
    private val events: MutableList<String> = ArrayList()
    private val tasks: MutableList<Task> = ArrayList()
    private var order: Int = 0
    private var scanning: Boolean = false

    private inner class Task(
        val tag: String,
        val due: Long,
        val sequence: Int,
        val action: () -> Unit,
    )

    private val scheduler =
        ScanScheduler(
            policy = ScanWindowPolicy(1000L, 10000L),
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
                scanning = true
                events.add("scan start")
                true
            },
            stopScan = {
                scanning = false
                events.add("scan stop")
            },
            log = { },
        )

    private fun advanceTo(target: Long) {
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

    @Test
    fun theScanWindowIsStoppedBeforeTheConnectIsIssued() {
        scheduler.setEnabled(true)
        assertTrue("a window is open before the Connect", scheduler.isScanning())
        assertEquals(listOf("scan start"), events)

        val inWindowAtConnect = ArrayList<Boolean>()
        ConnectOrder.run(
            stopScan = { scheduler.setEnabled(false) },
            connect = {
                // The connect is issued here: this is the moment connectGatt runs in the adapter.
                inWindowAtConnect.add(scheduler.isScanning())
                events.add("connect")
            },
        )

        assertEquals(listOf(false), inWindowAtConnect)
        assertEquals(listOf("scan start", "scan stop", "connect"), events)
        assertFalse(scheduler.isScanning())
    }

    @Test
    fun noWindowOpensAfterTheStopWhileTheAdapterIsNotScanning() {
        scheduler.setEnabled(true)
        ConnectOrder.run(
            stopScan = { scheduler.setEnabled(false) },
            connect = { events.add("connect") },
        )
        // The pending window chain is cancelled: 30 s later still no scan start (the adapter
        // enables the scanner again only when the core is back in SCANNING, at COOLDOWN->SCANNING).
        advanceTo(30_000L)
        assertEquals(listOf("scan start", "scan stop", "connect"), events)
        // Re-enabling (the core in SCANNING again) resumes the windows.
        scheduler.setEnabled(true)
        assertEquals("scan start", events.last())
    }

    @Test
    fun theStopIsRequestedEvenWhenNoWindowIsOpen() {
        // A Connect can only follow an accepted broadcast, which is received inside a window, but
        // the stop must not depend on that (whichever path leads to a Connect).
        ConnectOrder.run(
            stopScan = { scheduler.setEnabled(false) },
            connect = { events.add("connect") },
        )
        assertEquals(listOf("connect"), events)
        advanceTo(30_000L)
        assertEquals(listOf("connect"), events)
    }
}
