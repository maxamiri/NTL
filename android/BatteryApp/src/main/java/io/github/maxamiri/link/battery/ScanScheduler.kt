// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import io.github.maxamiri.link.common.NtlLog

/**
 * REQ-K-3, REQ-S-5, A7: the scan windows of the battery device as a state machine — a window of
 * [ScanWindowPolicy.windowMs] in every [ScanWindowPolicy.periodMs], no scan while the core is not
 * in `SCANNING` (a session, `COOLDOWN`) and no scan while the radio is unavailable, with Android's
 * limit of 5 scan starts per 30 s kept by [ScanWindowPolicy].
 *
 * The machine is pure: the time is [clock], the delayed work a [scheduler], the platform scan two
 * lambdas ([startScan], [stopScan]). [NtlScanner] passes the Android ones; the unit tests pass a
 * virtual clock and a fake scheduler (`ScanSchedulerTest`).
 *
 * The states:
 *
 * * `want` — the adapter asked for scanning (`setEnabled(true)` while the core is in `SCANNING`);
 * * `scanning` — a window is open and the platform scan is running;
 * * a pending `stop` task of the open window and a pending `next` task that opens the next window.
 *
 * **The next window is always scheduled.** When a window closes by itself [endWindow] opens the
 * next one as soon as the policy allows it (one period after the *start* of the last window), and
 * after a refused start or a failed scan the retry is posted a full period later. Enabling twice
 * within a window, disabling and enabling again inside a period, or a session in between therefore
 * never opens an extra window and never lets the period slip: the chain of windows restarts from
 * the last start (`ScanWindowPolicy.nextStartDelayMs`).
 *
 * @param policy the listening policy (window, period, the 30 s limit)
 * @param clock a monotonic clock in milliseconds
 * @param scheduler the delayed tasks, keyed by tag ([TAG_STOP], [TAG_NEXT])
 * @param startScan opens the platform scan; false when the platform refused the call
 * @param stopScan closes the platform scan
 * @param log the `NTL` log
 */
class ScanScheduler(
    private val policy: ScanWindowPolicy,
    private val clock: () -> Long,
    private val scheduler: Scheduler,
    private val startScan: () -> Boolean,
    private val stopScan: () -> Unit,
    private val log: (String) -> Unit,
) {
    /** The delayed tasks of [ScanScheduler]; a task posted under a [tag] replaces the pending one. */
    interface Scheduler {
        /**
         * Runs [action] after [delayMs], replacing any task already pending under [tag].
         *
         * @param tag the task name
         * @param delayMs the delay in milliseconds
         * @param action the work
         */
        fun post(
            tag: String,
            delayMs: Long,
            action: () -> Unit,
        )

        /**
         * Drops the pending task of [tag], if any.
         *
         * @param tag the task name
         */
        fun cancel(tag: String)
    }

    private var want = false
    private var scanning = false
    private var nextPending = false
    private var lastStartMs: Long? = null

    /** How many windows have been opened since the machine was built (the 5-per-30-s count). */
    var starts: Int = 0
        private set

    /**
     * REQ-K-3: enable the scanner while the core is `SCANNING` and the radio is available, stop it
     * at once otherwise.
     *
     * @param enabled true to scan within the policy, false to stop and stay stopped
     */
    fun setEnabled(enabled: Boolean) {
        if (!enabled) {
            want = false
            scheduler.cancel(TAG_NEXT)
            scheduler.cancel(TAG_STOP)
            nextPending = false
            closeWindow()
            return
        }
        want = true
        considerStart()
    }

    /** Stops the scanner and drops the pending window (the service's teardown). */
    fun shutdown() {
        setEnabled(false)
    }

    /**
     * `ScanCallback.onScanFailed`: the platform refused the scan it had accepted. The window is
     * over, its `stop` task is dropped, and the next start waits a full period — a scan that fails
     * because the app started too many (error 2, the 5 per 30 s limit) must not be retried at once.
     *
     * @param errorCode the `ScanCallback` error code
     */
    fun onScanFailed(errorCode: Int) {
        scanning = false
        scheduler.cancel(TAG_STOP)
        scheduler.cancel(TAG_NEXT)
        nextPending = false
        log(NtlLog.scanFailed(errorCode))
        if (want) {
            scheduleNext(policy.periodMs)
        }
    }

    /** Whether a window is open (`ScanCallback`s of the platform scan are expected); diagnostics. */
    fun isScanning(): Boolean = scanning

    private fun considerStart() {
        if (!want || scanning || nextPending) {
            return
        }
        val delay = policy.nextStartDelayMs(lastStartMs, clock())
        if (delay > 0) {
            scheduleNext(delay)
            return
        }
        openWindow(clock())
    }

    private fun openWindow(now: Long) {
        if (!startScan()) {
            // The platform refused the call (no scanner object, a revoked permission): try again a
            // full period later, which also keeps the 5 per 30 s count.
            scheduleNext(policy.periodMs)
            return
        }
        scanning = true
        lastStartMs = now
        starts += 1
        log(NtlLog.scanWindow(true, starts, policy.windowMs, policy.periodMs))
        scheduler.post(TAG_STOP, policy.windowMs) { endWindow() }
    }

    private fun endWindow() {
        closeWindow()
        // REQ-K-3: the next window opens one period after this one started, whether or not the
        // adapter is still in SCANNING (want) — the chain is never left hanging.
        considerStart()
    }

    private fun closeWindow() {
        if (!scanning) {
            return
        }
        scanning = false
        stopScan()
        log(NtlLog.scanWindow(false, starts, policy.windowMs, policy.periodMs))
    }

    private fun scheduleNext(delayMs: Long) {
        nextPending = true
        scheduler.post(TAG_NEXT, delayMs) {
            nextPending = false
            considerStart()
        }
    }

    companion object {
        /** The tag of the task that closes the open window. */
        const val TAG_STOP = "stop"

        /** The tag of the task that opens the next window. */
        const val TAG_NEXT = "next"
    }
}
