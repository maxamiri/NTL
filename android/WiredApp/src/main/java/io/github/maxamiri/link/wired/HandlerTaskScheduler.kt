// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import android.os.Handler

/**
 * The [AdvertScheduler.Scheduler] of Android: the tasks are `Handler.postDelayed` runnables on the
 * session handler, one per tag, so that a task posted under a tag replaces the pending one. The
 * same shape as the battery app's scan scheduler (`BatteryApp/.../NtlScanner.kt`).
 *
 * @param handler the session handler
 */
class HandlerTaskScheduler(
    private val handler: Handler,
) : AdvertScheduler.Scheduler {
    private val pending = HashMap<String, Runnable>()

    override fun post(
        tag: String,
        delayMs: Long,
        action: () -> Unit,
    ) {
        cancel(tag)
        val runnable =
            Runnable {
                pending.remove(tag)
                action()
            }
        pending[tag] = runnable
        handler.postDelayed(runnable, delayMs)
    }

    override fun cancel(tag: String) {
        pending.remove(tag)?.let { handler.removeCallbacks(it) }
    }
}
