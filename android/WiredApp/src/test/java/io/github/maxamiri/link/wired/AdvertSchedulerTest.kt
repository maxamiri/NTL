// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.wired

import io.github.maxamiri.link.protocol.LocationRecord
import io.github.maxamiri.link.protocol.WiredSession
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * REQ-K-2: the advertising scheduler over simulated time — one rebuild per
 * second, no stop and restart per position fix, stop during a session, restart after the disconnect
 * delay, and the backoff 1, 2, 4, then 8 s of a failed start.
 *
 * The virtual environment: a wall clock the test moves, a scheduler that keeps the pending tasks and
 * runs them in due order, a fake platform that reports its start asynchronously (a task of its own,
 * as `AdvertisingSetCallback` does), and the driver of the core's `RetryAdvertisingAfter`
 * ([WiredSession.advertisingRetryDelayMs]) on a failed start. The restart delay and the retry
 * sequence are the application's (REQ-A-21, `doc/implementing.md` §2.1b): the test supplies them ([WiredConfig]).
 */
private fun payloadOf(
    epoch: ULong,
    position: Int,
): ByteArray {
    val buffer = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
    buffer.putInt(102)
    buffer.putInt(epoch.toInt())
    buffer.putInt(position)
    buffer.putInt(1_705_043)
    buffer.putInt(0x13572468)
    buffer.putInt(0x0A0B0C0D)
    return buffer.array()
}

private fun epochOf(payload: ByteArray): Long =
    ByteBuffer
        .wrap(payload)
        .order(ByteOrder.LITTLE_ENDIAN)
        .let {
            it.getInt()
            it.getInt().toUInt().toLong()
        }

private fun positionOf(payload: ByteArray): Int =
    ByteBuffer
        .wrap(payload)
        .order(ByteOrder.LITTLE_ENDIAN)
        .let {
            it.getInt()
            it.getInt()
            it.getInt()
        }

class AdvertSchedulerTest {
    private class Task(
        val tag: String?,
        val due: Long,
        val sequence: Int,
        val action: () -> Unit,
    )

    private class Env(
        val startMs: Long = 1_700_000_000_000L,
        val customSource: AdvertSource? = null,
    ) {
        var now: Long = startMs
        private val tasks: MutableList<Task> = ArrayList()
        private var order: Int = 0
        private var nextId: Int = 1
        val log: MutableList<String> = ArrayList()
        val results: MutableList<Boolean> = ArrayList()
        val starts: MutableList<ByteArray> = ArrayList()
        val startsAt: MutableList<Long> = ArrayList()
        val updates: MutableList<ByteArray> = ArrayList()
        val updatesAt: MutableList<Long> = ArrayList()
        val retryDelays: MutableList<Long> = ArrayList()
        var stops: Int = 0
        var refuseStart: Boolean = false
        var failNext: Int = 0
        var retryAttempt: Int = 0
        var position: Int = -458712
        var silent: Boolean = false

        val source: AdvertSource =
            customSource ?: AdvertSource { epoch ->
                if (silent) {
                    null
                } else {
                    AdvertContent(
                        LocationRecord(101u, epoch.toUInt(), position, 1_705_043),
                        payloadOf(epoch, position),
                        0L,
                    )
                }
            }

        private val platform =
            object : AdvertPlatform {
                override fun start(payload: ByteArray): Boolean {
                    if (refuseStart) {
                        return false
                    }
                    starts.add(payload.copyOf())
                    startsAt.add(now)
                    val fail = failNext > 0
                    if (fail) {
                        failNext -= 1
                    }
                    post {
                        if (fail) {
                            scheduler.onFailed(1)
                        } else {
                            scheduler.onStarted()
                        }
                    }
                    return true
                }

                override fun update(payload: ByteArray): Boolean {
                    updates.add(payload.copyOf())
                    updatesAt.add(now)
                    return true
                }

                override fun stop() {
                    stops += 1
                }
            }

        val scheduler: AdvertScheduler =
            AdvertScheduler(
                platform = platform,
                scheduler =
                    object : AdvertScheduler.Scheduler {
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
                nowMs = { now },
                source = source,
                log = { log.add(it) },
                onResult = { ok ->
                    results.add(ok)
                    if (!ok) {
                        // The driver of the core's RetryAdvertisingAfter (doc/implementing.md §2.1b).
                        retryAttempt += 1
                        val delay = WiredAdapter.retryDelayMs(retryAttempt)
                        retryDelays.add(delay)
                        scheduler.retryAfter(delay)
                    }
                },
            )

        private fun post(action: () -> Unit) {
            tasks.add(Task(null, now, order++, action))
        }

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
    }

    @Test
    fun theFirstAdvertisementStartsAtOnceAndIsRebuiltOncePerSecond() {
        val env = Env()
        env.scheduler.start()
        assertEquals(1, env.starts.size)
        assertEquals(env.startMs, env.startsAt[0])
        env.advance(10_000L)
        assertEquals("one update per second over 10 s", 10, env.updates.size)
        assertEquals("no stop and no second start", 1, env.starts.size)
        assertEquals(0, env.stops)
        assertEquals(
            (1..10).map { env.startMs + it * 1_000L },
            env.updatesAt,
        )
        // Each update carries the epoch of the second it was built for.
        for (index in env.updates.indices) {
            assertEquals(
                (env.startMs / 1_000L) + index + 1,
                epochOf(env.updates[index]),
            )
        }
    }

    @Test
    fun aPositionFixDoesNotStopOrRestartTheAdvertisement() {
        val env = Env()
        env.scheduler.start()
        // A fix every 200 ms for 10 s (the 1 Hz location updates of the phone, and more).
        for (step in 1..50) {
            env.advance(200L)
            env.position = -458_712 + step
        }
        assertEquals("the advertisement is started once", 1, env.starts.size)
        assertEquals("it is never stopped for a fix", 0, env.stops)
        assertEquals("one rebuild per second", 10, env.updates.size)
        assertEquals(10, env.updates.distinctBy { epochOf(it) }.size)
        // The payload of each second is the position of that second.
        for (index in env.updates.indices) {
            val second = index + 1
            // At the second boundary the last fix of the previous 200 ms step is still the current
            // one: the rebuild of second s carries the position of step 5 s - 1.
            val expected = -458_712 + second * 5 - 1
            val actual = positionOf(env.updates[index])
            assertEquals(expected, actual)
        }
        // The log line of the rebuild carries the 31 octets and the fix age.
        assertTrue(env.log.any { it.startsWith("adv time=") && it.contains("octets=31") && it.contains("fix_age_ms=0") })
    }

    @Test
    fun aSessionStopsAdvertisingAndTheRestartWaitsForTheDisconnectDelay() {
        val env = Env()
        env.scheduler.start()
        env.advance(3_000L)
        val updatesBefore = env.updates.size
        env.scheduler.stop()
        assertEquals(1, env.stops)
        assertFalse(env.scheduler.isAdvertising())
        env.advance(5_000L)
        assertEquals("no rebuild while a session is open", updatesBefore, env.updates.size)

        env.scheduler.startAfter(WiredConfig.ADV_RESTART_AFTER_DISCONNECT_MS)
        env.advance(1_999L)
        assertEquals("not before the 2 s of REQ-K-2", 1, env.starts.size)
        env.advance(1L)
        assertEquals(2, env.starts.size)
        assertEquals(env.startMs + 8_000L + 2_000L, env.startsAt[1])
        env.advance(3_000L)
        assertEquals(updatesBefore + 3, env.updates.size)
    }

    @Test
    fun aStartThatFailsIsRetriedAfterOneTwoFourThenEightSeconds() {
        val env = Env()
        env.failNext = 5
        env.scheduler.start()
        env.advance(30_000L)
        assertEquals(
            listOf(
                env.startMs,
                env.startMs + 1_000L,
                env.startMs + 3_000L,
                env.startMs + 7_000L,
                env.startMs + 15_000L,
                env.startMs + 23_000L,
            ),
            env.startsAt,
        )
        assertEquals(listOf(1_000L, 2_000L, 4_000L, 8_000L, 8_000L), env.retryDelays)
        assertTrue(env.scheduler.isAdvertising())
        assertEquals(6, env.results.size)
        assertEquals(true, env.results.last())
    }

    @Test
    fun aFailedAdvertisingStartIsRetriedWithTheBackoffSequence() {
        // The advantage scheduler's retry of a start the platform reported as failed: 1, 2, 4 s
        // (REQ-A-21, doc/implementing.md §2.1b); the same failure three times, then a start.
        val env = Env()
        env.failNext = 3
        env.scheduler.start()
        env.advance(10_000L)
        assertEquals(
            listOf(env.startMs, env.startMs + 1_000L, env.startMs + 3_000L, env.startMs + 7_000L),
            env.startsAt,
        )
        assertEquals(listOf(1_000L, 2_000L, 4_000L), env.retryDelays)
        assertTrue(env.scheduler.isAdvertising())
        assertEquals(listOf(false, false, false, true), env.results)
    }

    @Test
    fun aStartRefusedByThePlatformIsReportedAndRetried() {
        val env = Env()
        env.refuseStart = true
        env.scheduler.start()
        assertTrue(env.starts.isEmpty())
        assertEquals(listOf(false), env.results)
        assertEquals(listOf(1_000L), env.retryDelays)
        env.refuseStart = false
        env.advance(1_000L)
        assertEquals(1, env.starts.size)
        assertEquals(env.startMs + 1_000L, env.startsAt[0])
        assertEquals(env.results, listOf(false, true))
        assertTrue(env.scheduler.isAdvertising())
    }

    @Test
    fun noAdvertisementIsBuiltWhileTheSourceIsSilent() {
        val env = Env()
        env.silent = true
        env.scheduler.start()
        env.advance(5_000L)
        assertTrue(env.starts.isEmpty())
        assertTrue(env.updates.isEmpty())
        assertTrue(env.scheduler.isEnabled())
        env.silent = false
        env.advance(1_000L)
        assertEquals(1, env.starts.size)
    }

    @Test
    fun noAdvertisementStartsBeforeTheApplicationHasSuppliedAPosition() {
        // "no advertisement without a position" (REQ-A-20, REQ-M-6,
        // TC-39): with a real WiredPosition nothing is started or updated until setPosition has
        // been called once; the first position lets the advertisement start at the next second.
        val position = WiredPosition(DemoTestData.WIRED_ID, hex(DemoTestData.BROADCAST_KEY), nowMs = { 0L })
        val env = Env(customSource = position)
        env.scheduler.start()
        env.advance(9_000L)
        assertTrue("no start without a position", env.starts.isEmpty())
        assertTrue("no update without a position", env.updates.isEmpty())
        assertTrue(env.scheduler.isEnabled())
        assertTrue(position.setPosition(DemoTestData.DEMO_LATITUDE_E4, DemoTestData.DEMO_LONGITUDE_E4))
        env.advance(1_000L)
        assertEquals("the advertisement starts once there is a position", 1, env.starts.size)
        assertEquals(24, env.starts[0].size)
    }

    private fun hex(text: String): ByteArray {
        val out = ByteArray(text.length / 2)
        for (index in out.indices) {
            out[index] = text.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
        return out
    }
}
