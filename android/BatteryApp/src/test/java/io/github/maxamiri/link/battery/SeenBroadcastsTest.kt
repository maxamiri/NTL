// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The duplicate filter of the scan results (the local `seen_before` of the Nordic adapter). */
class SeenBroadcastsTest {
    @Test
    fun aPairIsRememberedAndSeen() {
        val seen = SeenBroadcasts()
        assertFalse(seen.seen(101u, 1797724800u))
        seen.remember(101u, 1797724800u)
        assertTrue(seen.seen(101u, 1797724800u))
    }

    @Test
    fun aNewEpochOfTheSameDeviceIsNotADuplicate() {
        val seen = SeenBroadcasts()
        seen.remember(101u, 1797724800u)
        assertFalse(seen.seen(101u, 1797724801u))
    }

    @Test
    fun theSameEpochOfAnotherDeviceIsNotADuplicate() {
        val seen = SeenBroadcasts()
        seen.remember(101u, 1797724800u)
        assertFalse(seen.seen(303u, 1797724800u))
    }

    @Test
    fun theOldestPairIsForgottenWhenTheFilterIsFull() {
        val seen = SeenBroadcasts(capacity = 3)
        seen.remember(101u, 1u)
        seen.remember(101u, 2u)
        seen.remember(101u, 3u)
        assertTrue(seen.seen(101u, 1u))
        seen.remember(101u, 4u)
        assertFalse(seen.seen(101u, 1u))
        assertTrue(seen.seen(101u, 2u))
        assertEquals(true, seen.seen(101u, 4u))
    }
}
