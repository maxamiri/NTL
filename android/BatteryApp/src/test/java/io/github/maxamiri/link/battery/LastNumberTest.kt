// Copyright (c) 2025 Max Amiri
// Licensed under the MIT License. See LICENSE file in the project root for full license information.

package io.github.maxamiri.link.battery

import io.github.maxamiri.link.protocol.Outcome
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** REQ-A-25: only the number received last is not wanted, and only an OK fetch counts. */
class LastNumberTest {
    @Test
    fun theNumberReceivedLastIsNotWantedAndALowerOneIs() {
        val numbers = LastNumber()
        assertTrue(numbers.wants(9))
        numbers.received(Outcome.OK, 9)
        assertFalse(numbers.wants(9))
        assertFalse(numbers.wants(9))
        assertTrue(numbers.wants(1))
        numbers.received(Outcome.OK, 1)
        assertFalse(numbers.wants(1))
        assertTrue(numbers.wants(9))
    }

    @Test
    fun aFetchWithoutAPayloadDoesNotCount() {
        val numbers = LastNumber()
        numbers.received(Outcome.NOT_READY, 6)
        assertTrue("not ready: the payload was not received", numbers.wants(6))
        numbers.received(Outcome.OK, 6)
        assertFalse(numbers.wants(6))
        numbers.received(Outcome.NOT_READY, 6)
        assertFalse("not ready does not forget the number received last", numbers.wants(6))
    }

    @Test
    fun aRegistryUpdateIsNeverCounted() {
        val numbers = LastNumber()
        numbers.received(Outcome.OK, 9)
        numbers.received(Outcome.OK, 65_535)
        assertFalse(numbers.wants(9))
        assertTrue(numbers.wants(65_534))
    }
}
