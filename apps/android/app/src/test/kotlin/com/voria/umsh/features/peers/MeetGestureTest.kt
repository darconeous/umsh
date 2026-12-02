package com.voria.umsh.features.peers

import com.voria.umsh.models.MeetDevice
import com.voria.umsh.models.MeetEnd
import com.voria.umsh.models.MeetExchange
import org.junit.Assert.assertEquals
import org.junit.Test

/** What a tap on the radar does in each exchange state (iOS `ScreenRedesignTests`). */
class MeetGestureTest {
    private fun device(id: Long) = MeetDevice(id, model = 0, colorRgb = 0x3A7BD5, nearness = null)

    @Test
    fun tappingWhileIdleAsksOrAccepts() {
        // Whether the device is asking is the core's to tell: one call either asks it or accepts it.
        assertEquals(MeetGesture.Ask(7), MeetGesture.forTap(7, MeetExchange.Idle))
    }

    @Test
    fun tappingTheAskedDeviceWithdrawsAndAnotherAsksInstead() {
        assertEquals(MeetGesture.Withdraw, MeetGesture.forTap(7, MeetExchange.Asking(device(7))))
        assertEquals(MeetGesture.Ask(8), MeetGesture.forTap(8, MeetExchange.Asking(device(7))))
    }

    @Test
    fun tapsAreIgnoredWhileOpeningInAnAttemptOrOver() {
        val states = listOf(
            MeetExchange.Closed,
            MeetExchange.Opening,
            MeetExchange.Accepted(device(7)),
            MeetExchange.Comparing(device(7), code = 123_456, sent = false),
            MeetExchange.Ended(MeetEnd.NotNow),
            MeetExchange.Ended(MeetEnd.TimedOut),
            MeetExchange.Exchanged("p", signed = false),
        )
        for (state in states) {
            assertEquals("$state", MeetGesture.Ignore, MeetGesture.forTap(7, state))
            assertEquals("$state", MeetGesture.Ignore, MeetGesture.forTap(8, state))
        }
    }
}
