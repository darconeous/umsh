package com.voria.umsh.features.peers

import com.voria.umsh.models.MeetDevice
import com.voria.umsh.models.MeetEnd
import com.voria.umsh.models.MeetExchange
import com.voria.umsh.models.MeetState
import org.junit.Assert.assertEquals
import org.junit.Test

/** Which devices the radar draws, how, and the words around it (iOS `ScreenRedesignTests`). */
class MeetRadarContentTest {
    private fun device(id: Long, asks: Boolean = false) = MeetDevice(id, model = 0, colorRgb = 0x3A7BD5, nearness = null, asks = asks)

    private fun state(devices: List<MeetDevice>, exchange: MeetExchange, device: MeetDevice? = null) = MeetState(
        ownColorRgb = 0xFFAA00,
        devices = devices,
        device = device,
        exchange = exchange,
        askers = devices.filter { it.asks }.map { it.id },
    )

    private fun roles(state: MeetState) = MeetRadarContent.entries(state).map { it.role }

    @Test
    fun nothingIsDrawnWithoutAMeet() {
        assertEquals(emptyList<MeetRadarEntry>(), MeetRadarContent.entries(null))
    }

    @Test
    fun everyAskingDeviceIsDrawnAsking() {
        val state = state(listOf(device(1, asks = true), device(2), device(3, asks = true)), MeetExchange.Idle)
        assertEquals(listOf(MeetRadarRole.Asking, MeetRadarRole.Listed, MeetRadarRole.Asking), roles(state))
    }

    @Test
    fun askersAndTheAskedDeviceShowAtOnce() {
        val state = state(listOf(device(1, asks = true), device(7)), MeetExchange.Asking(device(7)), device(7))
        assertEquals(listOf(MeetRadarRole.Asking, MeetRadarRole.Awaited), roles(state))
    }

    @Test
    fun anAskThatCrossedIsAwaited() {
        // This phone asked a device that asks it too: the wait is what shows.
        val state = state(listOf(device(7, asks = true)), MeetExchange.Asking(device(7)), device(7))
        assertEquals(listOf(MeetRadarRole.Awaited), roles(state))
    }

    @Test
    fun theAttemptsDeviceIsDrawnAfterItsRowAgesOut() {
        val state = state(listOf(device(1)), MeetExchange.Comparing(device(7), code = 1, sent = false), device(7))
        val entries = MeetRadarContent.entries(state)
        assertEquals(listOf(1L, 7L), entries.map { it.id })
        assertEquals(listOf(MeetRadarRole.Listed, MeetRadarRole.Awaited), entries.map { it.role })
    }

    @Test
    fun aListedDeviceTakesTheAttemptsRole() {
        val state = state(listOf(device(1), device(7)), MeetExchange.Accepted(device(7)), device(7))
        assertEquals(listOf(MeetRadarRole.Listed, MeetRadarRole.Awaited), roles(state))
    }

    @Test
    fun anEndingAwaitsNoOne() {
        val state = state(listOf(device(1), device(7)), MeetExchange.Ended(MeetEnd.Different), device(7))
        assertEquals(listOf(MeetRadarRole.Listed, MeetRadarRole.Listed), roles(state))
    }

    @Test
    fun captionsNameOneAskerAndPointAtSeveral() {
        fun caption(vararg roles: MeetRadarRole, reduced: Boolean = false) =
            MeetRadarContent.caption(roles.mapIndexed { index, role -> MeetRadarEntry(device(index + 1L), role) }, reduced)

        assertEquals(MeetCaption.OneAsking(device(2)), caption(MeetRadarRole.Listed, MeetRadarRole.Asking))
        assertEquals(MeetCaption.SeveralAsking(reduced = false), caption(MeetRadarRole.Asking, MeetRadarRole.Asking))
        assertEquals(MeetCaption.Waiting(device(1)), caption(MeetRadarRole.Awaited, MeetRadarRole.Listed))
        assertEquals(MeetCaption.PickColor, caption(MeetRadarRole.Listed))
        assertEquals(MeetCaption.Empty, caption())
        // Someone asking outranks this phone's own wait: only a tap answers.
        assertEquals(MeetCaption.OneAsking(device(2)), caption(MeetRadarRole.Awaited, MeetRadarRole.Asking))
        assertEquals(MeetCaption.SeveralAsking(reduced = false), caption(MeetRadarRole.Awaited, MeetRadarRole.Asking, MeetRadarRole.Asking))
        // Under reduced motion several askers glow; one is still named.
        assertEquals(MeetCaption.SeveralAsking(reduced = true), caption(MeetRadarRole.Asking, MeetRadarRole.Asking, reduced = true))
        assertEquals(MeetCaption.OneAsking(device(2)), caption(MeetRadarRole.Listed, MeetRadarRole.Asking, reduced = true))
    }

    @Test
    fun aTimeoutBlamesNoOne() {
        // The core also times out a step this phone's own holder never took.
        assertEquals(MeetNotice.TimedOut, MeetRadarContent.notice(MeetEnd.TimedOut, device(7)))
        assertEquals(MeetNotice.TimedOut, MeetRadarContent.notice(MeetEnd.TimedOut, null))
    }

    @Test
    fun noticesNameTheOtherDeviceOnlyWhenItActed() {
        assertEquals(MeetNotice.Declined(device(7)), MeetRadarContent.notice(MeetEnd.NotNow, device(7)))
        assertEquals(MeetNotice.Busy(device(7)), MeetRadarContent.notice(MeetEnd.Busy, device(7)))
        assertEquals(MeetNotice.Left(null), MeetRadarContent.notice(MeetEnd.Left, null))
        assertEquals(MeetNotice.CodesDiffer, MeetRadarContent.notice(MeetEnd.Different, device(7)))
        assertEquals(MeetNotice.NotExchanged, MeetRadarContent.notice(MeetEnd.Failed, device(7)))
    }

    @Test
    fun sessionColorsAreNamedByHue() {
        assertEquals(MeetColorName.Red, MeetColorName.of(0xFF0000))
        assertEquals(MeetColorName.Orange, MeetColorName.of(0xFF9500))
        assertEquals(MeetColorName.Yellow, MeetColorName.of(0xFFCC00))
        assertEquals(MeetColorName.Green, MeetColorName.of(0x34C759))
        assertEquals(MeetColorName.Teal, MeetColorName.of(0x30D5C8))
        assertEquals(MeetColorName.Blue, MeetColorName.of(0x007AFF))
        assertEquals(MeetColorName.Purple, MeetColorName.of(0xAF52DE))
        assertEquals(MeetColorName.Pink, MeetColorName.of(0xFF2D95))
        // Too pale or too dark to have a hue.
        assertEquals(MeetColorName.Gray, MeetColorName.of(0x8E8E93))
        assertEquals(MeetColorName.Gray, MeetColorName.of(0x000000))
        // Red wraps round past pink.
        assertEquals(MeetColorName.Red, MeetColorName.of(0xFF0022))
    }
}
