package com.voria.umsh.features

import com.voria.umsh.features.peers.ExchangeHost
import com.voria.umsh.features.peers.MeetGesture
import com.voria.umsh.models.MeetAskEnd
import com.voria.umsh.models.MeetDevice
import com.voria.umsh.models.MeetEnd
import com.voria.umsh.models.MeetExchange
import com.voria.umsh.models.MeetState
import java.util.Collections
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.flow.MutableStateFlow

/**
 * An exchange a test moves by hand: every state held as long as it likes,
 * including the ones that pass in an instant on the staged air, and any
 * number of devices asking at once. It records what the pages asked of
 * it; a tap is recorded as the gesture [MeetGesture] makes of it, and
 * moves nothing. Leaving the codes and opening again move it back to the
 * radar, as the core does.
 */
class FakeExchangeHost(initial: MeetState? = null) : ExchangeHost {
    override val meet = MutableStateFlow(initial)

    val carries = MutableStateFlow(true)

    override val carriesThisPhone = carries

    override fun carriesThisPhoneNow() = carries.value

    override val ownModel = ANDROID_PHONE

    val calls: MutableList<String> = Collections.synchronizedList(mutableListOf())

    private var askEnds = 0L

    override suspend fun setWanted(wanted: Boolean) {
        calls += "wanted $wanted"
    }

    /** Recorded as `ask N` or `withdraw`; a tap that does nothing is not recorded. */
    override fun tap(device: Long): Deferred<Unit> {
        val exchange = meet.value?.exchange ?: return CompletableDeferred(Unit)
        when (val gesture = MeetGesture.forTap(device, exchange)) {
            is MeetGesture.Ask -> calls += "ask ${gesture.device}"
            MeetGesture.Withdraw -> calls += "withdraw"
            MeetGesture.Ignore -> Unit
        }
        return CompletableDeferred(Unit)
    }

    override fun confirm(same: Boolean) {
        calls += "confirm $same"
    }

    /** As the core does: the attempt is left for both, and the radar opens again. */
    override fun leaveComparison(): Deferred<Unit> {
        if (meet.value?.exchange?.showsCodes == true) {
            calls += "leave comparison"
            reopen()
        }
        return CompletableDeferred(Unit)
    }

    /** As the core does: the radar opens again after an ending. */
    override fun openAgain(): Deferred<Unit> {
        if (meet.value?.exchange is MeetExchange.Ended) {
            calls += "open again"
            reopen()
        }
        return CompletableDeferred(Unit)
    }

    private fun reopen() {
        meet.value = meet.value?.copy(exchange = MeetExchange.Idle, device = null)
    }

    /** Moves the exchange to [exchange], with [device] as the one it is with. */
    fun move(exchange: MeetExchange, device: MeetDevice? = meet.value?.device) {
        meet.value = (meet.value ?: open()).copy(exchange = exchange, device = device)
    }

    /** The devices [ids] ask this phone, in that order; the rest do not. */
    fun asked(vararg ids: Long) {
        val state = meet.value ?: open()
        meet.value = state.copy(devices = state.devices.map { it.copy(asks = it.id in ids) }, askers = ids.toList())
    }

    /** This phone's ask to [device] ended for [reason]; each ending is new, across reopenings. */
    fun askEnded(device: MeetDevice, reason: MeetEnd) {
        val state = meet.value ?: open()
        meet.value = state.copy(exchange = MeetExchange.Idle, device = null, askEnded = MeetAskEnd(device, reason, askEnds++))
    }

    companion object {
        const val IPHONE = 0xFE00
        const val ANDROID_PHONE = 0xFE02
        const val PAGER = 9
        const val TDECK = 11

        /** The radar's four: an iPhone, the T-LoRa Pager, an Android phone and a T-Deck, nearest first. */
        val devices = listOf(
            MeetDevice(1, IPHONE, 0x6E78C8, 3),
            MeetDevice(2, PAGER, 0x2E9C86, 3),
            MeetDevice(3, ANDROID_PHONE, 0xB08A30, 2),
            MeetDevice(4, TDECK, 0xC0607A, 1),
        )

        /** More than the radar holds: the four, and three more. */
        val crowd = devices + listOf(
            MeetDevice(5, PAGER, 0x5A8FD8, 2),
            MeetDevice(6, TDECK, 0xD08850, 1),
            MeetDevice(7, IPHONE, 0x9A70C8, 0),
        )

        val pager = devices[1]

        val tdeck = devices[3]

        fun open(devices: List<MeetDevice> = this.devices) =
            MeetState(ownColorRgb = 0x8E7CC3, devices = devices, device = null, exchange = MeetExchange.Idle)
    }
}
