package com.voria.umsh.features.peers

import com.voria.umsh.models.MeetExchange

/**
 * What tapping a device on Add peer's radar does, given where the exchange
 * stands. Both holders tap the device they want: tapping a device that is
 * asking accepts it, tapping the one this phone asked withdraws the ask,
 * and tapping anyone else asks it instead. Being asked holds nothing up,
 * so no tap has to turn anyone down first.
 */
sealed interface MeetGesture {
    /**
     * Ask [device] to exchange, or accept it if it is asking. The core
     * withdraws any ask of this phone's to another device first.
     */
    data class Ask(val device: Long) : MeetGesture

    /** Withdraw this phone's own ask. */
    data object Withdraw : MeetGesture

    /** Nothing: the exchange is opening, under way, or over. */
    data object Ignore : MeetGesture

    companion object {
        /** The gesture a tap on [tapped] makes while the exchange is [exchange]. */
        fun forTap(tapped: Long, exchange: MeetExchange): MeetGesture = when (exchange) {
            MeetExchange.Idle -> Ask(tapped)
            is MeetExchange.Asking -> if (exchange.device.id == tapped) Withdraw else Ask(tapped)
            MeetExchange.Closed, MeetExchange.Opening, is MeetExchange.Accepted,
            is MeetExchange.Comparing, is MeetExchange.Ended, is MeetExchange.Exchanged,
            -> Ignore
        }
    }
}
