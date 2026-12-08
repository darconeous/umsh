package com.voria.umsh.models

import com.voria.umsh.services.mobilecore.ReasonText

/** How one repeater heard the node a step farther from this phone; both null over a bridge. */
data class LegSignal(val rssiDbm: Int?, val snrCentibels: Int?) {
    /** Measured nothing: the leg crossed a link that is not radio. */
    val isBridged: Boolean get() = rssiDbm == null && snrCentibels == null
}

/** A ping's answer (the core's `MobileAppPingReplyRecord`). */
data class PingReply(
    val roundTripMs: Long?,
    /** Radio links the reply crossed, the last one into this phone among them: a direct reply is one. */
    val hopCount: Int?,
    /** The repeaters it named, nearest this phone first. */
    val routeHints: List<RepeaterHint>,
    /** How each of [routeHints] heard the node one step farther from this phone, entry for entry. */
    val traceSignal: List<LegSignal>,
    /** This phone's radio's reading of the last leg. */
    val ownSignal: LegSignal,
    /** Only the ping's retry was answered: the first attempt or its answer was lost. */
    val viaRouteRetry: Boolean,
    /** Repeaters crossed that [routeHints] does not name; null when the hop count is unknown. */
    val unnamedHops: Int?,
    /** Both ways the ping crossed, as the core laid them out. */
    val path: PingRoute = PingRoute.Unreported,
)

/** Which way a hop was sent: out to the peer, or back to this phone. */
enum class PingDirection { Out, Back }

/** What a row of a ping's path stands for (the core's `MobileAppPingStop`). */
sealed interface PingStop {
    data object ThisPhone : PingStop

    data class Repeater(val hint: RepeaterHint) : PingStop

    data object Peer : PingStop
}

/** One row of a ping's path: a stop, and the ways tied to it (`MobileAppPingRowRecord`). */
data class PingRow(
    val stop: PingStop,
    /** The way out passes this stop. */
    val out: Boolean,
    /** The way back passes this stop. */
    val back: Boolean,
    /** The repeaters a lookup of this row's repeater goes through, nearest this phone first; null when unknown. */
    val lookupRoute: List<RepeaterHint>?,
)

/** How a hop's receiver heard it (`MobileAppPingReading`). */
sealed interface PingReading {
    /** Measured off the air: at least one of the two is known. */
    data class Heard(val rssiDbm: Int?, val snrCentibels: Int?) : PingReading

    /** Over a link that is not radio, which measures nothing. */
    data object Bridged : PingReading

    /** The trace named the hop without its signal. */
    data object NoReading : PingReading
}

/** One transmission of either way (`MobileAppPingHopRecord`). */
data class PingHop(
    val direction: PingDirection,
    /** Its place in its way, counted from that way's sender; null when the way's length is unknown. */
    val number: Int?,
    /** The row of the stop that heard it. */
    val heardBy: Int,
    /** The gap it is drawn in, just before the stop that heard it: gap n lies between rows n − 1 and n. */
    val gap: Int,
    val reading: PingReading,
)

/** The stretch of a way its trace lost (`MobileAppPingLostRecord`). */
data class PingLost(
    val fromRow: Int,
    val toRow: Int,
    /** Repeaters it crossed that no trace names, when the hop count says. */
    val unnamed: Int?,
)

/** Both ways a ping crossed (the core's `MobileAppPingPathRecord`). */
data class PingRoute(
    /** Top to bottom: this phone, the repeaters, then the peer. */
    val rows: List<PingRow>,
    /** The way out's hops in the order sent, then the way back's. */
    val hops: List<PingHop>,
    val outLost: PingLost?,
    val backLost: PingLost?,
    /** The peer said how the ping went out. */
    val outReported: Boolean,
    /** Hops the way out took, when known. */
    val outHops: Int?,
    /** Hops the way back took, when known. */
    val backHops: Int?,
) {
    companion object {
        /** This phone and the peer, and nothing known of either way between them. */
        val Unreported = PingRoute(
            rows = listOf(PingRow(PingStop.ThisPhone, out = true, back = true, lookupRoute = null), PingRow(PingStop.Peer, out = true, back = true, lookupRoute = null)),
            hops = emptyList(),
            outLost = null,
            backLost = null,
            outReported = false,
            outHops = null,
            backHops = null,
        )
    }
}

/** How a ping ended. */
sealed interface PingOutcome {
    data class Reply(val reply: PingReply) : PingOutcome

    /** Nothing came back within the core's wait. */
    data object TimedOut : PingOutcome

    /** A newer ping to the same node replaced it. */
    data object Canceled : PingOutcome

    /** It could not be sent: no radio, the core not running, the radio not this phone's. */
    data class Unavailable(val reason: ReasonText, val error: Throwable) : PingOutcome
}
