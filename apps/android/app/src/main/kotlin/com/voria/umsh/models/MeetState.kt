package com.voria.umsh.models

/** A device listed on Nearby: its kind and its color for this visit, nothing of whose it is. */
data class MeetDevice(
    /** Its place on Nearby, stable while it stays listed; what an ask names. */
    val id: Long,
    /** Its model id (`platforms.json`, `boards.json`); 0 when unspecified. */
    val model: Int,
    /** `0xRRGGBB`. */
    val colorRgb: Int,
    /** 0 (far) to 3 (close), once known. */
    val nearness: Int?,
    /** It asked this phone and awaits its holder: asking it back accepts. */
    val asks: Boolean = false,
)

/** Why an exchange ended without contacts crossing. */
enum class MeetEnd { NotNow, Busy, Different, Left, TimedOut, Failed }

/** Where Add peer's exchange stands. */
sealed interface MeetExchange {
    data object Closed : MeetExchange

    data object Opening : MeetExchange

    /** Listed on Nearby, nothing in progress of this phone's; devices may be asking it ([MeetDevice.asks]). */
    data object Idle : MeetExchange

    /** This phone asked [device]; waiting for an answer. Others may have asked it too ([MeetState.askers]). */
    data class Asking(val device: MeetDevice) : MeetExchange

    /** This phone agreed; waiting for [device]. */
    data class Accepted(val device: MeetDevice) : MeetExchange

    /** Both show [code]; [sent] once this phone's holder pressed Same. */
    data class Comparing(val device: MeetDevice, val code: Int, val sent: Boolean) : MeetExchange

    data class Ended(val reason: MeetEnd) : MeetExchange

    /** Contacts crossed; the core has stored [peerAddress] (unsaved). */
    data class Exchanged(val peerAddress: String, val signed: Boolean) : MeetExchange

    /**
     * Both holders compare codes: the one step the code page shows, and the
     * one leaving that page backs out of. Asking, being asked, an accepted
     * ask and an ending all stay on Add peer's radar.
     */
    val showsCodes: Boolean get() = this is Comparing
}

/**
 * An ask of this phone's to [device] that ended without an exchange
 * beginning, for [reason]; the meet goes on. [seq] counts up with every
 * ask that ends, across reopenings, so each one reads as new.
 */
data class MeetAskEnd(val device: MeetDevice, val reason: MeetEnd, val seq: Long)

/** What Add peer shows of the exchange. */
data class MeetState(
    /** This phone's color for this visit, once its session is up. */
    val ownColorRgb: Int?,
    /** The devices heard, oldest first. */
    val devices: List<MeetDevice>,
    /** The device the exchange is with, or was until it ended. */
    val device: MeetDevice?,
    val exchange: MeetExchange,
    /** The ids of the devices asking this phone, oldest ask first. */
    val askers: List<Long> = emptyList(),
    /** How this phone's own ask last ended without an exchange beginning. */
    val askEnded: MeetAskEnd? = null,
)
