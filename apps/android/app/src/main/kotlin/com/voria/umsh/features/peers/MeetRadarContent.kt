package com.voria.umsh.features.peers

import com.voria.umsh.models.MeetDevice
import com.voria.umsh.models.MeetEnd
import com.voria.umsh.models.MeetExchange
import com.voria.umsh.models.MeetState
import kotlin.math.max
import kotlin.math.min

/** What a device on the radar is doing in the exchange. */
enum class MeetRadarRole {
    /** Listed, nothing under way with it. */
    Listed,

    /** It asked this phone and waits for a tap. Any number can at once. */
    Asking,

    /** This phone asked it, or is in an attempt with it. */
    Awaited,
}

/** A device the radar draws, and its part in the exchange. */
data class MeetRadarEntry(val device: MeetDevice, val role: MeetRadarRole) {
    val id: Long get() = device.id
}

/**
 * The line under the radar (iOS `MeetRadarContent.caption`), as a kind:
 * the page words it, naming a model only when this app knows it
 * ([meetKnownModelName]).
 */
sealed interface MeetCaption {
    /** Several devices ask; [reduced] when they glow rather than bounce. */
    data class SeveralAsking(val reduced: Boolean) : MeetCaption

    /** One device asks: tap it. */
    data class OneAsking(val device: MeetDevice) : MeetCaption

    /** This phone asked [device], or is in an attempt with it. */
    data class Waiting(val device: MeetDevice) : MeetCaption

    /** Nothing nearby: open Add peer on the other device. */
    data object Empty : MeetCaption

    /** Devices listed, none asking: pick the color on their screen. */
    data object PickColor : MeetCaption
}

/**
 * Why an attempt, or an ask of this phone's, ended, shown briefly over the
 * radar (iOS `MeetRadarContent.endingNotice`). Each that names the other
 * device carries it, when known, for its model's name.
 */
sealed interface MeetNotice {
    data class Declined(val device: MeetDevice?) : MeetNotice

    data class Busy(val device: MeetDevice?) : MeetNotice

    data class Left(val device: MeetDevice?) : MeetNotice

    /** Names no one: the core also times out a step this phone's own holder never took. */
    data object TimedOut : MeetNotice

    data object CodesDiffer : MeetNotice

    data object NotExchanged : MeetNotice
}

/** What Add peer's radar shows for a meet state (`docs/ux/src/apps/import-discovery-sharing.md`, Meet in person). */
object MeetRadarContent {
    /**
     * The devices to draw: every listed one, each that asked this phone
     * marked as asking, plus the device this phone asked or is in an
     * attempt with. That one stops sending Hellos once an attempt begins,
     * so its row can age out of [MeetState.devices] before the attempt
     * does; it is then appended.
     */
    fun entries(state: MeetState?): List<MeetRadarEntry> {
        if (state == null) return emptyList()
        val entries = state.devices.map { MeetRadarEntry(it, if (it.asks) MeetRadarRole.Asking else MeetRadarRole.Listed) }.toMutableList()
        val awaited = when (val exchange = state.exchange) {
            is MeetExchange.Asking -> exchange.device
            is MeetExchange.Accepted -> exchange.device
            is MeetExchange.Comparing -> exchange.device
            MeetExchange.Closed, MeetExchange.Opening, MeetExchange.Idle, is MeetExchange.Ended, is MeetExchange.Exchanged -> null
        } ?: return entries
        val index = entries.indexOfFirst { it.id == awaited.id }
        if (index >= 0) {
            entries[index] = MeetRadarEntry(entries[index].device, MeetRadarRole.Awaited)
        } else {
            entries += MeetRadarEntry(awaited, MeetRadarRole.Awaited)
        }
        return entries
    }

    /**
     * The line under the radar. Devices asking this phone come first, since
     * only a tap answers them. [reducedMotion] names how they are drawn:
     * glowing rather than bouncing.
     */
    fun caption(entries: List<MeetRadarEntry>, reducedMotion: Boolean = false): MeetCaption {
        val asking = entries.filter { it.role == MeetRadarRole.Asking }
        if (asking.size > 1) return MeetCaption.SeveralAsking(reducedMotion)
        asking.firstOrNull()?.let { return MeetCaption.OneAsking(it.device) }
        entries.firstOrNull { it.role == MeetRadarRole.Awaited }?.let { return MeetCaption.Waiting(it.device) }
        return if (entries.isEmpty()) MeetCaption.Empty else MeetCaption.PickColor
    }

    /** Why an attempt, or an ask of this phone's to [device], ended. */
    fun notice(reason: MeetEnd, device: MeetDevice?): MeetNotice = when (reason) {
        MeetEnd.NotNow -> MeetNotice.Declined(device)
        MeetEnd.Busy -> MeetNotice.Busy(device)
        MeetEnd.Left -> MeetNotice.Left(device)
        MeetEnd.TimedOut -> MeetNotice.TimedOut
        MeetEnd.Different -> MeetNotice.CodesDiffer
        MeetEnd.Failed -> MeetNotice.NotExchanged
    }
}

/**
 * A session color as TalkBack names it: a coarse hue, enough to tell apart
 * the colors on two screens, since the core renews a key whose hue sits
 * close to a same-model neighbor's. The page words each.
 */
enum class MeetColorName {
    Red,
    Orange,
    Yellow,
    Green,
    Teal,
    Blue,
    Purple,
    Pink,
    Gray,
    ;

    companion object {
        /** The name of `0xRRGGBB` [rgb]: gray when it is too dark or too pale to have a hue. */
        fun of(rgb: Int): MeetColorName {
            val red = ((rgb shr 16) and 0xFF) / 255.0
            val green = ((rgb shr 8) and 0xFF) / 255.0
            val blue = (rgb and 0xFF) / 255.0
            val high = max(red, max(green, blue))
            val chroma = high - min(red, min(green, blue))
            if (high == 0.0 || chroma / high < 0.2) return Gray
            var hue = when (high) {
                red -> 60 * ((green - blue) / chroma)
                green -> 60 * ((blue - red) / chroma + 2)
                else -> 60 * ((red - green) / chroma + 4)
            }
            if (hue < 0) hue += 360
            return when {
                hue < 15 -> Red
                hue < 45 -> Orange
                hue < 70 -> Yellow
                hue < 160 -> Green
                hue < 195 -> Teal
                hue < 255 -> Blue
                hue < 290 -> Purple
                hue < 345 -> Pink
                else -> Red
            }
        }
    }
}
