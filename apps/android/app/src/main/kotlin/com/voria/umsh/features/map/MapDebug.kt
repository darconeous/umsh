package com.voria.umsh.features.map

import android.graphics.PointF
import com.voria.umsh.BuildConfig
import java.util.concurrent.atomic.AtomicInteger

/**
 * Debug builds: what tests read of the live map, which Compose's semantics
 * cannot see (MapLibre draws on a TextureView). Release builds keep the
 * object but never fill it.
 */
object MapDebug {
    private val live = AtomicInteger()

    /** Map views created and not yet destroyed: the lifecycle contract's check (ADR 0008). */
    val liveMaps: Int get() = live.get()

    private val cards = AtomicInteger()

    /** Peer-card snapshots drawn (rendered, or taken from the cache) and shown. */
    val cardSnapshots: Int get() = cards.get()

    internal fun cardShown() {
        if (BuildConfig.DEBUG) cards.incrementAndGet()
    }

    /** The newest live map's view of itself; read on the main thread. */
    @Volatile
    var probe: Probe? = null
        internal set

    internal fun created() {
        if (BuildConfig.DEBUG) live.incrementAndGet()
    }

    internal fun destroyed() {
        if (BuildConfig.DEBUG) live.decrementAndGet()
    }

    /** One live map, as tests see it. Every call on the main thread. */
    interface Probe {
        /** Where the camera aims, and the padding it aims inside (px). */
        fun camera(): Camera

        /** Where [point] falls on the map view, in its pixels. */
        fun screenPoint(point: LatLon): PointF

        /** The map view's size, in pixels. */
        fun viewSize(): Pair<Int, Int>

        /** What the current style holds of the app's own: what a style reload must put back. */
        fun installed(): Installed
    }

    data class Camera(val target: LatLon, val zoom: Double, val paddingTop: Double, val paddingBottom: Double)

    data class Installed(
        /** How many times a style finished loading in this view. */
        val styleLoads: Int,
        /** Pin images the style holds. */
        val pinImages: Int,
        /** Pins the nodes source draws. */
        val pins: Int,
        /** The key of the pin drawn selected, if any. */
        val selectedKey: String?,
        /** Whether the selected pin's image (with its ring) is in the style. */
        val selectedImagePresent: Boolean,
        val radioMarker: Boolean,
    )
}
