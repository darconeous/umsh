package com.voria.umsh.services.map

import android.content.Context
import androidx.annotation.MainThread
import org.maplibre.android.MapLibre
import org.maplibre.android.module.http.HttpRequestUtil

/**
 * Brings MapLibre up the first time a map or a snapshot needs it, never in
 * `Application.onCreate`: a headless start (a radio's presence, a
 * notification's reply) never loads `libmaplibre.so`. Hands MapLibre
 * [network]'s client before the first `MapView` or `MapSnapshotter`.
 */
object MapLibreInit {
    /** MapLibre is loaded in this process. */
    @Volatile
    var started = false
        private set

    @MainThread
    fun ensure(context: Context, network: MapNetwork) {
        if (started) return
        MapLibre.getInstance(context.applicationContext)
        HttpRequestUtil.setOkHttpClient(network.client)
        started = true
    }
}
