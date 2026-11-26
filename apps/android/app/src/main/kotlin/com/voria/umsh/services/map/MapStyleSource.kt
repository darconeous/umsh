package com.voria.umsh.services.map

import android.content.res.AssetManager

/**
 * Where the map's style comes from: the map, the place picker and the
 * peer card's snapshot all ask here, so a test swaps in a style with no
 * network sources and nothing on screen ever fetches a tile.
 */
fun interface MapStyleSource {
    /** The style JSON for the light or [dark] basemap. */
    fun styleJson(dark: Boolean): String

    companion object {
        /**
         * Where the vector tiles (and the low-zoom relief) come from: the one
         * place the tile host is named. The bundled styles carry
         * [HOST_PLACEHOLDER] in its place.
         */
        const val OPENFREEMAP = "https://tiles.openfreemap.org"

        /** What the bundled styles name the tile host by. */
        const val HOST_PLACEHOLDER = "{{OPENFREEMAP}}"

        /**
         * OpenFreeMap's Positron (light) and Dark styles (P4-D24), bundled
         * with their sprites and glyphs (`asset://map/…`), the tile host
         * filled in from [OPENFREEMAP]. Read once per process.
         */
        fun bundled(assets: AssetManager): MapStyleSource {
            val light by lazy { read(assets, "map/style-light.json") }
            val dark by lazy { read(assets, "map/style-dark.json") }
            return MapStyleSource { if (it) dark else light }
        }

        /**
         * A style with no sources at all, only a background: what tests and
         * shots draw on, so no request ever leaves the emulator.
         */
        val blank = MapStyleSource { dark ->
            val background = if (dark) "#1b1d21" else "#f2efe9"
            """{"version":8,"name":"blank","sources":{},""" +
                """"layers":[{"id":"background","type":"background","paint":{"background-color":"$background"}}]}"""
        }

        private fun read(assets: AssetManager, path: String): String =
            assets.open(path).use { it.readBytes().decodeToString() }.replace(HOST_PLACEHOLDER, OPENFREEMAP)
    }
}
