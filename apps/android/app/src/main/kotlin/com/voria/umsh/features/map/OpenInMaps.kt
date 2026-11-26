package com.voria.umsh.features.map

import com.voria.umsh.designsystem.CoordinateText
import com.voria.umsh.models.MapNode
import java.net.URLEncoder

/**
 * Open in maps app (`map.svg` 4): a node's place as a `geo:` link, which
 * whatever map app the phone has opens with a pin there. The coordinates
 * carry only the digits the node's cell supports, as Copy coordinates does;
 * the label names the pin in apps that show one.
 */
object OpenInMaps {
    /**
     * "geo:44.0521,-123.0868?q=44.0521,-123.0868(Ridge%20Medic)": centered
     * on the point, with a labeled pin there (the `q` form, which map apps
     * mark; a bare `geo:` only centers).
     */
    fun geoUri(latitude: Double, longitude: Double, cellMeters: Double?, label: String?): String {
        val digits = CoordinateText.digits(cellMeters)
        val point = "${CoordinateText.degrees(latitude, digits)},${CoordinateText.degrees(longitude, digits)}"
        // The title's bidi isolates are for this app's layout, not another app's search.
        val name = label?.filterNot { it in '⁦'..'⁩' }?.trim()?.takeIf { it.isNotEmpty() }?.let { "(${encode(it)})" }.orEmpty()
        return "geo:$point?q=$point$name"
    }

    fun geoUri(node: MapNode, label: String?): String = geoUri(node.latitude, node.longitude, node.cellMeters, label)

    /** Percent-encoding for a URI's query, spaces as %20 (a `+` would be read literally by some apps). */
    private fun encode(text: String): String = URLEncoder.encode(text, Charsets.UTF_8.name()).replace("+", "%20")
}
