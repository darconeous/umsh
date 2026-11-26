package com.voria.umsh.features.regions

import androidx.annotation.StringRes
import com.voria.umsh.R

/**
 * What kind of place a region is, by the database layer that matched it
 * (`regions/policy.yaml`): "metro area", "state or province". A layer
 * this build does not know reads as a region and nothing more.
 */
object LayerLabels {
    @StringRes
    fun label(layer: String): Int = when (layer) {
        "commercial_airport" -> R.string.region_layer_airport
        "positioned_iata" -> R.string.region_layer_location_code
        "metro" -> R.string.region_layer_metro
        "country" -> R.string.region_layer_country
        "us_state" -> R.string.region_layer_state
        "custom" -> R.string.region_layer_custom
        else -> R.string.region_layer_other
    }
}
