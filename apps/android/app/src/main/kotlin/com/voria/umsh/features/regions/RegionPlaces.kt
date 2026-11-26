package com.voria.umsh.features.regions

import androidx.annotation.StringRes
import com.voria.umsh.R
import com.voria.umsh.core.MobileRegionPositionRecord
import com.voria.umsh.core.locationCellContains
import com.voria.umsh.features.remotemanagement.ValueFormats

/** A place regions can be proposed from (iOS `RegionPositionSource.Origin`). */
enum class RegionPlace(@param:StringRes val title: Int, @param:StringRes val detail: Int) {
    /** Where this phone is, standing for where the node is. */
    Phone(R.string.region_place_phone, R.string.region_place_phone_detail),

    /** Where the node says it is, as it announces to the mesh. */
    Advertised(R.string.region_place_advertised, R.string.region_place_advertised_detail),

    /** What the node's own receiver reports. */
    Gnss(R.string.region_place_gnss, R.string.region_place_gnss_detail),

    /** Coordinates the operator types, or chooses on the map. */
    Manual(R.string.region_place_manual, R.string.region_place_manual_detail),
}

/** One offered place, with its position when it is already known (the phone's is read, the manual one typed). */
data class RegionPlaceOption(val place: RegionPlace, val position: MobileRegionPositionRecord?)

/**
 * The places Regions for this place offers, in iOS's order
 * (`RegionSuggestionSheet.swift`, `RepeaterSettingsSection.swift`): this
 * phone first where it stands for the node, which then is the freshest
 * position either has; the node's advertised cell; the node's own fix only
 * where it lies outside that cell (a coarsened advert still contains the
 * fix it came from, so the fix appears exactly when the two disagree);
 * typed coordinates always, and last.
 */
object RegionPlaces {
    fun offered(request: RegionRequest): List<RegionPlaceOption> {
        val advertised = advertised(request)
        val fix = fix(request, advertised)
        return buildList {
            if (request.offersPhone) add(RegionPlaceOption(RegionPlace.Phone, null))
            advertised?.let { add(RegionPlaceOption(RegionPlace.Advertised, it)) }
            fix?.let { add(RegionPlaceOption(RegionPlace.Gnss, it)) }
            add(RegionPlaceOption(RegionPlace.Manual, null))
        }
    }

    /** The node's advertised cell, whose bounds are its uncertainty; null for a node that advertises no position. */
    fun advertised(request: RegionRequest): MobileRegionPositionRecord? {
        val cell = request.advertisedCell?.let(ValueFormats::octets)?.takeIf { it.isNotEmpty() } ?: return null
        val latitude = request.advertisedLatitude ?: return null
        val longitude = request.advertisedLongitude ?: return null
        return MobileRegionPositionRecord(latitude, longitude, cell, null)
    }

    /** The node's measured fix, only where it lies outside [advertised]'s cell. */
    fun fix(request: RegionRequest, advertised: MobileRegionPositionRecord?): MobileRegionPositionRecord? {
        val latitude = request.fixLatitude ?: return null
        val longitude = request.fixLongitude ?: return null
        val cell = advertised?.locationBytes
        if (cell != null && locationCellContains(cell, latitude, longitude)) return null
        return MobileRegionPositionRecord(latitude, longitude, null, request.fixAccuracyDecimeters?.let { it / 10.0 })
    }
}
