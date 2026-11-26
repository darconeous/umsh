package com.voria.umsh.features.regions

import com.voria.umsh.core.MobileRegionOutcomeRecord
import com.voria.umsh.core.MobileRepeaterDraft
import com.voria.umsh.core.draftAdoptRegions
import com.voria.umsh.core.regionCodeFromString
import com.voria.umsh.features.remotemanagement.ValueFormats
import kotlinx.serialization.Serializable

/**
 * What Regions for this place works from (§2.3), as its key holds it:
 * the editor's regions and tag when it opened (the diff's base), and the
 * places the device's own readings give. Strings and numbers only, so a
 * dialog restored after process death opens on the same request.
 */
@Serializable
data class RegionRequest(
    /** The regions the editor listed, as written. */
    val regions: List<String>,
    /** The code the editor tags untagged floods with, as lowercase hex; null never tags. */
    val defaultRegion: String?,
    /** The device's advertised location cell, as lowercase hex, with the place it decodes to. */
    val advertisedCell: String? = null,
    val advertisedLatitude: Double? = null,
    val advertisedLongitude: Double? = null,
    /** What the device's receiver reports, when it has one. */
    val fixLatitude: Double? = null,
    val fixLongitude: Double? = null,
    val fixAccuracyDecimeters: Int? = null,
    /** Where this phone is stands for where the device is: a link at the device, never across the mesh. */
    val offersPhone: Boolean = false,
) {
    val defaultRegionCode: ByteArray? get() = defaultRegion?.let(ValueFormats::octets)

    companion object {
        /** The tag a draft holds, as a suggestion compares against: empty text never tags (iOS `currentDefaultRegion`). */
        fun defaultCode(draft: MobileRepeaterDraft): ByteArray? =
            draft.defaultRegion.text.takeIf { it.isNotBlank() }?.let { runCatching { regionCodeFromString(it) }.getOrNull() }
    }
}

/**
 * A suggestion accepted in Regions for this place, waiting for the editor
 * that opened it (§2.3): the outcome, a complete list and tag, and the
 * base it was computed against.
 */
@Serializable
data class RegionsOutcome(
    val regions: List<String>,
    /** The resulting tag, as lowercase hex; null never tags. */
    val defaultRegion: String?,
    val baseRegions: List<String>,
    val baseDefault: String?,
) {
    /**
     * [draft] with the outcome adopted, when the draft still holds exactly
     * the base; null otherwise. An outcome is the whole resulting list, so
     * one computed against a list that has since changed (an edit, a
     * reading after process death) would undo whatever changed: dropped.
     */
    fun adoptedBy(draft: MobileRepeaterDraft): MobileRepeaterDraft? {
        if (draft.regions.value != baseRegions) return null
        if (RegionRequest.defaultCode(draft)?.let(ValueFormats::hex) != baseDefault) return null
        return draftAdoptRegions(draft, regions, defaultRegion?.let(ValueFormats::octets))
    }

    companion object {
        fun of(outcome: MobileRegionOutcomeRecord, request: RegionRequest) = RegionsOutcome(
            regions = outcome.regions,
            defaultRegion = outcome.defaultRegion?.let(ValueFormats::hex),
            baseRegions = request.regions,
            baseDefault = request.defaultRegion,
        )
    }
}
