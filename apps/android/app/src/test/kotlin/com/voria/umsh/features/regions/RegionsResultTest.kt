package com.voria.umsh.features.regions

import com.voria.umsh.core.MobileChoiceField
import com.voria.umsh.core.MobileOptionalIntegerField
import com.voria.umsh.core.MobileRegionOutcomeRecord
import com.voria.umsh.core.MobileRepeaterDraft
import com.voria.umsh.core.MobileTextField
import com.voria.umsh.core.MobileTextListField
import com.voria.umsh.core.regionCodeFromString
import com.voria.umsh.features.remotemanagement.ValueFormats
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

/** A `Regions` result is adopted only while the draft holds its base (§2.3), through the core's `draft_adopt_regions`. */
class RegionsResultTest {
    private fun draft(regions: List<String>, tag: String, tagKnown: Boolean = true) = MobileRepeaterDraft(
        readingRevision = 1u,
        mode = MobileChoiceField(1u, true, 1, 1),
        regions = MobileTextListField(2u, true, regions, regions),
        defaultRegion = MobileTextField(3u, tagKnown, tag, tag),
        minRssi = MobileOptionalIntegerField(4u, true, null, null),
        minSnr = MobileOptionalIntegerField(5u, true, null, null),
    )

    private val eug = ValueFormats.hex(regionCodeFromString("EUG"))
    private val or = ValueFormats.hex(regionCodeFromString("OR"))

    private fun outcome(request: RegionRequest) = RegionsOutcome.of(
        MobileRegionOutcomeRecord(listOf("OR", "SJC", "EUG"), ValueFormats.octets(eug), changesAnything = true),
        request,
    )

    @Test
    fun anOutcomeIsAdoptedOnItsBase() {
        val current = draft(listOf("OR", "SJC"), "or")
        val request = RegionRequest(current.regions.value, RegionRequest.defaultCode(current)?.let(ValueFormats::hex))
        assertEquals(or, request.defaultRegion)
        val adopted = assertNotNullAndGet(outcome(request).adoptedBy(current))
        assertEquals(listOf("OR", "SJC", "EUG"), adopted.regions.value)
        assertEquals("EUG", adopted.defaultRegion.text)
    }

    @Test
    fun anOutcomeIsDroppedOnceTheListChanged() {
        val base = draft(listOf("OR", "SJC"), "")
        val request = RegionRequest(base.regions.value, null)
        assertNull(request.defaultRegion)
        assertNull(outcome(request).adoptedBy(draft(listOf("OR"), "")))
        assertNull(outcome(request).adoptedBy(draft(listOf("SJC", "OR"), "")))
    }

    @Test
    fun anOutcomeIsDroppedOnceTheTagChanged() {
        val request = RegionRequest(listOf("OR", "SJC"), null)
        assertNull(outcome(request).adoptedBy(draft(listOf("OR", "SJC"), "SJC")))
    }

    @Test
    fun theSameTagSpelledAnotherWayIsStillTheBase() {
        val request = RegionRequest(listOf("OR", "SJC"), or)
        assertNotNull(outcome(request).adoptedBy(draft(listOf("OR", "SJC"), "Or")))
    }

    @Test
    fun aDeviceThatHasNoTagKeepsNone() {
        val current = draft(listOf("OR"), "", tagKnown = false)
        val adopted = assertNotNullAndGet(outcome(RegionRequest(listOf("OR"), null)).adoptedBy(current))
        assertEquals(listOf("OR", "SJC", "EUG"), adopted.regions.value)
        assertEquals("", adopted.defaultRegion.text)
    }

    private fun <T : Any> assertNotNullAndGet(value: T?): T {
        assertNotNull(value)
        return value!!
    }
}
