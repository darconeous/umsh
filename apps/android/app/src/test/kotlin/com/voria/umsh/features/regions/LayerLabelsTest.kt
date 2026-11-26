package com.voria.umsh.features.regions

import com.voria.umsh.R
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Every layer the region database is built from has words of its own; an unknown one reads as a region. */
class LayerLabelsTest {
    /** The layer ids under `layers:` in `regions/policy.yaml`, the build's own list. */
    private fun policyLayers(): List<String> {
        val policy = generateSequence(File("").absoluteFile) { it.parentFile }
            .map { File(it, "regions/policy.yaml") }
            .first { it.isFile }
        val lines = policy.readLines()
        val start = lines.indexOfFirst { it.trimEnd() == "layers:" }
        return lines.drop(start + 1)
            .takeWhile { it.isBlank() || it.startsWith(" ") || it.startsWith("#") }
            .mapNotNull { Regex("^  ([a-z_]+):\\s*$").find(it)?.groupValues?.get(1) }
    }

    @Test
    fun everyLayerInThePolicyHasALabel() {
        val layers = policyLayers()
        assertTrue("found $layers", layers.containsAll(listOf("commercial_airport", "positioned_iata", "metro", "country", "us_state", "custom")))
        layers.forEach { assertNotEquals(it, R.string.region_layer_other, LayerLabels.label(it)) }
    }

    @Test
    fun theBoardsWordsGoWithTheirLayers() {
        assertEquals(R.string.region_layer_metro, LayerLabels.label("metro"))
        assertEquals(R.string.region_layer_state, LayerLabels.label("us_state"))
        assertEquals(R.string.region_layer_custom, LayerLabels.label("custom"))
        assertEquals(R.string.region_layer_other, LayerLabels.label("lunar_crater"))
    }
}
