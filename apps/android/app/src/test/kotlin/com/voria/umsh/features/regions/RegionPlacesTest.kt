package com.voria.umsh.features.regions

import com.voria.umsh.features.remotemanagement.ValueFormats
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** The places Regions for this place offers, in iOS's order, over the core's own cell geometry. */
class RegionPlacesTest {
    /** The cell [latitude], [longitude] falls in at [precision] bytes: a nibble of each index per byte. */
    private fun cell(latitude: Double, longitude: Double, precision: Int): String {
        val cells = Math.pow(16.0, precision.toDouble())
        val latitudeIndex = ((latitude + 90) / (180 / cells)).toLong()
        val longitudeIndex = ((longitude + 180) / (360 / cells)).toLong()
        val bytes = ByteArray(precision) { index ->
            val shift = 4 * (precision - 1 - index)
            ((((latitudeIndex shr shift) and 0xF) shl 4) or ((longitudeIndex shr shift) and 0xF)).toByte()
        }
        return ValueFormats.hex(bytes)
    }

    private val advertised = cell(44.0521, -123.0868, 5)

    private fun places(request: RegionRequest) = RegionPlaces.offered(request).map { it.place }

    @Test
    fun thePhoneLeadsWhereItStandsForTheNode() {
        val request = RegionRequest(emptyList(), null, advertised, 44.0521, -123.0868, 45.0, -122.0, 48, offersPhone = true)
        assertEquals(listOf(RegionPlace.Phone, RegionPlace.Advertised, RegionPlace.Gnss, RegionPlace.Manual), places(request))
    }

    @Test
    fun acrossTheMeshThereIsNoPhone() {
        val request = RegionRequest(emptyList(), null, advertised, 44.0521, -123.0868, offersPhone = false)
        assertEquals(listOf(RegionPlace.Advertised, RegionPlace.Manual), places(request))
    }

    @Test
    fun aFixInsideTheAdvertisedCellIsNotOffered() {
        val request = RegionRequest(emptyList(), null, advertised, 44.0521, -123.0868, 44.05211, -123.08679, 48)
        assertEquals(listOf(RegionPlace.Advertised, RegionPlace.Manual), places(request))
        assertNull(RegionPlaces.fix(request, RegionPlaces.advertised(request)))
    }

    @Test
    fun aFixOutsideItIsOfferedWithItsAccuracy() {
        val request = RegionRequest(emptyList(), null, advertised, 44.0521, -123.0868, 44.2, -123.0868, 48)
        val fix = RegionPlaces.offered(request).single { it.place == RegionPlace.Gnss }.position!!
        assertEquals(4.8, fix.accuracyM!!, 1e-9)
        assertNull(fix.locationBytes)
    }

    @Test
    fun withNoAdvertTheFixIsOfferedAndAlwaysEnterCoordinatesLast() {
        val request = RegionRequest(emptyList(), null, fixLatitude = 44.0, fixLongitude = -123.0)
        assertEquals(listOf(RegionPlace.Gnss, RegionPlace.Manual), places(request))
        assertEquals(listOf(RegionPlace.Manual), places(RegionRequest(emptyList(), null)))
    }

    @Test
    fun theAdvertisedPlaceCarriesItsCellAsItsUncertainty() {
        val request = RegionRequest(emptyList(), null, advertised, 44.0521, -123.0868)
        val position = RegionPlaces.advertised(request)!!
        assertEquals(advertised, ValueFormats.hex(position.locationBytes!!))
        assertNull(position.accuracyM)
        assertNull(RegionPlaces.advertised(RegionRequest(emptyList(), null, "", 44.0, -123.0)))
    }
}
