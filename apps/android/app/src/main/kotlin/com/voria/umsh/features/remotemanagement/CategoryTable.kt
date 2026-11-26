package com.voria.umsh.features.remotemanagement

import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
import com.voria.umsh.R
import com.voria.umsh.core.MobileDraftKind
import com.voria.umsh.core.UlcpManageCategory

/**
 * Manage device's categories (iOS `ManageDeviceCategory`): each one's
 * title and icon, in iOS's order, and the draft it edits. A device is
 * offered only the categories it reports something for: a screen that
 * could only be empty is worse than none.
 */
object CategoryTable {
    data class Entry(val category: UlcpManageCategory, @param:StringRes val title: Int, @param:DrawableRes val icon: Int)

    /**
     * The categories this build has pages for, in iOS's order. The rest
     * (Bluetooth, Wi-Fi, Network, Bridge, Repeater, Peer nodes) are
     * offered once their pages exist (P4i–P4j).
     */
    val BUILT: List<Entry> = listOf(
        Entry(UlcpManageCategory.POWER, R.string.manage_category_power, R.drawable.ic_battery_full),
        Entry(UlcpManageCategory.SENSORS, R.string.manage_category_sensors, R.drawable.ic_thermostat),
        Entry(UlcpManageCategory.RADIO, R.string.manage_category_radio, R.drawable.ic_cell_tower),
        Entry(UlcpManageCategory.STATISTICS, R.string.manage_category_statistics, R.drawable.ic_bar_chart),
        Entry(UlcpManageCategory.IDENTITY, R.string.manage_category_identity, R.drawable.ic_badge),
        Entry(UlcpManageCategory.GNSS, R.string.manage_category_gnss, R.drawable.ic_location_on),
        Entry(UlcpManageCategory.TIME, R.string.manage_category_time, R.drawable.ic_schedule),
    )

    /** The built categories [view]'s device reports anything for, in order. */
    fun offered(view: ManagedView): List<Entry> = BUILT.filter { view.properties(it.category).isNotEmpty() }

    fun entry(category: UlcpManageCategory): Entry? = BUILT.firstOrNull { it.category == category }

    /** The draft a category's page edits; null for a page that only reports. */
    fun draftKind(category: UlcpManageCategory): MobileDraftKind? = when (category) {
        UlcpManageCategory.RADIO -> MobileDraftKind.RADIO
        UlcpManageCategory.IDENTITY -> MobileDraftKind.IDENTITY
        UlcpManageCategory.GNSS -> MobileDraftKind.GNSS
        UlcpManageCategory.TIME -> MobileDraftKind.TIME
        UlcpManageCategory.BLUETOOTH -> MobileDraftKind.BLUETOOTH
        UlcpManageCategory.WIFI -> MobileDraftKind.WIFI
        UlcpManageCategory.NETWORK -> MobileDraftKind.NETWORK
        UlcpManageCategory.BRIDGE -> MobileDraftKind.BRIDGE
        UlcpManageCategory.REPEATER -> MobileDraftKind.REPEATER
        UlcpManageCategory.POWER,
        UlcpManageCategory.SENSORS,
        UlcpManageCategory.STATISTICS,
        UlcpManageCategory.PEER_NODES,
        -> null
    }
}
