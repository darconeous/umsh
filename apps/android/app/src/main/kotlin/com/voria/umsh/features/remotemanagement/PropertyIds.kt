package com.voria.umsh.features.remotemanagement

import com.voria.umsh.core.UlcpManagedPropertyIds
import com.voria.umsh.core.ulcpManagedPropertyIds

/** The property numbers the management pages name, read once from the core's constants (iOS `ulcpProperties`). */
internal object PropertyIds {
    val all: UlcpManagedPropertyIds by lazy { ulcpManagedPropertyIds() }
}
