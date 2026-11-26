package com.voria.umsh.services.mobilecore

import com.voria.umsh.core.MobileLimitsRecord
import com.voria.umsh.core.mobileLimits

/**
 * The core's limits and recommendations (`mobile_limits()`), read once per
 * process: fixed by the build, so the app can never disagree with the core
 * about a range, a default or a threshold.
 */
object CoreLimits {
    val record: MobileLimitsRecord by lazy { mobileLimits() }
}
