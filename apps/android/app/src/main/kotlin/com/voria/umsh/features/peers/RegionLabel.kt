package com.voria.umsh.features.peers

import com.voria.umsh.core.regionCodeDescription
import com.voria.umsh.core.regionCodeFromString
import com.voria.umsh.models.Octets
import java.util.Locale

/**
 * A region code as a person reads it: its short code (`EUG`), else
 * `0xC0F9`, as iOS shows it. A code hashed from a name cannot be named
 * again: the name is not in the code, and the region database names only
 * the regions it holds (P4-D6).
 */
internal fun regionLabel(code: Octets): String {
    val hex = regionHex(code.toByteArray())
    val description = try {
        regionCodeDescription(code.toByteArray())
    } catch (_: Exception) {
        null
    }
    return description?.takeIf { !it.equals(hex, ignoreCase = true) } ?: hex
}

/**
 * A region as an operator wrote it, made presentable (P4-D4, iOS
 * `RegionCodeText.label(region:)`): a short code uppercase, however it was
 * typed, as airport and country codes are written everywhere else; a
 * literal hex code in the one spelling, `0x1234`; a name as written, since
 * its capitals are the operator's. Text the core does not take as a region
 * is shown unchanged.
 */
internal fun regionText(region: String): String {
    val code = try {
        regionCodeFromString(region)
    } catch (_: Exception) {
        return region
    }
    val hex = regionHex(code)
    if (region.equals(hex, ignoreCase = true)) return hex
    return if (isShortRegionCode(region)) region.uppercase(Locale.ROOT) else region
}

/**
 * One to three ASCII letters or digits: a code that encodes directly
 * rather than hashing (`packet-options.md` § Region Code Encoding).
 */
internal fun isShortRegionCode(region: String): Boolean =
    region.length in 1..3 && region.all { it.code < 0x80 && it.isLetterOrDigit() }

private fun regionHex(code: ByteArray): String =
    "0x" + code.joinToString("") { "%02X".format(Locale.ROOT, it.toInt() and 0xFF) }
