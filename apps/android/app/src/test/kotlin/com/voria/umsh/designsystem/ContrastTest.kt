package com.voria.umsh.designsystem

import androidx.compose.material3.ColorScheme
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * WCAG 2.x contrast of the app's colors (P5b): text at 4.5:1, marks and
 * large text at 3:1. The fallback scheme is checked pair by pair; the fixed
 * colors, which stay put under dynamic color, also against the lightest
 * and darkest surface a dynamic scheme can give (Material's surface tones:
 * 87 to 100 in light, 4 to 24 in dark). Text is held to the surfaces text
 * sits on: light surface dim (tone 87) is never one, and the caution color
 * reaches only 4.23:1 there.
 */
class ContrastTest {
    @Test
    fun theFallbackSchemesTextPairsReachAa() {
        for ((name, scheme) in listOf("light" to FallbackLightScheme, "dark" to FallbackDarkScheme)) {
            for ((pair, colors) in textPairs(scheme)) {
                assertAtLeast("$name $pair", colors.first, colors.second, TEXT)
            }
            assertAtLeast("$name outline on surface", scheme.outline, scheme.surface, MARK)
        }
    }

    @Test
    fun warningBannersAndSentBubblesReachAa() {
        for ((name, warning) in listOf("light" to WarningLight, "dark" to WarningDark)) {
            assertAtLeast("$name warning", warning.onContainer, warning.container, TEXT)
        }
        for (security in MessageSecurity.entries) {
            assertAtLeast("white on the $security bubble", FixedLight.onSent, FixedLight.sent(security), TEXT)
        }
    }

    @Test
    fun fixedColorsHoldOnAnyDynamicSurface() {
        for ((name, fixed, tones) in listOf(Triple("light", FixedLight, LIGHT_SURFACE_TONES), Triple("dark", FixedDark, DARK_SURFACE_TONES))) {
            for (tone in tones) {
                val surface = toneLuminance(tone)
                // A ping's "No reply" is text.
                if (tone !in NO_TEXT_TONES) {
                    assertAtLeast("$name caution text on tone $tone", luminance(fixed.caution), surface, TEXT)
                }
                // The connected dot is a mark.
                assertAtLeast("$name connected dot on tone $tone", luminance(fixed.connected), surface, MARK)
            }
        }
    }

    /**
     * The channel badges' white lettering is scaled to the avatar, so it is
     * large text (3:1); the star beside an avatar is the one recorded
     * exception (1.75 on light surfaces), carried by its filled shape.
     */
    @Test
    fun channelBadgesAreLargeTextAndTheStarIsTheOneException() {
        for (fixed in listOf(FixedLight, FixedDark)) {
            assertAtLeast("white on Public", Color.White, fixed.publicChannel, LARGE_TEXT)
            assertAtLeast("white on EMERGENCY", Color.White, fixed.emergencyChannel, LARGE_TEXT)
        }
        val star = contrast(luminance(FixedColors.FavoriteStar), luminance(FallbackLightScheme.surface))
        assertTrue("the star's exception is recorded at about 1.75:1, now $star", star < MARK)
    }

    private fun textPairs(scheme: ColorScheme): List<Pair<String, Pair<Color, Color>>> = listOf(
        "onPrimary on primary" to (scheme.onPrimary to scheme.primary),
        "onPrimaryContainer on primaryContainer" to (scheme.onPrimaryContainer to scheme.primaryContainer),
        "onSecondary on secondary" to (scheme.onSecondary to scheme.secondary),
        "onSecondaryContainer on secondaryContainer" to (scheme.onSecondaryContainer to scheme.secondaryContainer),
        "onTertiary on tertiary" to (scheme.onTertiary to scheme.tertiary),
        "onTertiaryContainer on tertiaryContainer" to (scheme.onTertiaryContainer to scheme.tertiaryContainer),
        "onError on error" to (scheme.onError to scheme.error),
        "onErrorContainer on errorContainer" to (scheme.onErrorContainer to scheme.errorContainer),
        "onBackground on background" to (scheme.onBackground to scheme.background),
        "inverseOnSurface on inverseSurface" to (scheme.inverseOnSurface to scheme.inverseSurface),
        "primary text on surface" to (scheme.primary to scheme.surface),
        "error text on surface" to (scheme.error to scheme.surface),
    ) + listOf(
        "surface" to scheme.surface,
        "surfaceContainerLowest" to scheme.surfaceContainerLowest,
        "surfaceContainerLow" to scheme.surfaceContainerLow,
        "surfaceContainer" to scheme.surfaceContainer,
        "surfaceContainerHigh" to scheme.surfaceContainerHigh,
        "surfaceContainerHighest" to scheme.surfaceContainerHighest,
    ).flatMap { (name, background) ->
        listOf(
            "onSurface on $name" to (scheme.onSurface to background),
            "onSurfaceVariant on $name" to (scheme.onSurfaceVariant to background),
        )
    }

    private fun assertAtLeast(what: String, foreground: Color, background: Color, minimum: Double) =
        assertAtLeast(what, luminance(foreground), luminance(background), minimum)

    private fun assertAtLeast(what: String, foreground: Double, background: Double, minimum: Double) {
        val ratio = contrast(foreground, background)
        assertTrue("$what is %.2f:1, under %.1f:1".format(ratio, minimum), ratio >= minimum)
    }

    private companion object {
        const val TEXT = 4.5
        const val LARGE_TEXT = 3.0
        const val MARK = 3.0
        val LIGHT_SURFACE_TONES = listOf(87, 90, 92, 94, 96, 98, 100)
        val DARK_SURFACE_TONES = listOf(4, 6, 10, 12, 17, 22, 24)

        /** Light surface dim: a surface Material draws, never behind the app's text. */
        val NO_TEXT_TONES = setOf(87)

        fun contrast(a: Double, b: Double): Double = (max(a, b) + 0.05) / (min(a, b) + 0.05)

        /** WCAG relative luminance of an sRGB color. */
        fun luminance(color: Color): Double {
            val argb = color.toArgb()
            fun channel(shift: Int): Double {
                val c = ((argb shr shift) and 0xFF) / 255.0
                return if (c <= 0.04045) c / 12.92 else ((c + 0.055) / 1.055).pow(2.4)
            }
            return 0.2126 * channel(16) + 0.7152 * channel(8) + 0.0722 * channel(0)
        }

        /** The luminance of a Material tone (CIE L*), whatever its hue: tone fixes Y. */
        fun toneLuminance(tone: Int): Double {
            val l = tone.toDouble()
            return if (l > 8) ((l + 16) / 116).pow(3) else l / 903.2962962
        }
    }
}
