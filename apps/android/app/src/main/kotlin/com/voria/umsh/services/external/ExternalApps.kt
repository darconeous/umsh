package com.voria.umsh.services.external

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import androidx.browser.customtabs.CustomTabsIntent
import androidx.core.net.toUri

/**
 * Where the app hands the user to another app: a web page in a Custom Tab
 * (the map's attribution links), a place in a map app (Open in maps app),
 * a file to the Sharesheet (Share diagnostics).
 * A seam, so connected tests record the launch rather than leave the app;
 * Android's resolver is never asked in a test unless the test says so.
 */
interface ExternalApps {
    /** [url] in a Custom Tab; failing that, any browser; failing that, nothing. */
    fun openWebPage(context: Context, url: String)

    /** Some app on the phone opens `geo:` links (the manifest's `<queries>` lets the app see it). */
    fun canOpenGeo(context: Context): Boolean

    /** [uri], a `geo:` link, in whatever map app the phone has; nothing when none takes it. */
    fun openGeo(context: Context, uri: String)

    /** [chooser], an `Intent.createChooser`, to the Sharesheet. */
    fun share(context: Context, chooser: Intent)

    /** The app's own: the system's apps. */
    object System : ExternalApps {
        override fun openWebPage(context: Context, url: String) {
            val uri = url.toUri()
            try {
                CustomTabsIntent.Builder().build().launchUrl(context, uri)
            } catch (_: ActivityNotFoundException) {
                try {
                    context.startActivity(Intent(Intent.ACTION_VIEW, uri))
                } catch (_: ActivityNotFoundException) {
                    // No browser: nothing opens.
                }
            }
        }

        override fun canOpenGeo(context: Context): Boolean =
            context.packageManager.queryIntentActivities(Intent(Intent.ACTION_VIEW, PROBE.toUri()), PackageManager.MATCH_DEFAULT_ONLY)
                .isNotEmpty()

        override fun openGeo(context: Context, uri: String) {
            try {
                context.startActivity(Intent(Intent.ACTION_VIEW, uri.toUri()))
            } catch (_: ActivityNotFoundException) {
                // The map app went away since the menu was drawn: nothing opens.
            }
        }

        override fun share(context: Context, chooser: Intent) {
            try {
                context.startActivity(chooser)
            } catch (_: ActivityNotFoundException) {
                // No Sharesheet: nothing opens.
            }
        }

        /** Any `geo:` link: what a map app declares it opens. */
        private const val PROBE = "geo:0,0"
    }
}
