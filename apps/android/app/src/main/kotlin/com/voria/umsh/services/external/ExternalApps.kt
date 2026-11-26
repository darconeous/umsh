package com.voria.umsh.services.external

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import androidx.browser.customtabs.CustomTabsIntent
import androidx.core.net.toUri

/**
 * Where the app hands the user to another app: a web page in a Custom Tab
 * (the map's attribution links). A seam, so connected tests record the
 * launch rather than leave the app; Android's resolver is never asked in a
 * test.
 */
interface ExternalApps {
    /** [url] in a Custom Tab; failing that, any browser; failing that, nothing. */
    fun openWebPage(context: Context, url: String)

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
    }
}
