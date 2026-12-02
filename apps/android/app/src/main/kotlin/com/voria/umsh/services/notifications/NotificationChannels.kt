package com.voria.umsh.services.notifications

import android.content.Context
import androidx.annotation.StringRes
import androidx.core.app.NotificationChannelCompat
import androidx.core.app.NotificationManagerCompat
import com.voria.umsh.R

/**
 * The app's notification channels (§6.1), created at process start, the
 * six Settings › Notifications lists. Creating one that exists changes
 * nothing the user set, so this runs every launch; only the name and
 * description follow the language.
 */
object NotificationChannels {
    const val DIRECT = "direct"
    const val GROUPS = "channels"
    const val EMERGENCY = "emergency"

    /** That someone not yet accepted sent a message: quiet, as anyone can send one. */
    const val REQUESTS = "requests"

    /** The radio's foreground service notification: silent, no badge. */
    const val RADIO = "radio"
    const val PROBLEMS = "problems"

    /** One channel, as Settings › Notifications lists it. */
    data class Category(val id: String, @StringRes val name: Int, @StringRes val description: Int)

    /** In the order Settings › Notifications lists them. */
    val categories = listOf(
        Category(DIRECT, R.string.notification_channel_direct, R.string.notification_channel_direct_description),
        Category(GROUPS, R.string.notification_channel_groups, R.string.notification_channel_groups_description),
        Category(EMERGENCY, R.string.notification_channel_emergency, R.string.notification_channel_emergency_description),
        Category(REQUESTS, R.string.notification_channel_requests, R.string.notification_channel_requests_description),
        Category(RADIO, R.string.notification_channel_radio, R.string.notification_channel_radio_description),
        Category(PROBLEMS, R.string.notification_channel_problems, R.string.notification_channel_problems_description),
    )

    fun ensure(context: Context) {
        fun channel(id: String, importance: Int): NotificationChannelCompat.Builder {
            val category = categories.first { it.id == id }
            return NotificationChannelCompat.Builder(id, importance)
                .setName(context.getString(category.name))
                .setDescription(context.getString(category.description))
        }
        NotificationManagerCompat.from(context).createNotificationChannelsCompat(
            listOf(
                channel(DIRECT, NotificationManagerCompat.IMPORTANCE_HIGH).build(),
                channel(GROUPS, NotificationManagerCompat.IMPORTANCE_DEFAULT).build(),
                channel(EMERGENCY, NotificationManagerCompat.IMPORTANCE_HIGH).build(),
                channel(REQUESTS, NotificationManagerCompat.IMPORTANCE_LOW).build(),
                channel(RADIO, NotificationManagerCompat.IMPORTANCE_LOW)
                    .setShowBadge(false)
                    .setSound(null, null)
                    .setVibrationEnabled(false)
                    .build(),
                channel(PROBLEMS, NotificationManagerCompat.IMPORTANCE_DEFAULT).build(),
            ),
        )
    }
}
