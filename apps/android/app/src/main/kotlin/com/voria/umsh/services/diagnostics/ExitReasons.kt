package com.voria.umsh.services.diagnostics

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context

/** How this app's last process ended, as Android recorded it (`ApplicationExitInfo`). */
data class LastExit(
    /** A fixed word for the reason, such as `crash` or `low-memory`. */
    val reason: String,
    val timeMs: Long,
    /** Android's own description, when it gave one. */
    val description: String?,
)

/** The `last-exit:` header line's source. */
object ExitReasons {
    /** The newest exit Android kept for this app; null when it kept none, or will not say. */
    fun last(context: Context): LastExit? = runCatching {
        context.getSystemService(ActivityManager::class.java)
            .getHistoricalProcessExitReasons(context.packageName, 0, 1)
            .firstOrNull()
            ?.let { LastExit(word(it.reason), it.timestamp, it.description?.takeIf(String::isNotBlank)) }
    }.getOrNull()

    /** `ApplicationExitInfo`'s reasons as fixed words for support; the number for one this build does not know. */
    fun word(reason: Int): String = when (reason) {
        ApplicationExitInfo.REASON_UNKNOWN -> "unknown"
        ApplicationExitInfo.REASON_EXIT_SELF -> "exit-self"
        ApplicationExitInfo.REASON_SIGNALED -> "signaled"
        ApplicationExitInfo.REASON_LOW_MEMORY -> "low-memory"
        ApplicationExitInfo.REASON_CRASH -> "crash"
        ApplicationExitInfo.REASON_CRASH_NATIVE -> "crash-native"
        ApplicationExitInfo.REASON_ANR -> "anr"
        ApplicationExitInfo.REASON_INITIALIZATION_FAILURE -> "initialization-failure"
        ApplicationExitInfo.REASON_PERMISSION_CHANGE -> "permission-change"
        ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE -> "excessive-resource-usage"
        ApplicationExitInfo.REASON_USER_REQUESTED -> "user-requested"
        ApplicationExitInfo.REASON_USER_STOPPED -> "user-stopped"
        ApplicationExitInfo.REASON_DEPENDENCY_DIED -> "dependency-died"
        ApplicationExitInfo.REASON_OTHER -> "other"
        REASON_FREEZER -> "freezer"
        REASON_PACKAGE_STATE_CHANGE -> "package-state-change"
        REASON_PACKAGE_UPDATED -> "package-updated"
        else -> "reason-$reason"
    }

    // Added in API 33–34; by value, since this app runs from API 31 (the system's own number is recorded either way).
    private const val REASON_FREEZER = 14
    private const val REASON_PACKAGE_STATE_CHANGE = 15
    private const val REASON_PACKAGE_UPDATED = 16
}
