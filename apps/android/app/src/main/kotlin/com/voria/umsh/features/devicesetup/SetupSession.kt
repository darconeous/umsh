package com.voria.umsh.features.devicesetup

import com.voria.umsh.core.MobileAppException
import com.voria.umsh.core.MobileDeviceSetup
import com.voria.umsh.core.MobileDeviceSetupRecord
import com.voria.umsh.core.MobileSetupApplyOutcome
import com.voria.umsh.core.MobileSetupDraft
import com.voria.umsh.core.MobileSetupResult
import com.voria.umsh.core.MobileSetupReviewRecord
import com.voria.umsh.core.MobileSetupSetting
import com.voria.umsh.services.mobilecore.AppLog

/**
 * One device being set up, as the setup flow drives it (P4-D7): the
 * core's `MobileDeviceSetup` behind an interface, so a connected test can
 * fake an apply's outcome (a readback the staged devices cannot produce)
 * and see it reach the screen. Every rule (the goal's sections, the
 * values a device can take, the whole apply and readback) is the core's.
 */
interface SetupSession {
    /** Everything the form shows that is not the draft; null once released. Never waits. */
    fun snapshot(): MobileDeviceSetupRecord?

    /** The draft the goal built, or the last apply left; null for a refused device. */
    fun draft(): MobileSetupDraft?

    /** What Apply would do with [draft]; null once released, or for a refused device. */
    fun review(draft: MobileSetupDraft): MobileSetupReviewRecord?

    /**
     * Configure, read back, edit the administrators, set the clock, verify;
     * runs to its end in the core, a release under way included. Null when
     * released before it began.
     */
    suspend fun apply(draft: MobileSetupDraft): MobileSetupApplyOutcome?

    fun setPhoneAdministers(draft: MobileSetupDraft, administers: Boolean): MobileSetupDraft

    fun addAdministrator(draft: MobileSetupDraft, key: ByteArray): MobileSetupDraft

    fun removeAdministrator(draft: MobileSetupDraft, key: ByteArray): MobileSetupDraft

    /** Done with this device; idempotent. An apply under way runs to its end in the core. */
    fun release()
}

/** [SetupSession] over the core's handle, which [release] also frees at once. */
class CoreSetupSession(private val setup: MobileDeviceSetup) : SetupSession {
    @Volatile
    private var released = false

    override fun snapshot(): MobileDeviceSetupRecord? = guarded { setup.snapshot() }

    override fun draft(): MobileSetupDraft? = guarded { setup.draft() }

    override fun review(draft: MobileSetupDraft): MobileSetupReviewRecord? = guarded { setup.review(draft) }

    override suspend fun apply(draft: MobileSetupDraft): MobileSetupApplyOutcome? {
        if (released) return null
        return try {
            setup.apply(draft)
        } catch (error: IllegalStateException) {
            // Freed before the call began; once begun, the core's future holds its own reference.
            null
        }
    }

    override fun setPhoneAdministers(draft: MobileSetupDraft, administers: Boolean): MobileSetupDraft =
        guarded { setup.setPhoneAdministers(draft, administers) } ?: draft

    override fun addAdministrator(draft: MobileSetupDraft, key: ByteArray): MobileSetupDraft =
        guarded { setup.addAdministrator(draft, key) } ?: draft

    override fun removeAdministrator(draft: MobileSetupDraft, key: ByteArray): MobileSetupDraft =
        guarded { setup.removeAdministrator(draft, key) } ?: draft

    override fun release() {
        if (released) return
        released = true
        try {
            setup.release()
        } finally {
            setup.close()
        }
    }

    private inline fun <T> guarded(call: () -> T): T? {
        if (released) return null
        return try {
            call()
        } catch (error: MobileAppException) {
            AppLog.w(TAG, "setup: refused: ${error.javaClass.simpleName}")
            null
        } catch (error: IllegalStateException) {
            // Freed under a call that had not started.
            null
        }
    }

    private companion object {
        const val TAG = "umsh.setup"
    }
}

/**
 * What the form shows once an apply ends (iOS `DeviceSetupModel.phase`):
 * the result page for a device set up, the "Check the device" dialog for
 * one that reported back differently or a write that did not land, and
 * nothing for an apply that never got past review or was called off.
 */
sealed interface SetupOutcome {
    /** Set up: the result page. */
    data class Done(val clockFailed: Boolean) : SetupOutcome

    /** Saved, then a setting read back differently (board 7). */
    data class ReportedDifferently(val setting: MobileSetupSetting) : SetupOutcome

    /** The write did not land as asked: [result] says how, worded by [SetupWords.status]. */
    data class Failed(val result: MobileSetupResult) : SetupOutcome

    companion object {
        /** Null when nothing is put in front of the form. */
        fun of(result: MobileSetupResult): SetupOutcome? = when (result) {
            is MobileSetupResult.Configured -> Done(result.clockFailed)
            is MobileSetupResult.ReportedDifferently -> ReportedDifferently(result.setting)
            is MobileSetupResult.AdministratorsNotApplied,
            is MobileSetupResult.NotApplied,
            is MobileSetupResult.NotVerified,
            is MobileSetupResult.Interrupted,
            -> Failed(result)
            MobileSetupResult.Invalid, MobileSetupResult.Cancelled, MobileSetupResult.Skipped -> null
        }
    }
}
