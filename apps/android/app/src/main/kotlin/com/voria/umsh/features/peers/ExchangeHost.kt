package com.voria.umsh.features.peers

import androidx.compose.runtime.staticCompositionLocalOf
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.models.MeetExchange
import com.voria.umsh.models.MeetState
import com.voria.umsh.services.mobilecore.AppLog
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map

/**
 * Add peer's contact exchange (UEP-0022) as the pages see it: where it
 * stands, and what they can do about it. Every step is the core's; the
 * pages only show its state and pass on the holder's taps, each sent in
 * the runtime's scope, so leaving a page or rotating never cancels one.
 */
interface ExchangeHost {
    /** Where the exchange stands; null while it is closed. */
    val meet: StateFlow<MeetState?>

    /** The radio carries this phone, so the radar can list devices; with [carriesThisPhoneNow] as its first value. */
    val carriesThisPhone: Flow<Boolean>

    fun carriesThisPhoneNow(): Boolean

    /** This phone's model (`platforms.json`), which its Hellos carry: its own glyph beside You. */
    val ownModel: Int

    /** Whether the exchange is wanted open: only [com.voria.umsh.app.MeetPresence] says. */
    suspend fun setWanted(wanted: Boolean)

    /**
     * A tap on [device] on the radar or its list: [MeetGesture] over the
     * live exchange, not the one last drawn. Completes when the step does.
     */
    fun tap(device: Long): Deferred<Unit>

    /** Same ([same]) or Different. */
    fun confirm(same: Boolean)

    /** Back from the code page: leave the attempt for both, under a fresh key; nothing unless comparing. */
    fun leaveComparison(): Deferred<Unit>

    /** After an ending's notice: open again under a fresh key; nothing unless the attempt ended. */
    fun openAgain(): Deferred<Unit>
}

/** [ExchangeHost] over the runtime. */
class RuntimeExchangeHost(private val runtime: AppRuntime) : ExchangeHost {
    override val ownModel: Int = runtime.platformModel.toInt()

    override val meet: StateFlow<MeetState?> get() = runtime.meet

    override val carriesThisPhone: Flow<Boolean> = runtime.radio.map { it?.carriesThisPhone == true }.distinctUntilChanged()

    override fun carriesThisPhoneNow(): Boolean = runtime.radio.value?.carriesThisPhone == true

    override suspend fun setWanted(wanted: Boolean) = runtime.setMeetWanted(wanted).await()

    override fun tap(device: Long): Deferred<Unit> {
        val exchange = runtime.meet.value?.exchange ?: return CompletableDeferred(Unit)
        return when (val gesture = MeetGesture.forTap(device, exchange)) {
            is MeetGesture.Ask -> runtime.askToExchange(gesture.device).logged("ask").unit()
            MeetGesture.Withdraw -> runtime.withdrawAsk().logged("withdraw").unit()
            MeetGesture.Ignore -> CompletableDeferred(Unit)
        }
    }

    override fun confirm(same: Boolean) {
        runtime.confirmCode(same).logged("confirm")
    }

    override fun leaveComparison(): Deferred<Unit> =
        if (runtime.meet.value?.exchange?.showsCodes == true) runtime.backOutOfExchange().logged("leave comparison") else CompletableDeferred(Unit)

    override fun openAgain(): Deferred<Unit> =
        if (runtime.meet.value?.exchange is MeetExchange.Ended) runtime.backOutOfExchange().logged("open again") else CompletableDeferred(Unit)

    /**
     * A step that did not go out leaves the state where it was, so the page
     * still offers it; the core ends an attempt that lost its radio itself.
     */
    private fun <T> Deferred<T>.logged(step: String): Deferred<T> = apply {
        invokeOnCompletion { error -> if (error != null) AppLog.w(TAG, "$step not taken: ${error.javaClass.simpleName}") }
    }

    /** The step's outcome, failures included, without what it answered. */
    private fun Deferred<*>.unit(): Deferred<Unit> = CompletableDeferred<Unit>().also { done ->
        invokeOnCompletion { error -> if (error != null) done.completeExceptionally(error) else done.complete(Unit) }
    }

    private companion object {
        const val TAG = "umsh.meet"
    }
}

/**
 * The exchange the shell's pages show: the runtime's, unless a test or a
 * shot provides its own.
 */
val LocalExchangeHost = staticCompositionLocalOf<ExchangeHost?> { null }
