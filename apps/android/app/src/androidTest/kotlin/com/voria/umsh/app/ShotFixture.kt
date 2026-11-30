package com.voria.umsh.app

import androidx.core.app.NotificationManagerCompat
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.features.conversations.TranscriptWindow
import com.voria.umsh.models.ChannelKind
import com.voria.umsh.services.radio.StagingRadioConnection
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

/**
 * Names that stress a layout, given to the staged mesh through the app's own
 * rename paths (a peer's alias, a channel's alias), with no change to the
 * core or its goldens: a 40-character Latin name, an Arabic name, a Hebrew
 * channel name, and a name mixing emoji and CJK. The speaking peer takes the
 * Arabic name and says something in Arabic, to the phone and on the staged
 * named channel, so a thread holds a right-to-left body in an English page.
 * Nothing goes out on EMERGENCY or Public.
 */
class ShotFixture(private val runtime: AppRuntime, private val air: StagingRadioConnection) {
    /** What [apply] named, for the shots to find. */
    class Named(
        val speaker: String,
        val longNamed: String?,
        val mixedNamed: String?,
        val channelId: String,
        val channelConversation: String,
    )

    fun apply(): Named = runBlocking {
        val state = checkNotNull(runtime.appState.value)
        val named = state.channelConversations.first { it.channel.kind == ChannelKind.Named }

        // The speaking peer: whoever the direct message arrives from.
        val before = state.directConversations.associate { it.address to it.revision }
        air.air.peerSays(RTL_MESSAGE, false)
        val speaker = withTimeout(TIMEOUT) {
            runtime.appState.first { now ->
                now?.directConversations?.any { it.revision != before[it.address] && newest(it.address) == RTL_MESSAGE } == true
            }
        }!!.directConversations.first { newest(it.address) == RTL_MESSAGE }.address
        air.air.peerSays(RTL_CHANNEL_MESSAGE, true)
        withTimeout(TIMEOUT) { runtime.appState.first { newest(named.address) == RTL_CHANNEL_MESSAGE } }

        // The others: members heard on the named channel first, so the channel's thread shows the long name.
        val senders = runtime.transcriptNewest(named.address, TranscriptWindow.PAGE_SIZE).messages
            .mapNotNull { it.senderAddress }.distinct()
        val others = (senders + state.peers.map { it.address })
            .distinct()
            .filter { address -> address != speaker && state.peers.any { it.address == address && !it.isCompanionRadio } }
        val longNamed = others.getOrNull(0)
        val mixedNamed = others.getOrNull(1)

        runtime.setAlias(speaker, ARABIC_NAME).await()
        longNamed?.let { runtime.setAlias(it, LONG_LATIN_NAME).await() }
        mixedNamed?.let { runtime.setAlias(it, EMOJI_CJK_NAME).await() }
        runtime.setChannelAlias(named.channel.id, HEBREW_CHANNEL_NAME).await()
        withTimeout(TIMEOUT) {
            runtime.appState.first { now ->
                now?.peers?.any { it.address == speaker && it.alias == ARABIC_NAME } == true &&
                    now.channels.any { it.id == named.channel.id && it.alias == HEBREW_CHANNEL_NAME }
            }
        }
        // The arrivals' notifications would sit over the page's top as heads-ups.
        NotificationManagerCompat.from(InstrumentationRegistry.getInstrumentation().targetContext).cancelAll()
        Named(speaker, longNamed, mixedNamed, named.channel.id, named.address)
    }

    private suspend fun newest(address: String): String? =
        runtime.transcriptNewest(address, 1).messages.lastOrNull()?.body

    companion object {
        /** 40 characters, no break but the one space and the hyphen. */
        const val LONG_LATIN_NAME = "Maximilian Featherstonehaugh-Worthington"
        const val ARABIC_NAME = "ليلى الحسيني"
        const val HEBREW_CHANNEL_NAME = "צוות חילוץ"
        const val EMOJI_CJK_NAME = "⛰️ 山岳救助隊 🚁"
        const val RTL_MESSAGE = "وصلنا إلى القمة. الطقس صافٍ والرياح خفيفة."
        const val RTL_CHANNEL_MESSAGE = "الفريق بخير، ننزل بعد ساعة."
        private const val TIMEOUT = 30_000L
    }
}
