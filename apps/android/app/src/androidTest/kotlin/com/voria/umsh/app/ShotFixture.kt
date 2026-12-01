package com.voria.umsh.app

import androidx.core.app.NotificationManagerCompat
import androidx.test.platform.app.InstrumentationRegistry
import com.voria.umsh.features.conversations.TranscriptWindow
import com.voria.umsh.models.GroupKind
import com.voria.umsh.services.radio.StagingRadioConnection
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

/**
 * Names that stress a layout, given to the staged mesh through the app's own
 * rename paths (a peer's alias, a group's alias), with no change to the
 * core or its goldens: a 40-character Latin name, an Arabic name, a Hebrew
 * group name, and a name mixing emoji and CJK. The speaking peer takes the
 * Arabic name and says something in Arabic, to the phone and on the staged
 * public group, so a thread holds a right-to-left body in an English page.
 * Nothing goes out on EMERGENCY or Public.
 */
class ShotFixture(private val runtime: AppRuntime, private val air: StagingRadioConnection) {
    /** What [apply] named, for the shots to find. */
    class Named(
        val speaker: String,
        val longNamed: String?,
        val mixedNamed: String?,
        val groupRecordId: String,
        val groupConversation: String,
    )

    fun apply(): Named = runBlocking {
        val state = checkNotNull(runtime.appState.value)
        val named = state.groupConversations.first { it.group.kind == GroupKind.Public }

        // The speaking peer: whoever the direct message arrives from.
        val before = state.directConversations.associate { it.address to it.revision }
        air.air.peerSays(RTL_MESSAGE, false)
        val speaker = withTimeout(TIMEOUT) {
            runtime.appState.first { now ->
                now?.directConversations?.any { it.revision != before[it.address] && newest(it.address) == RTL_MESSAGE } == true
            }
        }!!.directConversations.first { newest(it.address) == RTL_MESSAGE }.address
        air.air.peerSays(RTL_GROUP_MESSAGE, true)
        withTimeout(TIMEOUT) { runtime.appState.first { newest(named.address) == RTL_GROUP_MESSAGE } }

        // The others: members heard on the public group first, so the group's thread shows the long name.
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
        runtime.setGroupAlias(named.group.id, HEBREW_GROUP_NAME).await()
        withTimeout(TIMEOUT) {
            runtime.appState.first { now ->
                now?.peers?.any { it.address == speaker && it.alias == ARABIC_NAME } == true &&
                    now.groups.any { it.id == named.group.id && it.alias == HEBREW_GROUP_NAME }
            }
        }
        // The arrivals' notifications would sit over the page's top as heads-ups.
        NotificationManagerCompat.from(InstrumentationRegistry.getInstrumentation().targetContext).cancelAll()
        Named(speaker, longNamed, mixedNamed, named.group.id, named.address)
    }

    private suspend fun newest(address: String): String? =
        runtime.transcriptNewest(address, 1).messages.lastOrNull()?.body

    companion object {
        /** 40 characters, no break but the one space and the hyphen. */
        const val LONG_LATIN_NAME = "Maximilian Featherstonehaugh-Worthington"
        const val ARABIC_NAME = "ليلى الحسيني"
        const val HEBREW_GROUP_NAME = "צוות חילוץ"
        const val EMOJI_CJK_NAME = "⛰️ 山岳救助隊 🚁"
        const val RTL_MESSAGE = "وصلنا إلى القمة. الطقس صافٍ والرياح خفيفة."
        const val RTL_GROUP_MESSAGE = "الفريق بخير، ننزل بعد ساعة."
        private const val TIMEOUT = 30_000L
    }
}
