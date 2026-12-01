package com.voria.umsh.features

import android.Manifest
import android.content.ClipboardManager
import android.content.Intent
import android.os.Build
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.performTouchInput
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.UiDevice
import com.voria.umsh.R
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.FreshHostRule
import com.voria.umsh.app.HostState
import com.voria.umsh.app.MainActivity
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobileAppException
import com.voria.umsh.designsystem.Copier
import com.voria.umsh.models.GroupKind
import com.voria.umsh.models.GroupSummary
import com.voria.umsh.services.preferences.OnboardingStep
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Settings › Groups and New group chat in the real activity over the
 * staged air (`groups.svg` 1–13, `new-group-chat.svg` 1–3,
 * `conversation-list.svg` 6). Staging starts with Public, EMERGENCY,
 * Trail Crew (a public group) and Crew Leads (private) joined. Nothing
 * here sends; the only air is staged.
 */
class GroupsTest {
    @get:Rule(order = 0) val fresh = FreshHostRule()

    @get:Rule(order = 1) val compose = createEmptyComposeRule()

    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val context get() = instrumentation.targetContext

    private var scenario: ActivityScenario<MainActivity>? = null

    @Before
    fun noNotificationAsk() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            instrumentation.uiAutomation.grantRuntimePermission(context.packageName, Manifest.permission.POST_NOTIFICATIONS)
        }
        runBlocking { fresh.host.preferences.setNotificationsAsked() }
    }

    @After
    fun close() {
        scenario?.close()
    }

    private fun launch(): AppRuntime {
        scenario = ActivityScenario.launch(Intent(context, MainActivity::class.java).putExtra(MainActivity.EXTRA_STAGING, true))
        return runBlocking {
            val ready = withTimeout(TIMEOUT) { fresh.host.state.first { it is HostState.Ready } } as HostState.Ready
            ready.runtime.setOnboarding(OnboardingStep.Done).await()
            withTimeout(TIMEOUT) { ready.runtime.radio.first { it?.carriesThisPhone == true } }
            withTimeout(TIMEOUT) { ready.runtime.appState.first { state -> state != null && state.groups.any { it.name == "Crew Leads" } && state.groups.any { it.canonicalName == "public" } } }
            ready.runtime
        }
    }

    private fun present(tag: String) = compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()

    private fun waitFor(tag: String) = compose.waitUntil(TIMEOUT) { present(tag) }

    private fun waitGone(tag: String) = compose.waitUntil(TIMEOUT) { !present(tag) }

    private fun back() = UiDevice.getInstance(instrumentation).pressBack()

    private fun AppRuntime.group(name: String): GroupSummary = appState.value!!.groups.first { it.name == name || it.canonicalName == name.lowercase() }

    private fun texts(tag: String): String = compose.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().joinToString(" ") { node ->
        (node.config.getOrNull(SemanticsProperties.Text).orEmpty().map { it.text } + listOfNotNull(node.config.getOrNull(SemanticsProperties.EditableText)?.text)).joinToString(" ")
    }

    private fun openGroups() {
        waitFor(Tags.NAV_SETTINGS)
        compose.onAllNodesWithTag(Tags.NAV_SETTINGS)[0].performClick()
        waitFor(Tags.SETTINGS_GROUPS)
        compose.onNodeWithTag(Tags.SETTINGS_GROUPS).performClick()
        waitFor(Tags.GROUPS_LIST)
    }

    /** [text] somewhere in the node tagged [tag], merged or not. */
    private fun assertTextUnder(tag: String, text: String) {
        val inside = hasText(text, substring = true) and (hasTestTag(tag) or hasAnyAncestor(hasTestTag(tag)))
        assertTrue("“$text” under $tag", compose.onAllNodes(inside, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty())
    }

    private fun row(id: String): SemanticsNodeInteraction = compose.onNodeWithTag(Tags.groupRow(id))

    private fun openJoin() {
        compose.onNodeWithTag(Tags.GROUPS_ADD).performClick()
        waitFor(Tags.GROUPS_MENU_JOIN)
        compose.onNodeWithTag(Tags.GROUPS_MENU_JOIN).performClick()
        waitFor(Tags.GROUP_JOIN_FIELD)
    }

    private fun lookUp(input: String) {
        compose.onNodeWithTag(Tags.GROUP_JOIN_FIELD).performTextReplacement(input)
        compose.onNodeWithTag(Tags.GROUP_LOOK_UP).performClick()
        waitFor(Tags.GROUP_PREVIEW)
    }

    private fun primaryClip(): Pair<String?, Boolean> {
        var text: String? = null
        var sensitive = false
        instrumentation.runOnMainSync {
            val clipboard = context.getSystemService(ClipboardManager::class.java)
            text = clipboard.primaryClip?.getItemAt(0)?.text?.toString()
            sensitive = clipboard.primaryClipDescription?.extras?.getBoolean(Copier.SENSITIVE_EXTRA) == true
        }
        return text to sensitive
    }

    /** Boards 1, 4, 10, 12 (private) and 13: the row count, create, the page, Share's invitation copied as sensitive, and leaving. */
    @Test
    fun createSharePrivatelyAndLeave() {
        val runtime = launch()
        waitFor(Tags.NAV_SETTINGS)
        compose.onAllNodesWithTag(Tags.NAV_SETTINGS)[0].performClick()
        waitFor(Tags.SETTINGS_GROUPS)
        val joined = runtime.appState.value!!.groups.count { it.joinedPhone }
        val count = context.resources.getQuantityString(R.plurals.settings_groups_joined, joined, joined.toString())
        assertTextUnder(Tags.SETTINGS_GROUPS, count)
        compose.onNodeWithTag(Tags.SETTINGS_GROUPS).performClick()
        waitFor(Tags.GROUPS_LIST)
        // Board 1: the muted bell on Public, none on Trail Crew.
        val public = runtime.group("Public")
        compose.onNode(hasTestTag(Tags.ROW_MUTED) and hasAnyAncestor(hasTestTag(Tags.groupRow(public.id))), useUnmergedTree = true).assertExists()
        compose.onNode(hasTestTag(Tags.ROW_MUTED) and hasAnyAncestor(hasTestTag(Tags.groupRow(runtime.group("Trail Crew").id))), useUnmergedTree = true).assertDoesNotExist()

        compose.onNodeWithTag(Tags.GROUPS_ADD).performClick()
        waitFor(Tags.GROUPS_MENU_CREATE)
        compose.onNodeWithTag(Tags.GROUPS_MENU_CREATE).performClick()
        waitFor(Tags.GROUP_CREATE_NAME)
        compose.onNodeWithTag(Tags.GROUP_CREATE_NAME).performTextReplacement("Ridge SAR")
        compose.onNodeWithTag(Tags.GROUP_CREATE_ACTION).performClick()
        waitFor(Tags.GROUP_PAGE)
        waitGone(Tags.GROUP_CREATE)
        assertEquals("Ridge SAR", texts(Tags.GROUP_PAGE_TITLE))
        assertEquals(context.getString(R.string.group_kind_private), texts(Tags.GROUP_PAGE_KIND))
        val ridge = runtime.group("Ridge SAR")
        assertEquals(GroupKind.PrivateKey, ridge.kind)
        // A private group has no "How this group works".
        compose.onNodeWithTag(Tags.GROUP_PAGE_STATEMENTS).assertDoesNotExist()

        // Board 13: the warning, Copy invitation, and a sensitive clip.
        compose.onNodeWithTag(Tags.GROUP_VERB_SHARE).performClick()
        waitFor(Tags.GROUP_SHARE_WARNING)
        assertTextUnder(Tags.QR_COPY_LINK, context.getString(R.string.copy_invitation))
        compose.onNodeWithTag(Tags.QR_COPY_LINK).performScrollTo().performClick()
        compose.waitForIdle()
        val (invitation, sensitive) = primaryClip()
        android.util.Log.i(TAG, "invitation clip sensitive=$sensitive api=${Build.VERSION.SDK_INT}")
        assertTrue(invitation, invitation?.startsWith("umsh:gk:") == true)
        assertTrue("the invitation is copied as sensitive", sensitive)
        back()
        waitGone(Tags.QR_SHEET)

        // Board 12, private: the key goes, and the page closes.
        compose.onNodeWithTag(Tags.GROUP_PAGE_LEAVE).performScrollTo().performClick()
        waitFor(Tags.CONFIRM_DIALOG)
        assertTextUnder(Tags.CONFIRM_DIALOG, context.getString(R.string.leave_group_private_body))
        compose.onNodeWithTag(Tags.CONFIRM_ACTION).performClick()
        waitFor(Tags.GROUPS_LIST)
        waitGone(Tags.GROUP_PAGE)
        compose.waitUntil(TIMEOUT) { runtime.appState.value!!.groups.none { it.id == ridge.id } }
        row(ridge.id).assertDoesNotExist()
    }

    /** Boards 6, 10 (alias), 11, 12 (public) and 13's variant: join by name with an alias, its page, its link, and leaving. */
    @Test
    fun joinPublicByNameShareItsLinkAndLeave() {
        val runtime = launch()
        openGroups()
        openJoin()
        lookUp("hike-club")
        assertEquals(context.getString(R.string.group_preview_public), texts(Tags.GROUP_PREVIEW_KIND))
        assertEquals(context.getString(R.string.group_preview_public_line), texts(Tags.GROUP_PREVIEW_LINE))
        compose.onNodeWithTag(Tags.GROUP_KEY_DOTS).assertDoesNotExist()
        compose.onNodeWithTag(Tags.GROUP_ALIAS_FIELD).performTextReplacement("Hikers")
        compose.onNodeWithTag(Tags.GROUP_JOIN_ACTION).assertIsEnabled().performClick()
        waitGone(Tags.GROUP_JOIN)
        waitFor(Tags.GROUPS_LIST)
        compose.waitUntil(TIMEOUT) { runtime.appState.value!!.groups.any { it.canonicalName == "hike-club" && it.joinedPhone } }
        val hike = runtime.appState.value!!.groups.first { it.canonicalName == "hike-club" }
        assertEquals("Hikers", hike.alias)
        row(hike.id).performScrollTo().performClick()
        waitFor(Tags.GROUP_PAGE)
        assertEquals("Hikers", texts(Tags.GROUP_PAGE_TITLE))
        assertEquals("Hikers", texts(Tags.GROUP_PAGE_ALIAS))

        // Alias edited in its dialog.
        compose.onNodeWithTag(Tags.GROUP_PAGE_ALIAS_ROW).performScrollTo().performClick()
        waitFor(Tags.RENAME_FIELD)
        compose.onNodeWithTag(Tags.RENAME_FIELD).performTextReplacement("Hike Club")
        compose.onNodeWithTag(Tags.CONFIRM_ACTION).performClick()
        compose.waitUntil(TIMEOUT) { texts(Tags.GROUP_PAGE_TITLE) == "Hike Club" }

        // Board 13 variant: the name link, no warning, not sensitive.
        compose.onNodeWithTag(Tags.GROUP_VERB_SHARE).performClick()
        waitFor(Tags.QR_SHEET)
        compose.onNodeWithTag(Tags.GROUP_SHARE_WARNING).assertDoesNotExist()
        assertTextUnder(Tags.QR_COPY_LINK, context.getString(R.string.copy_link))
        compose.onNodeWithTag(Tags.QR_COPY_LINK).performScrollTo().performClick()
        compose.waitForIdle()
        val (link, sensitive) = primaryClip()
        assertTrue(link, link?.startsWith("umsh:") == true && link.contains("hike-club"))
        assertFalse("a name link is not sensitive", sensitive)
        back()
        waitGone(Tags.QR_SHEET)

        // Board 12, public: joined again by name.
        compose.onNodeWithTag(Tags.GROUP_PAGE_LEAVE).performScrollTo().performClick()
        waitFor(Tags.CONFIRM_DIALOG)
        assertTextUnder(Tags.CONFIRM_DIALOG, context.getString(R.string.leave_group_public_body))
        compose.onNodeWithTag(Tags.CONFIRM_ACTION).performClick()
        waitFor(Tags.GROUPS_LIST)
        compose.waitUntil(TIMEOUT) { runtime.appState.value!!.groups.none { it.id == hike.id && it.joinedPhone } }

        // Board 11: Public's statements.
        row(runtime.group("Public").id).performClick()
        waitFor(Tags.GROUP_PAGE_STATEMENTS)
        assertTextUnder(Tags.GROUP_PAGE_STATEMENTS, context.getString(R.string.group_public_identified))
    }

    /** Boards 7–8: a private invitation, its key behind the eye (not shown again after a recreation), already joined → Update. */
    @Test
    fun joinPrivateInvitationAlreadyJoinedAndTheEye() {
        val runtime = launch()
        val leads = runtime.group("Crew Leads")
        val invitation = runBlocking { runtime.groupInvitation(leads.id).await() }
        openGroups()
        openJoin()
        lookUp(invitation)
        assertEquals(context.getString(R.string.group_preview_private), texts(Tags.GROUP_PREVIEW_KIND))
        waitFor(Tags.GROUP_PREVIEW_JOINED)
        compose.onNodeWithTag(Tags.GROUP_PREVIEW_LINE).assertDoesNotExist()
        assertTextUnder(Tags.GROUP_JOIN_ACTION, context.getString(R.string.group_update))
        compose.onNodeWithTag(Tags.GROUP_KEY_DOTS).assertExists()
        compose.onNodeWithTag(Tags.GROUP_KEY_VALUE).assertDoesNotExist()
        compose.onNodeWithTag(Tags.GROUP_KEY_EYE).performClick()
        waitFor(Tags.GROUP_KEY_VALUE)
        compose.onNodeWithTag(Tags.GROUP_KEY_DOTS).assertDoesNotExist()

        scenario!!.recreate()
        waitFor(Tags.GROUP_PREVIEW)
        compose.onNodeWithTag(Tags.GROUP_KEY_DOTS).assertExists()
        compose.onNodeWithTag(Tags.GROUP_KEY_VALUE).assertDoesNotExist()
        // The invitation comes back within this process, though not in saved state (GroupKeyTextTest).
        assertEquals(invitation, texts(Tags.GROUP_JOIN_FIELD).trim())

        // Update keeps one group.
        compose.onNodeWithTag(Tags.GROUP_JOIN_ACTION).performClick()
        waitGone(Tags.GROUP_JOIN)
        waitFor(Tags.GROUPS_LIST)
        assertEquals(1, runtime.appState.value!!.groups.count { it.name == "Crew Leads" && it.joinedPhone })
    }

    /**
     * The alias a held group has is filled in for its lookup only: another
     * group looked up next starts empty, a cleared alias stays cleared
     * across a recreation, and Update then clears it.
     */
    @Test
    fun aFilledInAliasStaysWithItsGroup() {
        val runtime = launch()
        val hike = runBlocking { runtime.joinGroup("hike-club", "Hikers", openConversation = false).await() }.groupRecordId
        openGroups()
        openJoin()
        lookUp("hike-club")
        assertEquals("Hikers", texts(Tags.GROUP_ALIAS_FIELD).trim())
        compose.onNodeWithTag(Tags.GROUP_JOIN_FIELD).performTextReplacement("ridge-runners")
        compose.onNodeWithTag(Tags.GROUP_ALIAS_FIELD).assertDoesNotExist()
        compose.onNodeWithTag(Tags.GROUP_LOOK_UP).performClick()
        waitFor(Tags.GROUP_PREVIEW)
        compose.waitUntil(TIMEOUT) { texts(Tags.GROUP_PREVIEW_NAME).contains("ridge-runners", ignoreCase = true) }
        assertEquals("", texts(Tags.GROUP_ALIAS_FIELD).replace(context.getString(R.string.group_alias), "").trim())

        lookUp("hike-club")
        compose.waitUntil(TIMEOUT) { texts(Tags.GROUP_ALIAS_FIELD).contains("Hikers") }
        compose.onNodeWithTag(Tags.GROUP_ALIAS_FIELD).performTextReplacement("")
        scenario!!.recreate()
        waitFor(Tags.GROUP_PREVIEW)
        assertFalse(texts(Tags.GROUP_ALIAS_FIELD).contains("Hikers"))
        compose.onNodeWithTag(Tags.GROUP_JOIN_ACTION).performClick()
        waitGone(Tags.GROUP_JOIN)
        compose.waitUntil(TIMEOUT) { runtime.appState.value!!.groups.first { it.id == hike }.alias == null }
    }

    /** Board 9: a different group called the same is a conflict, and joining it keeps both. */
    @Test
    fun aNameConflictJoinsASecondGroup() {
        val runtime = launch()
        val invitation = runBlocking {
            val fire = runtime.createPrivateGroup("Fire").await()
            val text = runtime.groupInvitation(fire).await()
            runtime.leaveGroup(fire).await()
            runtime.createPrivateGroup("Fire").await()
            text
        }
        openGroups()
        openJoin()
        lookUp(invitation)
        waitFor(Tags.GROUP_PREVIEW_CONFLICT)
        compose.onNodeWithTag(Tags.GROUP_PREVIEW_JOINED).assertDoesNotExist()
        assertTextUnder(Tags.GROUP_JOIN_ACTION, context.getString(R.string.group_join))
        compose.onNodeWithTag(Tags.GROUP_ALIAS_FIELD).performTextReplacement("Fire 2")
        compose.onNodeWithTag(Tags.GROUP_JOIN_ACTION).performClick()
        waitGone(Tags.GROUP_JOIN)
        compose.waitUntil(TIMEOUT) { runtime.appState.value!!.groups.count { it.name == "Fire" && it.joinedPhone } == 2 }
    }

    /** Long press → Leave group on Public, then Join's suggestion brings it back (board 5). */
    @Test
    fun leavePublicFromTheListAndRejoinFromTheSuggestions() {
        val runtime = launch()
        val public = runtime.group("Public")
        openGroups()
        row(public.id).performTouchInput { longClick() }
        waitFor(Tags.GROUP_MENU_LEAVE)
        compose.onNodeWithTag(Tags.GROUP_MENU_LEAVE).performClick()
        waitFor(Tags.CONFIRM_DIALOG)
        assertTextUnder(Tags.CONFIRM_DIALOG, context.getString(R.string.leave_group_public_body))
        compose.onNodeWithTag(Tags.CONFIRM_ACTION).performClick()
        compose.waitUntil(TIMEOUT) { !present(Tags.groupRow(public.id)) }
        assertTrue(runtime.appState.value!!.groupConversations.none { it.group.id == public.id })

        openJoin()
        waitFor(Tags.suggestedGroup(public.id))
        compose.onNodeWithTag(Tags.suggestedGroup(public.id)).performClick()
        waitGone(Tags.GROUP_JOIN)
        waitFor(Tags.groupRow(public.id))
        assertTrue(runtime.group("Public").joinedPhone)
    }

    /** A full group table: the create's failure dialog, and nothing kept. */
    @Test
    fun aFullTableIsAFailureDialog() {
        val runtime = launch()
        runBlocking {
            var made = 0
            while (true) {
                try {
                    runtime.createPrivateGroup("Full $made").await()
                    made++
                } catch (_: MobileAppException.GroupTableFull) {
                    break
                }
                check(made < 64) { "never full" }
            }
        }
        val before = runtime.appState.value!!.groups.count { it.joinedPhone }
        openGroups()
        compose.onNodeWithTag(Tags.GROUPS_ADD).performClick()
        waitFor(Tags.GROUPS_MENU_CREATE)
        compose.onNodeWithTag(Tags.GROUPS_MENU_CREATE).performClick()
        waitFor(Tags.GROUP_CREATE_NAME)
        compose.onNodeWithTag(Tags.GROUP_CREATE_NAME).performTextReplacement("One more")
        compose.onNodeWithTag(Tags.GROUP_CREATE_ACTION).performClick()
        waitFor(Tags.FAILURE_DIALOG)
        assertTextUnder(Tags.FAILURE_DIALOG, context.getString(R.string.group_not_created_title))
        compose.onNodeWithTag(Tags.FAILURE_OK).performClick()
        compose.onNodeWithTag(Tags.GROUP_CREATE).assertExists()
        runBlocking { runtime.reload(full = false).await() }
        assertEquals(before, runtime.appState.value!!.groups.count { it.joinedPhone })
        assertTrue(runtime.appState.value!!.groups.none { it.name == "One more" })
    }

    /** `new-group-chat.svg` 1–3: the chooser lists joined groups without a conversation; one opens; Join a group… opens its conversation; none left says so. */
    @Test
    fun newGroupChat() {
        val runtime = launch()
        val ridge = runBlocking { runtime.createPrivateGroup("Ridge SAR").await() }
        compose.waitUntil(TIMEOUT) { runtime.appState.value!!.groups.any { it.id == ridge } }
        val without = runtime.appState.value!!.groups.filter { it.joinedPhone && it.conversationAddress == null }.map { it.id }

        fun openChooser() {
            waitFor(Tags.CONVERSATIONS_NEW_CHAT)
            compose.onNodeWithTag(Tags.CONVERSATIONS_NEW_CHAT).performClick()
            waitFor(Tags.NEW_CHAT_GROUP)
            compose.onNodeWithTag(Tags.NEW_CHAT_GROUP).performClick()
            waitFor(Tags.GROUP_CHOOSER)
            waitGone(Tags.NEW_CHAT_SHEET)
        }

        openChooser()
        for (id in without) compose.onNodeWithTag(Tags.chooserGroup(id)).assertExists()
        // A chooser row is one button for TalkBack, read with its name, kind and group hint.
        val choice = compose.onNodeWithTag(Tags.chooserGroup(ridge)).fetchSemanticsNode()
        assertEquals(Role.Button, choice.config[SemanticsProperties.Role])
        val ridgeGroup = runtime.appState.value!!.groups.first { it.id == ridge }
        val read = choice.config.getOrNull(SemanticsProperties.Text).orEmpty().joinToString(" ") { it.text }
        assertTrue(read, "Ridge SAR" in read && ridgeGroup.groupHintHex in read)
        for (group in runtime.appState.value!!.groups.filter { it.conversationAddress != null }) {
            compose.onNodeWithTag(Tags.chooserGroup(group.id)).assertDoesNotExist()
        }
        compose.onNodeWithTag(Tags.chooserGroup(ridge)).performScrollTo().performClick()
        waitFor(Tags.COMPOSER_FIELD)
        waitGone(Tags.GROUP_CHOOSER)
        compose.waitUntil(TIMEOUT) { runtime.appState.value!!.groups.first { it.id == ridge }.conversationAddress != null }
        assertTextUnder(Tags.THREAD_TITLE, "Ridge SAR")
        back()
        waitFor(Tags.CONVERSATIONS_ROOT)

        // Join a group… joins and opens its conversation; nothing suggested there.
        openChooser()
        compose.onNodeWithTag(Tags.GROUP_CHOOSER_JOIN).performClick()
        waitFor(Tags.GROUP_JOIN_FIELD)
        compose.onAllNodesWithTag(Tags.suggestedGroup(runtime.group("Public").id)).fetchSemanticsNodes().let { assertTrue(it.isEmpty()) }
        lookUp("hike-club")
        compose.onNodeWithTag(Tags.GROUP_JOIN_ACTION).performClick()
        waitFor(Tags.COMPOSER_FIELD)
        waitGone(Tags.GROUP_JOIN)
        val hike = runtime.appState.value!!.groups.first { it.canonicalName == "hike-club" }
        assertNotNull(hike.conversationAddress)
        back()
        waitFor(Tags.CONVERSATIONS_ROOT)

        // Board 3: every joined group has its conversation.
        runBlocking {
            for (group in runtime.appState.value!!.groups.filter { it.joinedPhone && it.conversationAddress == null }) {
                runtime.openGroupConversation(group.id).await()
            }
        }
        compose.waitUntil(TIMEOUT) { runtime.appState.value!!.groups.none { it.joinedPhone && it.conversationAddress == null } }
        openChooser()
        waitFor(Tags.GROUP_CHOOSER_NONE)
        compose.onNodeWithTag(Tags.GROUP_CHOOSER_JOIN).assertExists()
        back()
        waitGone(Tags.GROUP_CHOOSER)
    }

    /** §3.10 through the semantics tree: the long-press label, the key's eye and dots, and the problem line's live region. */
    @Test
    fun talkBackSemantics() {
        val runtime = launch()
        val leads = runtime.group("Crew Leads")
        val invitation = runBlocking { runtime.groupInvitation(leads.id).await() }
        openGroups()
        val rowNode = row(leads.id).fetchSemanticsNode()
        assertEquals(context.getString(R.string.group_actions), rowNode.config[SemanticsActions.OnLongClick].label)
        val spoken = rowNode.config.getOrNull(SemanticsProperties.Text).orEmpty().joinToString(" ") { it.text }
        assertTrue(spoken, "Crew Leads" in spoken && context.getString(R.string.group_kind_private) in spoken && leads.groupHintHex in spoken)

        openJoin()
        compose.onNodeWithTag(Tags.GROUP_JOIN_FIELD).performTextReplacement("Café")
        compose.onNodeWithTag(Tags.GROUP_LOOK_UP).performClick()
        waitFor(Tags.GROUP_JOIN_PROBLEM)
        assertEquals(LiveRegionMode.Polite, compose.onNodeWithTag(Tags.GROUP_JOIN_PROBLEM, useUnmergedTree = true).fetchSemanticsNode().config[SemanticsProperties.LiveRegion])
        assertTextUnder(Tags.GROUP_JOIN_PROBLEM, context.getString(R.string.group_input_not_ascii))

        lookUp(invitation)
        val dots = compose.onNodeWithTag(Tags.GROUP_KEY_DOTS, useUnmergedTree = true).fetchSemanticsNode()
        assertEquals(listOf(context.getString(R.string.group_key_hidden)), dots.config[SemanticsProperties.ContentDescription])
        val eye = compose.onNodeWithTag(Tags.GROUP_KEY_EYE).fetchSemanticsNode()
        val minimum = 48 * context.resources.displayMetrics.density - 1
        assertTrue("the eye is a 48 dp target", eye.touchBoundsInRoot.width >= minimum && eye.touchBoundsInRoot.height >= minimum)
        assertTextUnderDescription(Tags.GROUP_KEY_EYE, context.getString(R.string.group_key_show))
        compose.onNodeWithTag(Tags.GROUP_KEY_EYE).performClick()
        waitFor(Tags.GROUP_KEY_VALUE)
        assertTextUnderDescription(Tags.GROUP_KEY_EYE, context.getString(R.string.group_key_hide))
    }

    private fun assertTextUnderDescription(tag: String, description: String) {
        val node = compose.onNodeWithTag(tag).fetchSemanticsNode()
        val all = (listOf(node) + node.children).flatMap { it.config.getOrNull(SemanticsProperties.ContentDescription).orEmpty() }
        assertTrue("$description in $all", description in all)
    }

    private companion object {
        const val TAG = "GroupsTest"
        const val TIMEOUT = 30_000L
    }
}
