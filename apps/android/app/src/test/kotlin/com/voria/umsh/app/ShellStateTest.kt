package com.voria.umsh.app

import androidx.compose.runtime.mutableStateOf
import androidx.navigation3.runtime.NavBackStack
import androidx.navigation3.runtime.NavKey
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.features.groups.GroupKeyText
import com.voria.umsh.features.peers.nodepicker.NodePickerRequest
import com.voria.umsh.features.regions.RegionRequest
import com.voria.umsh.features.regions.RegionsOutcome
import com.voria.umsh.features.remotemanagement.ManageTarget
import com.voria.umsh.features.remotemanagement.WifiDialogKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * [ShellState.closePeerPagesNotIn] over every stack, and a page never
 * pushed twice onto one. The closing tests' keys are this test's own.
 */
class ShellStateTest {
    private data class PeerPage(override val peerAddress: String?) : NavKey, PeerPageKey

    private data class Above(val name: String) : NavKey

    private val shell = ShellState(
        mutableStateOf(Destination.Conversations),
        Destination.entries.associateWith { NavBackStack<NavKey>(it.root) },
        NavBackStack(UmshKey.Shell),
    )

    private fun stack(destination: Destination) = shell.stacks.getValue(destination)

    @Test
    fun aGonePeersPagesCloseWithWhatIsAboveThemEverywhere() {
        stack(Destination.Peers).addAll(listOf(PeerPage("kept"), PeerPage("gone"), Above("route")))
        stack(Destination.Conversations).addAll(listOf(UmshKey.Thread("gone"), PeerPage("gone"), Above("route")))
        stack(Destination.Settings).addAll(listOf(UmshKey.RadioDetail, PeerPage("gone")))
        shell.appStack.addAll(listOf(UmshKey.RadioDetail, PeerPage("gone"), Above("editor")))

        shell.closePeerPagesNotIn(setOf("kept"))

        assertEquals(listOf(UmshKey.PeersRoot, PeerPage("kept")), stack(Destination.Peers).toList())
        // The thread is closeThreadsNotIn's; only the page about the peer goes here.
        assertEquals(listOf(UmshKey.ConversationsRoot, UmshKey.Thread("gone")), stack(Destination.Conversations).toList())
        assertEquals(listOf(UmshKey.SettingsRoot, UmshKey.RadioDetail), stack(Destination.Settings).toList())
        assertEquals(listOf(UmshKey.Shell, UmshKey.RadioDetail), shell.appStack.toList())
    }

    @Test
    fun pagesOfStoredPeersAndPagesNamingNoneStay() {
        val pages = listOf(PeerPage("kept"), PeerPage(null), Above("route"))
        stack(Destination.Peers).addAll(pages)
        shell.appStack.addAll(pages)

        shell.closePeerPagesNotIn(setOf("kept"))

        assertEquals(listOf(UmshKey.PeersRoot) + pages, stack(Destination.Peers).toList())
        assertEquals(listOf(UmshKey.Shell) + pages, shell.appStack.toList())
    }

    @Test
    fun noPeersClosesEveryPeerPage() {
        stack(Destination.Peers).addAll(listOf(PeerPage("a"), PeerPage("b")))
        shell.closePeerPagesNotIn(emptySet())
        assertEquals(listOf(UmshKey.PeersRoot), stack(Destination.Peers).toList())
    }

    /** A hop on X's route opens Y, whose route runs back through X: back to X's page, not a second copy. */
    @Test
    fun aRouteThatLoopsBackReturnsToThePageAlreadyOpen() {
        val x = UmshKey.PeerPage("x", Destination.Peers)
        shell.openPeerFromList("x")
        shell.openRoute(x)
        shell.openPeer("y", Destination.Peers)
        shell.openRoute(UmshKey.PeerPage("y", Destination.Peers))
        shell.openPeer("x", Destination.Peers)
        assertEquals(listOf(UmshKey.PeersRoot, x), stack(Destination.Peers).toList())

        shell.appStack.add(UmshKey.RadioDetail)
        shell.openPeer("z", null)
        shell.openRoute(UmshKey.PeerPage("z", null))
        shell.openPeer("z", null)
        assertEquals(listOf(UmshKey.Shell, UmshKey.RadioDetail, UmshKey.PeerPage("z", null)), shell.appStack.toList())
    }

    /**
     * D12: Neighbors and Discover push on the stack of the page that opened
     * them, above the shell with it; the list's Discover peers is its one
     * detail page. Discover aimed at a peer closes with it; the nearby one
     * names no peer and stays.
     */
    @Test
    fun neighborsAndDiscoverGoOnTheOpenersStack() {
        val page = UmshKey.PeerPage("x", Destination.Conversations)
        stack(Destination.Conversations).add(UmshKey.Thread("x"))
        shell.openPeer("x", Destination.Conversations)
        shell.openNeighbors(page)
        assertEquals(UmshKey.Neighbors("x", Destination.Conversations), stack(Destination.Conversations).last())
        shell.pop()
        shell.openRoute(page)
        shell.openDiscover(UmshKey.Route("x", Destination.Conversations))
        assertEquals(UmshKey.Discover("x", Destination.Conversations), stack(Destination.Conversations).last())

        shell.openPeer("y", null)
        shell.openNeighbors(UmshKey.PeerPage("y", null))
        assertEquals(UmshKey.Neighbors("y", null), shell.appStack.last())

        shell.openPeerFromList("z")
        shell.openDiscoverFromList()
        assertEquals(listOf(UmshKey.PeersRoot, UmshKey.Discover(null, Destination.Peers)), stack(Destination.Peers).toList())

        shell.closePeerPagesNotIn(setOf("z"))
        assertEquals(listOf(UmshKey.ConversationsRoot, UmshKey.Thread("x")), stack(Destination.Conversations).toList())
        assertEquals(listOf(UmshKey.Shell), shell.appStack.toList())
        assertEquals(listOf(UmshKey.PeersRoot, UmshKey.Discover(null, Destination.Peers)), stack(Destination.Peers).toList())
    }

    @Test
    fun addPeerLeavesForAPageOnItsOwnStack() {
        shell.openAddPeer(Destination.Peers)
        val addPeer = UmshKey.AddPeer(Destination.Peers)
        assertEquals(listOf(UmshKey.PeersRoot, addPeer), stack(Destination.Peers).toList())

        shell.leaveAddPeerForPage(addPeer, "node")

        // The page takes Add peer's place: Back from it is the list.
        assertEquals(listOf(UmshKey.PeersRoot, UmshKey.PeerPage("node", Destination.Peers)), stack(Destination.Peers).toList())
    }

    @Test
    fun newMessagesAddPeerIsOnConversationsAndLeavesForTheThread() {
        stack(Destination.Conversations).add(UmshKey.Thread("open"))
        shell.openAddPeer(Destination.Conversations)
        val addPeer = UmshKey.AddPeer(Destination.Conversations)
        // As the list's one detail page, in place of the open thread (D11).
        assertEquals(listOf(UmshKey.ConversationsRoot, addPeer), stack(Destination.Conversations).toList())

        shell.leaveAddPeerForPage(addPeer, "node")
        assertEquals(
            listOf(UmshKey.ConversationsRoot, UmshKey.PeerPage("node", Destination.Conversations)),
            stack(Destination.Conversations).toList(),
        )

        shell.openAddPeer(Destination.Conversations)
        shell.leaveAddPeerForConversation(addPeer, "node")
        assertEquals(Destination.Conversations, shell.selected)
        assertEquals(listOf(UmshKey.ConversationsRoot, UmshKey.Thread("node")), stack(Destination.Conversations).toList())
    }

    @Test
    fun peersAddPeerClosesWhenItsMessageOpensTheThread() {
        shell.select(Destination.Peers)
        shell.openAddPeer(Destination.Peers)
        shell.leaveAddPeerForConversation(UmshKey.AddPeer(Destination.Peers), "node")

        assertEquals(listOf(UmshKey.PeersRoot), stack(Destination.Peers).toList())
        assertEquals(Destination.Conversations, shell.selected)
        assertEquals(listOf(UmshKey.ConversationsRoot, UmshKey.Thread("node")), stack(Destination.Conversations).toList())
    }

    @Test
    fun ownIdentityInAddPeerOpensYourIdentity() {
        shell.select(Destination.Peers)
        shell.openAddPeer(Destination.Peers)
        shell.leaveAddPeerForIdentity(UmshKey.AddPeer(Destination.Peers), twoPane = false)
        assertEquals(listOf(UmshKey.PeersRoot), stack(Destination.Peers).toList())
        assertEquals(Destination.Settings, shell.selected)
        assertEquals(listOf(UmshKey.SettingsRoot, UmshKey.YourIdentity), stack(Destination.Settings).toList())

        // Beside the Settings list, its root shows Your identity already.
        shell.openAddPeer(Destination.Conversations)
        shell.leaveAddPeerForIdentity(UmshKey.AddPeer(Destination.Conversations), twoPane = true)
        assertEquals(listOf(UmshKey.SettingsRoot), stack(Destination.Settings).toList())
        assertEquals(listOf(UmshKey.ConversationsRoot), stack(Destination.Conversations).toList())
    }

    @Test
    fun enterAddressExitsCloseAddPeerToo() {
        shell.select(Destination.Peers)
        shell.openAddPeer(Destination.Peers)
        val addPeer = UmshKey.AddPeer(Destination.Peers)
        shell.openEnterAddress(addPeer, prefill = null)
        assertEquals(
            listOf(UmshKey.PeersRoot, addPeer, UmshKey.EnterAddress(Destination.Peers)),
            stack(Destination.Peers).toList(),
        )
        assertEquals(UmshKey.EnterAddress(Destination.Peers), shell.shownTop)

        // A page: it takes Add peer's place, and Enter address goes with it.
        shell.leaveAddPeerForPage(addPeer, "node")
        assertEquals(listOf(UmshKey.PeersRoot, UmshKey.PeerPage("node", Destination.Peers)), stack(Destination.Peers).toList())

        // A conversation, from New message's Add peer.
        shell.openAddPeer(Destination.Conversations)
        val fromConversations = UmshKey.AddPeer(Destination.Conversations)
        shell.openEnterAddress(fromConversations, prefill = null)
        shell.leaveAddPeerForConversation(fromConversations, "node")
        assertEquals(listOf(UmshKey.ConversationsRoot, UmshKey.Thread("node")), stack(Destination.Conversations).toList())

        // This phone's own identity.
        shell.select(Destination.Peers)
        shell.openAddPeer(Destination.Peers)
        shell.openEnterAddress(addPeer, prefill = null)
        shell.leaveAddPeerForIdentity(addPeer, twoPane = false)
        assertEquals(listOf(UmshKey.PeersRoot), stack(Destination.Peers).toList())
        assertEquals(listOf(UmshKey.SettingsRoot, UmshKey.YourIdentity), stack(Destination.Settings).toList())
    }

    @Test
    fun aScannedLinkOpensEnterAddressPrefilledAndBackIsAddPeer() {
        shell.select(Destination.Peers)
        shell.openAddPeer(Destination.Peers)
        val addPeer = UmshKey.AddPeer(Destination.Peers)
        shell.openScanner(ScanTarget.AddPeer, Destination.Peers)
        shell.deliverScan(UmshKey.Scanner(ScanTarget.AddPeer, Destination.Peers), "umsh:n:x")
        // The tile's own scan: not the field's, nor a root's.
        assertEquals(null, shell.takeScan(ScanTarget.AddPeerField, Destination.Peers))
        assertEquals(null, shell.takeScan(ScanTarget.Root, Destination.Peers))
        val link = shell.takeScan(ScanTarget.AddPeer, Destination.Peers)!!
        shell.openEnterAddress(addPeer, prefill = link)
        assertEquals(
            listOf(UmshKey.PeersRoot, addPeer, UmshKey.EnterAddress(Destination.Peers, "umsh:n:x")),
            stack(Destination.Peers).toList(),
        )
        assertTrue(shell.pop())
        assertEquals(addPeer, shell.shownTop)

        // A private invitation's key stays out of the key, which is saved state (§3.8).
        val invitation = "umsh:gk:" + "A".repeat(43)
        shell.openEnterAddress(addPeer, prefill = invitation)
        val enter = shell.shownTop as UmshKey.EnterAddress
        assertFalse(enter.toString().contains(invitation))
        assertEquals(invitation, GroupKeyText.open(enter.prefill!!))
    }

    @Test
    fun theExchangeDoesNotFollowOverEnterAddress() {
        shell.select(Destination.Peers)
        shell.openAddPeer(Destination.Peers)
        shell.openEnterAddress(UmshKey.AddPeer(Destination.Peers), prefill = null)
        shell.followMeet(MeetStep.Comparing)
        shell.followMeet(MeetStep.Exchanged("kestrel"))
        assertEquals(UmshKey.EnterAddress(Destination.Peers), stack(Destination.Peers).last())
    }

    // --- The exchange page follows the exchange (nearby-exchange.svg) -----

    @Test
    fun comparingPushesTheCodePageOverAddPeerOnce() {
        shell.select(Destination.Peers)
        shell.openAddPeer(Destination.Peers)
        shell.followMeet(MeetStep.None)
        assertEquals(listOf(UmshKey.PeersRoot, UmshKey.AddPeer(Destination.Peers)), stack(Destination.Peers).toList())
        shell.followMeet(MeetStep.Comparing)
        shell.followMeet(MeetStep.Comparing)
        assertEquals(
            listOf(UmshKey.PeersRoot, UmshKey.AddPeer(Destination.Peers), UmshKey.Exchange(Destination.Peers)),
            stack(Destination.Peers).toList(),
        )
    }

    @Test
    fun leavingTheCodesClosesTheCodePageAndOnlyIt() {
        shell.openAddPeer(Destination.Conversations)
        shell.followMeet(MeetStep.Comparing)
        shell.followMeet(MeetStep.None)
        assertEquals(listOf(UmshKey.ConversationsRoot, UmshKey.AddPeer(Destination.Conversations)), stack(Destination.Conversations).toList())
        // Add peer itself stays: an ending shows on its radar.
        shell.followMeet(MeetStep.None)
        assertEquals(UmshKey.AddPeer(Destination.Conversations), stack(Destination.Conversations).last())
    }

    @Test
    fun contactsCrossedReplaceAddPeerAndTheExchangeWithThePage() {
        shell.select(Destination.Peers)
        shell.openAddPeer(Destination.Peers)
        shell.followMeet(MeetStep.Comparing)
        shell.followMeet(MeetStep.Exchanged("kestrel"))
        assertEquals(listOf(UmshKey.PeersRoot, UmshKey.PeerPage("kestrel", Destination.Peers)), stack(Destination.Peers).toList())
        // Asked over Add peer, answered there, exchanged before the page was pushed: the same.
        shell.openAddPeer(Destination.Peers)
        shell.followMeet(MeetStep.Exchanged("marmot"))
        assertEquals(listOf(UmshKey.PeersRoot, UmshKey.PeerPage("marmot", Destination.Peers)), stack(Destination.Peers).toList())
    }

    @Test
    fun aRestoredExchangeWithNoExchangeClosesItself() {
        // After process death the exchange key comes back; the exchange does not.
        stack(Destination.Peers).addAll(listOf(UmshKey.AddPeer(Destination.Peers), UmshKey.Exchange(Destination.Peers)))
        shell.select(Destination.Peers)
        shell.followMeet(MeetStep.None)
        assertEquals(listOf(UmshKey.PeersRoot, UmshKey.AddPeer(Destination.Peers)), stack(Destination.Peers).toList())
    }

    @Test
    fun anAppPageOverTheShellHoldsTheExchangeUntilItCloses() {
        shell.select(Destination.Peers)
        shell.openAddPeer(Destination.Peers)
        shell.openRadioDetail()
        assertEquals(UmshKey.RadioDetail, shell.shownTop)
        // Nothing is pushed under Radio Detail.
        shell.followMeet(MeetStep.Comparing)
        shell.followMeet(MeetStep.Exchanged("kestrel"))
        assertEquals(listOf(UmshKey.PeersRoot, UmshKey.AddPeer(Destination.Peers)), stack(Destination.Peers).toList())
        shell.popAppPage()
        assertEquals(UmshKey.AddPeer(Destination.Peers), shell.shownTop)
        shell.followMeet(MeetStep.Comparing)
        assertEquals(UmshKey.Exchange(Destination.Peers), stack(Destination.Peers).last())
    }

    @Test
    fun onlyTheShownTopFollows() {
        // Add peer under another page, or on a stack not shown: nothing moves.
        stack(Destination.Peers).addAll(listOf(UmshKey.AddPeer(Destination.Peers), UmshKey.Exchange(Destination.Peers)))
        shell.openAddPeer(Destination.Conversations)
        shell.push(Destination.Conversations, UmshKey.YourIdentity)
        shell.followMeet(MeetStep.Comparing)
        shell.followMeet(MeetStep.None)
        shell.followMeet(MeetStep.Exchanged("kestrel"))
        assertEquals(
            listOf(UmshKey.ConversationsRoot, UmshKey.AddPeer(Destination.Conversations), UmshKey.YourIdentity),
            stack(Destination.Conversations).toList(),
        )
        assertEquals(3, stack(Destination.Peers).size)
    }

    @Test
    fun aScannedCodeGoesBackToWhereTheScanBeganOnce() {
        shell.openScanner(ScanTarget.Root, Destination.Peers)
        shell.openScanner(ScanTarget.Root, Destination.Peers)
        val scanner = UmshKey.Scanner(ScanTarget.Root, Destination.Peers)
        assertEquals(listOf(UmshKey.Shell, scanner), shell.appStack.toList())

        shell.deliverScan(scanner, "umsh:n:x")

        assertEquals(listOf(UmshKey.Shell), shell.appStack.toList())
        // Not for another place's scan; then taken once by its own.
        assertEquals(null, shell.takeScan(ScanTarget.Root, Destination.Conversations))
        assertEquals(null, shell.takeScan(ScanTarget.AddPeerField, Destination.Peers))
        assertEquals("umsh:n:x", shell.takeScan(ScanTarget.Root, Destination.Peers))
        assertEquals(null, shell.takeScan(ScanTarget.Root, Destination.Peers))
        assertEquals(null, shell.pendingScan)
    }

    @Test
    fun aLinksPageOpensAboveTheShellOnceAndClosesBackToTheOtherApp() {
        shell.openRadioDetail()
        shell.openPeer("radio", destination = null)
        // A page Radio Detail opened is not a link's: Back stays in the app.
        assertEquals(false, shell.closingLeavesApp)

        shell.openLinkedPeer("marmot", LinkOrigin.OtherApp)
        shell.openRoute(UmshKey.PeerPage("marmot", null, LinkOrigin.OtherApp))
        // Above the link's page, Back pops to it.
        assertEquals(false, shell.closingLeavesApp)
        // The same node's link again: its page, fresh, in place of the first and what was above it.
        shell.openLinkedPeer("marmot", LinkOrigin.InApp)
        assertEquals(
            listOf(UmshKey.Shell, UmshKey.RadioDetail, UmshKey.PeerPage("radio", null), UmshKey.PeerPage("marmot", null, LinkOrigin.InApp)),
            shell.appStack.toList(),
        )
        assertEquals(false, shell.closingLeavesApp)

        // Another node's link from another app: a second page above, which leaves for that app.
        shell.openLinkedPeer("kestrel", LinkOrigin.OtherApp)
        assertEquals(true, shell.closingLeavesApp)
        shell.popAppPage()
        assertEquals(UmshKey.PeerPage("marmot", null, LinkOrigin.InApp), shell.appStack.last())
        // Selecting nothing: the destination shown never changes under a link.
        assertEquals(Destination.Conversations, shell.selected)
    }

    @Test
    fun aLinksPageLeftSomeOtherWayClosesToTheShell() {
        shell.openLinkedPeer("marmot", LinkOrigin.OtherApp)
        assertEquals(true, shell.closingLeavesApp)
        // Home, then back by the launcher: the link's flow is over.
        shell.appLeft()
        assertEquals(false, shell.closingLeavesApp)

        // Another app's link opens a second page: it leads back out again, until it is closed that way.
        shell.openLinkedPeer("kestrel", LinkOrigin.OtherApp)
        assertEquals(true, shell.closingLeavesApp)
        shell.popAppPage()
        shell.appLeft()
        // The page beneath, brought back by the launcher, closes to the shell.
        assertEquals(UmshKey.PeerPage("marmot", null, LinkOrigin.OtherApp), shell.appStack.last())
        assertEquals(false, shell.closingLeavesApp)
    }

    @Test
    fun messageOnALinksPageLeavesForConversations() {
        shell.openLinkedPeer("marmot", LinkOrigin.OtherApp)
        shell.openConversationFrom(UmshKey.PeerPage("marmot", null, LinkOrigin.OtherApp), "marmot")
        assertEquals(listOf(UmshKey.Shell), shell.appStack.toList())
        assertEquals(Destination.Conversations, shell.selected)
        assertEquals(UmshKey.Thread("marmot"), stack(Destination.Conversations).last())
    }

    @Test
    fun aGroupLinkOpensJoinGroupOverSettingsGroups() {
        stack(Destination.Settings).add(UmshKey.Notifications)
        shell.appStack.add(UmshKey.RadioDetail)

        shell.openGroupLink("umsh:gs:hike-club")

        assertEquals(Destination.Settings, shell.selected)
        assertEquals(listOf(UmshKey.SettingsRoot, UmshKey.Groups), stack(Destination.Settings).toList())
        assertEquals(listOf(UmshKey.Shell, UmshKey.GroupJoin("umsh:gs:hike-club", opening = 1)), shell.appStack.toList())
        // The same link again is a new page, not the one it replaces (whose field may have been edited).
        shell.openGroupLink("umsh:gs:hike-club")
        assertEquals(listOf(UmshKey.Shell, UmshKey.GroupJoin("umsh:gs:hike-club", opening = 2)), shell.appStack.toList())
        // A join from Settings stays there; New group chat's opens the conversation.
        shell.leaveGroupJoin(UmshKey.GroupJoin("umsh:gs:hike-club", opening = 2), null)
        assertEquals(listOf(UmshKey.Shell), shell.appStack.toList())
        assertEquals(Destination.Settings, shell.selected)
        shell.openGroupJoin(forChat = true)
        shell.leaveGroupJoin(UmshKey.GroupJoin(forChat = true), "chat")
        assertEquals(Destination.Conversations, shell.selected)
        assertEquals(listOf(UmshKey.ConversationsRoot, UmshKey.Thread("chat")), stack(Destination.Conversations).toList())
        assertEquals(listOf(UmshKey.Shell), shell.appStack.toList())

        // A private invitation's key stays out of the key, which is saved state (§3.8).
        val invitation = "umsh:gk:" + "A".repeat(43)
        shell.openGroupLink(invitation)
        val join = shell.appStack.last() as UmshKey.GroupJoin
        assertFalse(join.input!!.contains(invitation))
        assertFalse(join.toString().contains(invitation))
        assertEquals(invitation, GroupKeyText.open(join.input!!))
    }

    @Test
    fun aCreatedGroupOpensOnItsPageAboveGroups() {
        shell.openGroupCreate()
        shell.openGroupCreate()
        assertEquals(listOf(UmshKey.Shell, UmshKey.GroupCreate), shell.appStack.toList())

        shell.leaveGroupCreate("A")

        assertEquals(listOf(UmshKey.Shell), shell.appStack.toList())
        assertEquals(Destination.Settings, shell.selected)
        assertEquals(listOf(UmshKey.SettingsRoot, UmshKey.Groups, UmshKey.GroupPage("A")), stack(Destination.Settings).toList())
    }

    @Test
    fun aLeftGroupsPageClosesWithWhatIsAboveIt() {
        stack(Destination.Settings).addAll(listOf(UmshKey.Groups, UmshKey.GroupPage("left"), Above("sheet")))
        shell.closeGroupPagesNotIn(setOf("kept"))
        assertEquals(listOf(UmshKey.SettingsRoot, UmshKey.Groups), stack(Destination.Settings).toList())
        shell.openGroupPage("kept")
        shell.closeGroupPagesNotIn(setOf("kept"))
        assertEquals(listOf(UmshKey.SettingsRoot, UmshKey.Groups, UmshKey.GroupPage("kept")), stack(Destination.Settings).toList())
    }

    /** Conversation info above its thread, the group's page above that; Conversation there returns to the thread. */
    @Test
    fun conversationInfoAndItsGroupPageStackAboveTheThread() {
        shell.openDetail(Destination.Conversations, UmshKey.Thread("ch:a"))
        shell.openConversationInfo("ch:a")
        shell.openConversationInfo("ch:a")
        shell.openGroupPageFromInfo("A")
        val page = UmshKey.GroupPage("A", Destination.Conversations)
        assertEquals(
            listOf(UmshKey.ConversationsRoot, UmshKey.Thread("ch:a"), UmshKey.ConversationInfo("ch:a"), page),
            stack(Destination.Conversations).toList(),
        )
        shell.openConversationFrom(page, "ch:a")
        assertEquals(listOf(UmshKey.ConversationsRoot, UmshKey.Thread("ch:a")), stack(Destination.Conversations).toList())

        // Left from its page there: the page closes with the group, the thread and its info with the conversation.
        shell.openConversationInfo("ch:a")
        shell.openGroupPageFromInfo("A")
        shell.closeGroupPagesNotIn(emptySet())
        assertEquals(
            listOf(UmshKey.ConversationsRoot, UmshKey.Thread("ch:a"), UmshKey.ConversationInfo("ch:a")),
            stack(Destination.Conversations).toList(),
        )
        shell.closeThreadsNotIn(emptySet())
        assertEquals(listOf(UmshKey.ConversationsRoot), stack(Destination.Conversations).toList())
    }

    /** Requests' notification opens it on Conversations; a request gone closes its thread; accepting opens the conversation. */
    @Test
    fun messageRequestsOpenAboveTheListAndCloseWhenGone() {
        shell.select(Destination.Settings)
        shell.appStack.add(UmshKey.RadioDetail)
        shell.openMessageRequests()
        assertEquals(Destination.Conversations, shell.selected)
        assertEquals(listOf(UmshKey.Shell), shell.appStack.toList())
        shell.push(Destination.Conversations, UmshKey.RequestThread("stranger"))
        assertEquals(
            listOf(UmshKey.ConversationsRoot, UmshKey.MessageRequests, UmshKey.RequestThread("stranger")),
            stack(Destination.Conversations).toList(),
        )
        shell.closeRequestThread(UmshKey.RequestThread("stranger"))
        assertEquals(listOf(UmshKey.ConversationsRoot, UmshKey.MessageRequests), stack(Destination.Conversations).toList())

        shell.push(Destination.Conversations, UmshKey.RequestThread("stranger"))
        shell.openConversation("stranger")
        assertEquals(listOf(UmshKey.ConversationsRoot, UmshKey.Thread("stranger")), stack(Destination.Conversations).toList())
    }

    /** From Settings, the group page's Conversation opens the conversation on Conversations. */
    @Test
    fun aSettingsGroupPagesConversationOpensOnConversations() {
        shell.select(Destination.Settings)
        shell.openGroupPage("A")
        shell.openConversationFrom(UmshKey.GroupPage("A"), "ch:a")
        assertEquals(Destination.Conversations, shell.selected)
        assertEquals(listOf(UmshKey.ConversationsRoot, UmshKey.Thread("ch:a")), stack(Destination.Conversations).toList())
    }

    /**
     * Manage device pushes on the stack of the page that opened it (D12),
     * its categories after it; DFU is above the shell; Neighbors from it
     * stays on the stack.
     */
    @Test
    fun manageDevicePushesWhereItWasOpened() {
        val target = ManageTarget.Peer("tallac")
        val peerPage = UmshKey.PeerPage("tallac", Destination.Peers)
        stack(Destination.Peers).add(peerPage)
        shell.openManageDevice(target, Destination.Peers)
        val manage = UmshKey.ManageDevice(target, Destination.Peers)
        shell.openManageCategory(manage, UlcpManageCategory.STATISTICS)
        shell.openManageCategory(manage, UlcpManageCategory.STATISTICS)
        assertEquals(
            listOf(UmshKey.PeersRoot, peerPage, manage, UmshKey.ManageCategory(target, UlcpManageCategory.STATISTICS, Destination.Peers)),
            stack(Destination.Peers).toList(),
        )
        shell.openNeighbors(manage)
        assertEquals(manage, stack(Destination.Peers)[2])
        assertEquals(UmshKey.Neighbors("tallac", Destination.Peers), stack(Destination.Peers).last())
        shell.openManageDfu(target)
        assertEquals(UmshKey.ManageDfu(target), shell.appStack.last())

        // Above the shell (Radio Detail there), on the app stack.
        shell.openManageDevice(ManageTarget.Radio("link-1"), null)
        assertEquals(UmshKey.ManageDevice(ManageTarget.Radio("link-1"), null), shell.appStack.last())

        // The node removed: every page about it closes, Manage device included.
        shell.closePeerPagesNotIn(emptySet())
        assertEquals(listOf(UmshKey.PeersRoot), stack(Destination.Peers).toList())
    }

    /** Another radio held, or none: pages on the radio before close, with what is above them; a peer's stay. */
    @Test
    fun radioManagementClosesWhenTheRadioChanges() {
        val radio = ManageTarget.Radio("link-1")
        stack(Destination.Settings).addAll(
            listOf(
                UmshKey.RadioDetail,
                UmshKey.ManageDevice(radio, Destination.Settings),
                UmshKey.ManageCategory(radio, UlcpManageCategory.POWER, Destination.Settings),
            ),
        )
        shell.appStack.addAll(listOf(UmshKey.RadioDetail, UmshKey.ManageDevice(radio, null), UmshKey.ManageDfu(radio)))
        val peer = UmshKey.ManageDevice(ManageTarget.Peer("tallac"), Destination.Peers)
        stack(Destination.Peers).add(peer)

        shell.closeRadioManagementNotFor("link-1")
        assertEquals(4, stack(Destination.Settings).size)
        assertEquals(4, shell.appStack.size)

        shell.closeRadioManagementNotFor("link-2")
        assertEquals(listOf(UmshKey.SettingsRoot, UmshKey.RadioDetail), stack(Destination.Settings).toList())
        assertEquals(listOf(UmshKey.Shell, UmshKey.RadioDetail), shell.appStack.toList())
        assertEquals(listOf(UmshKey.PeersRoot, peer), stack(Destination.Peers).toList())
    }

    /**
     * A Wi-Fi network dialog opens above the shell once, with the name as
     * hex; on a radio, it closes with the radio's other management pages,
     * and on a node, it stays with the node.
     */
    @Test
    fun aWifiNetworkDialogOpensOnceAndClosesWithItsRadio() {
        val radio = ManageTarget.Radio("link-1")
        val node = ManageTarget.Peer("tallac")
        stack(Destination.Settings).addAll(
            listOf(UmshKey.RadioDetail, UmshKey.ManageCategory(radio, UlcpManageCategory.WIFI, Destination.Settings)),
        )
        val office = "Field Office".toByteArray()
        shell.openWifiNetwork(radio, office, WifiDialogKind.Join, 0b1100)
        shell.openWifiNetwork(radio, office, WifiDialogKind.Join, 0b1100)
        val dialog = UmshKey.ManageWifiNetwork(radio, "4669656c64204f6666696365", WifiDialogKind.Join, 0b1100)
        assertEquals(listOf(UmshKey.Shell, dialog), shell.appStack.toList())

        shell.closeRadioManagementNotFor("link-1")
        assertEquals(listOf(UmshKey.Shell, dialog), shell.appStack.toList())
        shell.closeRadioManagementNotFor("link-2")
        assertEquals(listOf(UmshKey.Shell), shell.appStack.toList())
        assertEquals(listOf(UmshKey.SettingsRoot, UmshKey.RadioDetail), stack(Destination.Settings).toList())

        shell.openWifiNetwork(node, ByteArray(0), WifiDialogKind.Add)
        shell.closeRadioManagementNotFor(null)
        assertEquals(listOf(UmshKey.Shell, UmshKey.ManageWifiNetwork(node, "", WifiDialogKind.Add)), shell.appStack.toList())
        shell.closePeerPagesNotIn(emptySet())
        assertEquals(listOf(UmshKey.Shell), shell.appStack.toList())
    }

    /** A key's category is saved by name; one this build does not know restores rather than failing the stack. */
    @Test
    fun aCategoryKeyRoundTrips() {
        val key: UmshKey = UmshKey.ManageCategory(ManageTarget.Radio("link-1"), UlcpManageCategory.GNSS, Destination.Settings)
        val json = kotlinx.serialization.json.Json.encodeToString(UmshKey.serializer(), key)
        assertEquals(key, kotlinx.serialization.json.Json.decodeFromString(UmshKey.serializer(), json))
        val unknown = json.replace("GNSS", "TELEPATHY")
        assertEquals(
            UmshKey.ManageCategory(ManageTarget.Radio("link-1"), UlcpManageCategory.POWER, Destination.Settings),
            kotlinx.serialization.json.Json.decodeFromString(UmshKey.serializer(), unknown),
        )
    }

    /**
     * Choose on map from an Identity page: the picker opens above the
     * shell once, and the place it chose waits for that page alone, which
     * takes it once (§2.3).
     */
    @Test
    fun aChosenPlaceGoesBackToThePageThatOpenedThePicker() {
        val target = ManageTarget.Peer("tallac")
        val identity = UmshKey.ManageCategory(target, UlcpManageCategory.IDENTITY, Destination.Peers)
        val elsewhere = UmshKey.ManageCategory(target, UlcpManageCategory.IDENTITY, Destination.Map)
        assertFalse(identity.resultOrigin == elsewhere.resultOrigin)
        shell.openPlacePicker(identity.resultOrigin, 44.05, -123.09, 5)
        shell.openPlacePicker(identity.resultOrigin, 44.05, -123.09, 5)
        val picker = UmshKey.PlacePicker(identity.resultOrigin, 44.05, -123.09, 5)
        assertEquals(listOf(UmshKey.Shell, picker), shell.appStack.toList())

        shell.deliverPlace(picker, 44.0521234, -123.0868765, 4)

        assertEquals(listOf(UmshKey.Shell), shell.appStack.toList())
        assertEquals(null, shell.takeResult(elsewhere.resultOrigin))
        assertEquals(null, shell.takeScan(ScanTarget.Root, Destination.Peers))
        assertEquals(PendingResult.Place(identity.resultOrigin, 44.0521234, -123.0868765, 4), shell.result(identity.resultOrigin))
        assertEquals(PendingResult.Place(identity.resultOrigin, 44.0521234, -123.0868765, 4), shell.takeResult(identity.resultOrigin))
        assertEquals(null, shell.takeResult(identity.resultOrigin))
    }

    /** The zone list pushes above the Time page on its stack; a zone chosen closes it and waits for that page. */
    @Test
    fun aChosenZoneGoesBackToTheTimePageBeneath() {
        val target = ManageTarget.Radio("link-1")
        val time = UmshKey.ManageCategory(target, UlcpManageCategory.TIME, Destination.Settings)
        stack(Destination.Settings).addAll(listOf(UmshKey.RadioDetail, UmshKey.ManageDevice(target, Destination.Settings), time))
        shell.openTimeZones(time, "PST8PDT,M3.2.0,M11.1.0")
        val list = UmshKey.ManageTimeZones(target, Destination.Settings, "PST8PDT,M3.2.0,M11.1.0")
        assertEquals(list, stack(Destination.Settings).last())

        shell.deliverZone(list, "CET-1CEST,M3.5.0,M10.5.0/3")

        assertEquals(time, stack(Destination.Settings).last())
        assertEquals(PendingResult.Zone(time.resultOrigin, "CET-1CEST,M3.5.0,M10.5.0/3"), shell.takeResult(time.resultOrigin))
    }

    /** A radio's zone list closes with its other management pages when the radio changes. */
    @Test
    fun aRadiosZoneListClosesWhenTheRadioChanges() {
        val target = ManageTarget.Radio("link-1")
        val time = UmshKey.ManageCategory(target, UlcpManageCategory.TIME, Destination.Settings)
        stack(Destination.Settings).addAll(listOf(UmshKey.RadioDetail, time, UmshKey.ManageTimeZones(target, Destination.Settings, "UTC0")))
        shell.closeRadioManagementNotFor("link-2")
        assertEquals(listOf(UmshKey.SettingsRoot, UmshKey.RadioDetail), stack(Destination.Settings).toList())
    }

    /**
     * The radio changes under an Identity page with its picker open: the
     * page closes, then its picker, and a place left for a page that is
     * gone is dropped rather than taken by the next page of that name.
     */
    @Test
    fun aPickerAndItsPlaceGoWithThePageThatOpenedIt() {
        val target = ManageTarget.Radio("link-1")
        val identity = UmshKey.ManageCategory(target, UlcpManageCategory.IDENTITY, Destination.Settings)
        val other = UmshKey.ManageCategory(ManageTarget.Peer("tallac"), UlcpManageCategory.IDENTITY, Destination.Peers)
        stack(Destination.Settings).addAll(listOf(UmshKey.RadioDetail, UmshKey.ManageDevice(target, Destination.Settings), identity))
        stack(Destination.Peers).add(other)
        shell.openPlacePicker(identity.resultOrigin, 44.05, -123.09, 5)
        val picker = UmshKey.PlacePicker(identity.resultOrigin, 44.05, -123.09, 5)
        assertFalse(shell.holdsOrphanedResults)
        shell.closeOrphanedResults()
        assertEquals(listOf(UmshKey.Shell, picker), shell.appStack.toList())

        shell.closeRadioManagementNotFor("link-2")
        assertTrue(shell.holdsOrphanedResults)
        shell.closeOrphanedResults()
        assertFalse(shell.holdsOrphanedResults)
        assertEquals(listOf(UmshKey.Shell), shell.appStack.toList())

        // A place delivered for another page waits while that page stays, and goes with it.
        shell.deliverPlace(UmshKey.PlacePicker(other.resultOrigin, null, null, null), 1.0, 2.0, null)
        shell.closeOrphanedResults()
        assertEquals(PendingResult.Place(other.resultOrigin, 1.0, 2.0, null), shell.result(other.resultOrigin))
        stack(Destination.Peers).remove(other)
        assertTrue(shell.holdsOrphanedResults)
        shell.closeOrphanedResults()
        assertEquals(null, shell.pendingResult)

        // A scan is not a page's, so it stays.
        shell.deliverScan(UmshKey.Scanner(ScanTarget.Root, Destination.Peers), "umsh:x")
        shell.closeOrphanedResults()
        assertEquals("umsh:x", shell.pendingScan?.text)
    }

    /** The new keys survive a restore, as every key does. */
    @Test
    fun thePickerAndZoneListKeysRoundTrip() {
        val json = kotlinx.serialization.json.Json
        listOf<UmshKey>(
            UmshKey.PlacePicker("manage/Peers/peer:x/IDENTITY", null, null, null),
            UmshKey.PlacePicker("manage/app/radio:l/IDENTITY", 44.05, -123.09, 5),
            UmshKey.ManageTimeZones(ManageTarget.Peer("x"), null, "UTC0"),
            UmshKey.ManageWifiNetwork(ManageTarget.Peer("x"), "4669656c64204f6666696365", WifiDialogKind.Edit),
            UmshKey.ManageWifiNetwork(ManageTarget.Radio("l"), "", WifiDialogKind.Add, 0b1100),
        ).forEach { key -> assertEquals(key, json.decodeFromString(UmshKey.serializer(), json.encodeToString(UmshKey.serializer(), key))) }
    }

    /**
     * Update based on location from a Repeater page: Regions for this
     * place opens above the shell once; Choose on map's place goes back
     * to the dialog, not the page; an accepted list closes the dialog
     * (with a picker above it) and waits for that page alone (§2.3).
     */
    @Test
    fun aSuggestionsRegionsGoBackToTheRepeaterPage() {
        val target = ManageTarget.Peer("tallac")
        val repeater = UmshKey.ManageCategory(target, UlcpManageCategory.REPEATER, Destination.Peers)
        stack(Destination.Peers).addAll(listOf(UmshKey.ManageDevice(target, Destination.Peers), repeater))
        val request = RegionRequest(listOf("OR", "SJC"), "4f52", offersPhone = false)
        shell.openRegionSuggestion(repeater, request)
        shell.openRegionSuggestion(repeater, request)
        val suggestion = UmshKey.RegionSuggestion(repeater.resultOrigin, request)
        assertEquals(listOf(UmshKey.Shell, suggestion), shell.appStack.toList())

        shell.openPlacePicker(suggestion.pickerOrigin, null, null, null)
        shell.closeOrphanedResults()
        assertEquals(3, shell.appStack.size)
        shell.deliverPlace(shell.appStack.last() as UmshKey.PlacePicker, 37.5, -122.2, null)
        assertEquals(null, shell.result(repeater.resultOrigin))
        assertEquals(PendingResult.Place(suggestion.pickerOrigin, 37.5, -122.2, null), shell.takeResult(suggestion.pickerOrigin))

        shell.openPlacePicker(suggestion.pickerOrigin, null, null, null)
        val outcome = RegionsOutcome(listOf("OR", "SJC", "EUG"), "4f52", request.regions, request.defaultRegion)
        shell.deliverRegions(suggestion, outcome)
        assertEquals(listOf(UmshKey.Shell), shell.appStack.toList())
        assertEquals(PendingResult.Regions(repeater.resultOrigin, outcome), shell.takeResult(repeater.resultOrigin))
    }

    /** A suggestion, its picker and a list it left go with the Repeater page that opened it. */
    @Test
    fun aSuggestionGoesWithTheRepeaterPageThatOpenedIt() {
        val target = ManageTarget.Radio("link-1")
        val repeater = UmshKey.ManageCategory(target, UlcpManageCategory.REPEATER, Destination.Settings)
        stack(Destination.Settings).addAll(listOf(UmshKey.RadioDetail, repeater))
        val request = RegionRequest(emptyList(), null, offersPhone = true)
        shell.openRegionSuggestion(repeater, request)
        val suggestion = shell.appStack.last() as UmshKey.RegionSuggestion
        shell.openPlacePicker(suggestion.pickerOrigin, null, null, null)
        assertFalse(shell.holdsOrphanedResults)

        shell.closeRadioManagementNotFor("link-2")
        assertTrue(shell.holdsOrphanedResults)
        shell.closeOrphanedResults()
        assertEquals(listOf(UmshKey.Shell), shell.appStack.toList())

        // A place on its way back to the suggestion when the page goes: dropped with it, in one pass.
        stack(Destination.Settings).add(repeater)
        shell.openRegionSuggestion(repeater, request)
        shell.openPlacePicker(suggestion.pickerOrigin, null, null, null)
        shell.deliverPlace(shell.appStack.last() as UmshKey.PlacePicker, 37.5, -122.2, null)
        shell.closeRadioManagementNotFor("link-2")
        shell.closeOrphanedResults()
        assertEquals(listOf(UmshKey.Shell), shell.appStack.toList())
        assertEquals(null, shell.pendingResult)
        assertFalse(shell.holdsOrphanedResults)

        stack(Destination.Settings).add(repeater)
        shell.openRegionSuggestion(repeater, request)
        shell.deliverRegions(shell.appStack.last() as UmshKey.RegionSuggestion, RegionsOutcome(listOf("EUG"), null, emptyList(), null))
        stack(Destination.Settings).remove(repeater)
        shell.closeOrphanedResults()
        assertEquals(null, shell.pendingResult)
    }

    /** MeshCore pushes above its Repeater page on the same stack, and closes with its radio. */
    @Test
    fun meshCorePushesAboveItsRepeaterPage() {
        val target = ManageTarget.Radio("link-1")
        val repeater = UmshKey.ManageCategory(target, UlcpManageCategory.REPEATER, Destination.Settings)
        stack(Destination.Settings).addAll(listOf(UmshKey.RadioDetail, repeater))
        shell.openMeshCore(repeater)
        shell.openMeshCore(repeater)
        assertEquals(listOf(UmshKey.SettingsRoot, UmshKey.RadioDetail, repeater, UmshKey.ManageMeshCore(target, Destination.Settings)), stack(Destination.Settings).toList())
        shell.closeRadioManagementNotFor("link-2")
        assertEquals(listOf(UmshKey.SettingsRoot, UmshKey.RadioDetail), stack(Destination.Settings).toList())
    }

    /** P4j's keys survive a restore, as every key does, request and all. */
    @Test
    fun theMeshCoreAndSuggestionKeysRoundTrip() {
        val json = kotlinx.serialization.json.Json
        listOf<UmshKey>(
            UmshKey.ManageMeshCore(ManageTarget.Peer("x"), Destination.Peers),
            UmshKey.ManageMeshCore(ManageTarget.Radio("l"), null),
            UmshKey.RegionSuggestion("manage/Peers/peer:x/REPEATER", RegionRequest(emptyList(), null)),
            UmshKey.RegionSuggestion(
                "manage/app/radio:l/REPEATER",
                RegionRequest(listOf("OR", "Bay Area"), "4f52", "a1b2c3d4e5", 44.05, -123.09, 44.1, -123.0, 48, offersPhone = true),
            ),
        ).forEach { key -> assertEquals(key, json.decodeFromString(UmshKey.serializer(), json.encodeToString(UmshKey.serializer(), key))) }
        val outcome = RegionsOutcome(listOf("EUG"), "4555", listOf("OR"), null)
        assertEquals(outcome, json.decodeFromString(RegionsOutcome.serializer(), json.encodeToString(RegionsOutcome.serializer(), outcome)))
    }

    /**
     * Device setup (P4k): the flow opens once; Manage device over its
     * device, with its categories, and Regions for this place over its
     * form, sit above it on the app stack, and all of them close (the flow
     * stays) once the flow lets its device go. Regions for the form goes
     * back to it while the flow is open, and is an orphan once it is not.
     */
    @Test
    fun setupPagesCloseWithTheSetupDevice() {
        shell.openDeviceSetup()
        shell.openDeviceSetup()
        assertEquals(listOf(UmshKey.Shell, UmshKey.DeviceSetup), shell.appStack.toList())
        assertFalse(shell.showsSetupManagement)

        shell.openSetupManagement()
        val manage = UmshKey.ManageDevice(ManageTarget.Setup, null)
        assertTrue(shell.showsSetupManagement)
        shell.openManageCategory(manage, UlcpManageCategory.IDENTITY)
        assertEquals(
            listOf(UmshKey.Shell, UmshKey.DeviceSetup, manage, UmshKey.ManageCategory(ManageTarget.Setup, UlcpManageCategory.IDENTITY, null)),
            shell.appStack.toList(),
        )
        // A peer's management elsewhere is not the setup's.
        stack(Destination.Peers).add(UmshKey.ManageDevice(ManageTarget.Peer("tallac"), Destination.Peers))

        shell.closeSetupPages()
        assertEquals(listOf(UmshKey.Shell, UmshKey.DeviceSetup), shell.appStack.toList())
        assertFalse(shell.showsSetupManagement)
        assertEquals(2, stack(Destination.Peers).size)

        val request = RegionRequest(listOf("OR"), null, offersPhone = true)
        shell.openSetupRegionSuggestion(request)
        val suggestion = UmshKey.RegionSuggestion(SETUP_FORM_ORIGIN, request)
        assertEquals(suggestion, shell.appStack.last())
        assertFalse("the form is open", shell.holdsOrphanedResults)
        shell.deliverRegions(suggestion, RegionsOutcome(listOf("OR", "EUG"), null, request.regions, request.defaultRegion))
        assertEquals(listOf(UmshKey.Shell, UmshKey.DeviceSetup), shell.appStack.toList())
        assertTrue(shell.result(SETUP_FORM_ORIGIN) is PendingResult.Regions)

        // Regions for this place over the form closes with the device too.
        shell.openSetupRegionSuggestion(request)
        shell.closeSetupPages()
        assertEquals(listOf(UmshKey.Shell, UmshKey.DeviceSetup), shell.appStack.toList())

        // The flow gone: what waited for its form is an orphan.
        shell.appStack.removeAt(shell.appStack.lastIndex)
        assertTrue(shell.holdsOrphanedResults)
        shell.closeOrphanedResults()
        assertEquals(null, shell.result(SETUP_FORM_ORIGIN))
    }

    /**
     * Add administrators from Peer nodes: the picker opens above the shell
     * once, and what it chose waits for that page alone, which takes it
     * once, naming the list it is for.
     */
    @Test
    fun chosenNodesGoBackToThePageThatOpenedThePicker() {
        val target = ManageTarget.Peer("tallac")
        val page = UmshKey.ManageCategory(target, UlcpManageCategory.PEER_NODES, Destination.Peers)
        stack(Destination.Peers).add(page)
        val request = NodePickerRequest(chosen = setOf("pat"), excluded = setOf("tallac"), limit = 8)
        shell.openNodePicker(page.resultOrigin, NodePickerUse.DeviceAdministrators, request)
        shell.openNodePicker(page.resultOrigin, NodePickerUse.DeviceAdministrators, request)
        val picker = UmshKey.NodePicker(page.resultOrigin, NodePickerUse.DeviceAdministrators, listOf("pat"), listOf("tallac"), 8)
        assertEquals(listOf(UmshKey.Shell, picker), shell.appStack.toList())
        assertFalse(shell.holdsOrphanedResults)

        // A code scanned for its search comes back to it, not to the page.
        shell.openScanner(ScanTarget.NodePickerField, Destination.Peers)
        shell.deliverScan(UmshKey.Scanner(ScanTarget.NodePickerField, Destination.Peers), "umsh:n:x")
        assertEquals(picker, shell.appStack.last())
        assertEquals(null, shell.result(page.resultOrigin))
        assertEquals("umsh:n:x", shell.takeScan(ScanTarget.NodePickerField, Destination.Peers))

        shell.deliverNodes(picker, listOf("alex", "bea"))
        assertEquals(listOf(UmshKey.Shell), shell.appStack.toList())
        assertFalse(shell.holdsOrphanedResults)
        val nodes = PendingResult.Nodes(page.resultOrigin, NodePickerUse.DeviceAdministrators, listOf("alex", "bea"))
        assertEquals(nodes, shell.takeResult(page.resultOrigin))
        assertEquals(null, shell.takeResult(page.resultOrigin))
    }

    /** A node picker goes with the page that opened it, and with the device the setup flow let go. */
    @Test
    fun aNodePickerGoesWithWhatOpenedIt() {
        val target = ManageTarget.Radio("link-1")
        val page = UmshKey.ManageCategory(target, UlcpManageCategory.PEER_NODES, Destination.Settings)
        stack(Destination.Settings).addAll(listOf(UmshKey.RadioDetail, page))
        shell.openNodePicker(page.resultOrigin, NodePickerUse.DevicePeers, NodePickerRequest())
        shell.closeRadioManagementNotFor("link-2")
        assertTrue(shell.holdsOrphanedResults)
        shell.closeOrphanedResults()
        assertEquals(listOf(UmshKey.Shell), shell.appStack.toList())

        shell.openDeviceSetup()
        shell.openNodePicker(SETUP_FORM_ORIGIN, NodePickerUse.DeviceAdministrators, NodePickerRequest())
        assertFalse(shell.holdsOrphanedResults)
        shell.closeSetupPages()
        assertEquals(listOf(UmshKey.Shell, UmshKey.DeviceSetup), shell.appStack.toList())
    }

    @Test
    fun theNodePickerKeyRoundTrips() {
        val json = kotlinx.serialization.json.Json
        val key: UmshKey = UmshKey.NodePicker("manage/Peers/peer:x/PEER_NODES", NodePickerUse.DevicePeers, listOf("a", "b"), listOf("c"), 8)
        assertEquals(key, json.decodeFromString(UmshKey.serializer(), json.encodeToString(UmshKey.serializer(), key)))
    }
}
