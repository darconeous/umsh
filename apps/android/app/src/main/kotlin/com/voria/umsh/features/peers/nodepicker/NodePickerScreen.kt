package com.voria.umsh.features.peers.nodepicker

import androidx.activity.compose.BackHandler
import androidx.annotation.StringRes
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.interaction.collectIsDraggedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.isImeVisible
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChip
import androidx.compose.material3.InputChipDefaults
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTag
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import java.time.Instant
import com.voria.umsh.R
import com.voria.umsh.app.LocalAppCoreHost
import com.voria.umsh.app.LocalAppRuntime
import com.voria.umsh.app.Tags
import com.voria.umsh.app.runtimeViewModel
import com.voria.umsh.designsystem.AppPageForm
import com.voria.umsh.designsystem.FullScreenDialogScaffold
import com.voria.umsh.designsystem.LocalAppPageForm
import com.voria.umsh.designsystem.PageColumnWidth
import com.voria.umsh.designsystem.PeerAvatar
import com.voria.umsh.designsystem.ReflowingRow
import com.voria.umsh.designsystem.RowTrailing
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.dimmed
import com.voria.umsh.designsystem.isolated
import com.voria.umsh.designsystem.reflowLines
import com.voria.umsh.designsystem.rememberListEnvironment
import com.voria.umsh.designsystem.userIsolated
import com.voria.umsh.features.peers.ArrangementChips
import com.voria.umsh.features.scanner.ScanAction
import com.voria.umsh.features.scanner.ScannedCode
import com.voria.umsh.models.DisplayNames
import com.voria.umsh.models.PeerSummary
import com.voria.umsh.models.isUnknown

/**
 * Choose nodes to add to some list (`node-picker.svg` 2–6): any list that
 * is made of nodes. The caller says what the page is called and what the
 * list already holds ([request]), and takes the addresses chosen, in the
 * order they were chosen ([onAdd]); the page knows nothing else about it.
 *
 * The saved nodes, through the Peers list's own sort and filter chips; a
 * search reaches every node heard, and takes one this phone has never
 * heard of by its address, or by its code ([onScan], handed back as
 * [scanned]). The nodes chosen wait in a bar at the bottom, where the list
 * does not move under a finger. Back clears a search, then closes.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun NodePickerScreen(
    title: String,
    request: NodePickerRequest,
    onClose: () -> Unit,
    onAdd: (addresses: List<String>) -> Unit,
    onScan: () -> Unit,
    scanned: ScannedCode? = null,
) {
    val environment = rememberListEnvironment()
    val preferences = LocalAppCoreHost.current.preferences
    // The nodes chosen outlive the process, as the page itself does.
    var kept by rememberSaveable(stateSaver = NodePickerChoice.StateSaver) { mutableStateOf(null) }
    val viewModel = runtimeViewModel {
        NodePickerViewModel(it.appState, request, environment, preferences.nodePickerSort, preferences::setNodePickerSort, kept)
    }
    val choice by viewModel.choice.collectAsStateWithLifecycle()
    LaunchedEffect(choice) { choice?.let { kept = it } }
    LaunchedEffect(environment) { viewModel.setEnvironment(environment) }
    val listing by viewModel.listing.collectAsStateWithLifecycle()
    val query by viewModel.query.collectAsStateWithLifecycle()
    val filter by viewModel.filter.collectAsStateWithLifecycle()
    val sort by viewModel.sort.collectAsStateWithLifecycle()
    val picks by viewModel.picks.collectAsStateWithLifecycle()
    val now by LocalAppRuntime.current.now.collectAsStateWithLifecycle()
    val names = environment.names
    val code by rememberUpdatedState(scanned)
    LaunchedEffect(scanned?.text) {
        code?.let {
            it.onTaken()
            viewModel.setQuery(it.text)
        }
    }
    BackHandler(enabled = query.isNotEmpty()) { viewModel.setQuery("") }

    val limit = request.limit
    FullScreenDialogScaffold(
        title = title,
        navigationIcon = R.drawable.ic_close,
        navigationDescription = stringResource(R.string.action_close),
        onNavigate = onClose,
        action = null,
        modifier = Modifier.testTag(Tags.NODE_PICKER),
        subtitle = limit?.let { stringResource(R.string.node_count_of_limit, request.chosen.size + picks.size, it) },
        subtitleTag = Tags.NODE_PICKER_COUNT,
        // The bar at the bottom spans the dialog; the list keeps the column.
        fullWidth = true,
    ) { padding ->
        val direction = LocalLayoutDirection.current
        val sides = PaddingValues(start = padding.calculateStartPadding(direction), end = padding.calculateEndPadding(direction))
        val bottom = padding.calculateBottomPadding()
        BoxWithConstraints(Modifier.fillMaxSize().padding(top = padding.calculateTopPadding())) {
            // On a phone on its side the keyboard leaves room for little else:
            // the search and its results have it until the keyboard goes.
            val tight = WindowInsets.isImeVisible && maxHeight - bottom < TIGHT_HEIGHT
            Column(Modifier.fillMaxSize(), horizontalAlignment = Alignment.CenterHorizontally) {
                Column(Modifier.weight(1f).padding(sides).widthIn(max = PageColumnWidth).fillMaxWidth()) {
                    SearchField(query, viewModel::setQuery, onScan)
                    if (!tight) ArrangementChips(sort, NodePickerArrangement.SORTS, filter, onSort = viewModel::setSort, onFilter = viewModel::toggleFilter)
                    when (val shown = listing) {
                        null -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
                        else -> {
                            val full = viewModel.isFull(picks.size)
                            val picked = picks.mapTo(HashSet()) { it.address }
                            NodeList(
                                shown,
                                // The bar, when there is one, stands between the list and the window's edge.
                                PaddingValues(bottom = if (picks.isEmpty() || tight) bottom + 8.dp else 8.dp),
                                onShowAll = viewModel::clearFilter,
                            ) { peer ->
                                NodeChoice(
                                    peer = peer,
                                    names = names,
                                    now = now,
                                    added = peer.address in request.chosen,
                                    picked = peer.address in picked,
                                    hasRoom = !full,
                                    onToggle = { viewModel.toggle(peer) },
                                )
                            }
                        }
                    }
                }
                if (!tight) PicksBar(picks, names, sides, bottom, onRemove = viewModel::remove, onAdd = { onAdd(picks.map { it.address }) })
            }
        }
    }
}

/** [color] over the page; in the dialog surface, whose own color is as raised, the one above it. */
@Composable
private fun raised(color: Color): Color =
    if (LocalAppPageForm.current == AppPageForm.Surface) MaterialTheme.colorScheme.surfaceContainerHighest else color

/** A filled pill, as the app's other full-screen dialogs draw their filter, with Scan inside it. */
@Composable
private fun SearchField(query: String, onQueryChange: (String) -> Unit, onScan: () -> Unit) {
    val focus = LocalFocusManager.current
    val fill = raised(MaterialTheme.colorScheme.surfaceContainerHigh)
    TextField(
        value = query,
        onValueChange = onQueryChange,
        placeholder = { Text(stringResource(R.string.search_placeholder), maxLines = 1, overflow = TextOverflow.Ellipsis) },
        singleLine = true,
        leadingIcon = { Icon(painterResource(R.drawable.ic_search), contentDescription = null) },
        trailingIcon = {
            Row(Modifier.padding(end = 4.dp)) {
                if (query.isNotEmpty()) {
                    IconButton(onClick = { onQueryChange("") }, modifier = Modifier.testTag(Tags.NODE_PICKER_CLEAR)) {
                        Icon(painterResource(R.drawable.ic_close), contentDescription = stringResource(R.string.action_clear_search))
                    }
                }
                ScanAction(onScan, Modifier.testTag(Tags.NODE_PICKER_SCAN))
            }
        },
        // An address may be typed here: never corrected or capitalized.
        keyboardOptions = KeyboardOptions(
            capitalization = KeyboardCapitalization.None,
            autoCorrectEnabled = false,
            imeAction = ImeAction.Search,
        ),
        keyboardActions = KeyboardActions(onSearch = { focus.clearFocus() }),
        shape = CircleShape,
        colors = TextFieldDefaults.colors(
            focusedContainerColor = fill,
            unfocusedContainerColor = fill,
            focusedIndicatorColor = Color.Transparent,
            unfocusedIndicatorColor = Color.Transparent,
        ),
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp).testTag(Tags.NODE_PICKER_SEARCH),
    )
}

/** The sections, each node drawn by [row]; or why there are none. A new search, filter or order starts at the top. */
@Composable
private fun NodeList(
    listing: NodePickerListing,
    contentPadding: PaddingValues,
    onShowAll: () -> Unit,
    row: @Composable (PeerSummary) -> Unit,
) {
    val list = rememberLazyListState()
    val focus = LocalFocusManager.current
    // Reading the results puts the keyboard away.
    val dragged by list.interactionSource.collectIsDraggedAsState()
    LaunchedEffect(dragged) { if (dragged) focus.clearFocus() }
    val arrangement = listing.arrangement.toString()
    // Saved, so a recreated activity keeps its place in the list it had.
    var arranged by rememberSaveable { mutableStateOf(arrangement) }
    LaunchedEffect(arrangement) {
        if (arranged != arrangement) {
            arranged = arrangement
            list.scrollToItem(0)
        }
    }
    LazyColumn(Modifier.fillMaxSize().testTag(Tags.NODE_PICKER_LIST), state = list, contentPadding = contentPadding) {
        val section = { tag: String, title: Int, peers: List<PeerSummary> ->
            if (peers.isNotEmpty()) {
                item(key = tag) { SectionHeader(stringResource(title), Modifier.testTag(tag)) }
                items(peers, key = { "$tag/${it.address}" }) { row(it) }
            }
        }
        section(Tags.NODE_PICKER_FAVORITES, R.string.peers_section_favorites, listing.favorites)
        section(Tags.NODE_PICKER_SAVED, R.string.peers_section_saved, listing.saved)
        section(Tags.NODE_PICKER_DISCOVERED, R.string.search_section_discovered, listing.discovered)
        section(Tags.NODE_PICKER_NEW, R.string.node_picker_section_new, listOfNotNull(listing.unrecorded))
        if (listing.isEmpty) {
            item(key = "empty") {
                val why = when {
                    listing.hiddenByFilter -> R.string.node_picker_filtered
                    listing.arrangement.isSearching -> R.string.peers_search_nothing
                    else -> R.string.peers_none_saved
                }
                EmptyListing(why, onShowAll.takeIf { listing.hiddenByFilter })
            }
        }
    }
}

@Composable
private fun EmptyListing(@StringRes why: Int, onShowAll: (() -> Unit)?) {
    Column(Modifier.fillMaxWidth().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Text(
            stringResource(why),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }.testTag(Tags.NODE_PICKER_EMPTY),
        )
        onShowAll?.let {
            TextButton(onClick = it, modifier = Modifier.testTag(Tags.NODE_PICKER_SHOW_ALL)) { Text(stringResource(R.string.node_picker_show_all)) }
        }
    }
}

/**
 * One node to choose: the whole row is its checkbox. One the list already
 * holds stays checked and says so; with no room left, the rest go gray.
 */
@Composable
private fun NodeChoice(
    peer: PeerSummary,
    names: DisplayNames,
    now: Instant,
    added: Boolean,
    picked: Boolean,
    hasRoom: Boolean,
    onToggle: () -> Unit,
) {
    val detail = if (added) stringResource(R.string.node_picker_added) else nodeDetail(peer, now)
    val enabled = !added && (picked || hasRoom)
    val dim = if (enabled) Modifier else Modifier.dimmed()
    ReflowingRow(
        headlineContent = { Text(nodeTitle(peer, names), dim, maxLines = reflowLines(1), overflow = TextOverflow.Ellipsis) },
        supportingContent = detail?.let { { Text(it, dim) } },
        // The avatar is read out where the text leaves something out: a nameless
        // node's hint, and a favorite's star (the row's state is its checkbox).
        leadingContent = { PeerAvatar(peer, dim, favorite = peer.isFavorite, describe = peer.isUnknown || peer.isFavorite) },
        trailing = RowTrailing.Beside,
        trailingContent = { Checkbox(checked = added || picked, onCheckedChange = null, enabled = enabled) },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier
            .toggleable(value = added || picked, enabled = enabled, role = Role.Checkbox, onValueChange = { onToggle() })
            .testTag(Tags.nodePickerRow(peer.address)),
    )
}

/**
 * The nodes chosen, each a chip that lets it go, and Add. It rises from
 * the bottom with the first one, over the window's edge, so the list never
 * moves under a finger.
 */
@Composable
private fun PicksBar(
    picks: List<PeerSummary>,
    names: DisplayNames,
    sides: PaddingValues,
    bottom: Dp,
    onRemove: (PeerSummary) -> Unit,
    onAdd: () -> Unit,
) {
    // Leaving, it keeps what it last held.
    var held by remember { mutableStateOf(picks) }
    if (picks.isNotEmpty() && held != picks) held = picks
    AnimatedVisibility(
        visible = picks.isNotEmpty(),
        enter = expandVertically(expandFrom = Alignment.Top) + fadeIn(),
        exit = shrinkVertically(shrinkTowards = Alignment.Top) + fadeOut(),
    ) {
        Surface(color = raised(MaterialTheme.colorScheme.surfaceContainer), modifier = Modifier.fillMaxWidth().testTag(Tags.NODE_PICKER_BAR)) {
            Box(Modifier.padding(sides).padding(bottom = bottom), contentAlignment = Alignment.Center) {
                Row(
                    Modifier.widthIn(max = PageColumnWidth).fillMaxWidth().padding(end = 16.dp, top = 8.dp, bottom = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    val chips = rememberLazyListState()
                    var count by rememberSaveable { mutableIntStateOf(held.size) }
                    LaunchedEffect(held.size) {
                        // The one just chosen is the one to see.
                        if (held.size > count) chips.animateScrollToItem(held.lastIndex)
                        count = held.size
                    }
                    LazyRow(
                        Modifier.weight(1f),
                        state = chips,
                        contentPadding = PaddingValues(start = 16.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        items(held, key = { it.address }) { peer -> PickChip(peer, names, Modifier.animateItem()) { onRemove(peer) } }
                    }
                    Button(onClick = onAdd, enabled = picks.isNotEmpty(), modifier = Modifier.testTag(Tags.NODE_PICKER_ADD)) {
                        Text(stringResource(R.string.node_picker_add, held.size))
                    }
                }
            }
        }
    }
}

@Composable
private fun PickChip(peer: PeerSummary, names: DisplayNames, modifier: Modifier, onRemove: () -> Unit) {
    val title = nodeTitle(peer, names)
    // A nameless node is told apart by its hint.
    val remove = stringResource(R.string.node_picker_remove, if (peer.isUnknown) isolated(peer.hint.text) else userIsolated(title))
    InputChip(
        selected = true,
        onClick = onRemove,
        label = { Text(title, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.widthIn(max = CHIP_LABEL_WIDTH)) },
        // Not the avatar slot, which cuts every shape to a circle.
        leadingIcon = { PeerAvatar(peer, size = InputChipDefaults.AvatarSize, describe = false) },
        trailingIcon = { Icon(painterResource(R.drawable.ic_close), contentDescription = null, modifier = Modifier.size(InputChipDefaults.IconSize)) },
        modifier = modifier.clearAndSetSemantics {
            contentDescription = remove
            role = Role.Button
            testTag = Tags.nodePickerChip(peer.address)
            onClick { onRemove(); true }
        },
    )
}

private val CHIP_LABEL_WIDTH = 160.dp

/** Room for the search, the chips, the bar of picks and a row or two between them. */
private val TIGHT_HEIGHT = 300.dp
