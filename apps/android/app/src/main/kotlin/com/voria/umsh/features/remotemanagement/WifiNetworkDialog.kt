package com.voria.umsh.features.remotemanagement

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.error
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import com.voria.umsh.R
import com.voria.umsh.app.AppRuntime
import com.voria.umsh.app.Tags
import com.voria.umsh.app.runtimeViewModel
import com.voria.umsh.core.MobileWifiEntryCheckRecord
import com.voria.umsh.core.MobileWifiOutcome
import com.voria.umsh.core.MobileWifiRefusal
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.core.UlcpWifiNetworkRecord
import com.voria.umsh.core.wifiEditPlan
import com.voria.umsh.core.wifiEntryCheck
import com.voria.umsh.core.wifiJoinPlan
import com.voria.umsh.designsystem.DialogAction
import com.voria.umsh.designsystem.FullScreenDialogScaffold
import com.voria.umsh.designsystem.StatusStrip
import com.voria.umsh.designsystem.StripState
import com.voria.umsh.designsystem.reasonText
import com.voria.umsh.features.remotemanagement.fields.MenuRow
import com.voria.umsh.services.mobilecore.ReasonText
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import com.voria.umsh.designsystem.ReflowingRow
import com.voria.umsh.designsystem.RowTrailing

/** What a Wi-Fi network dialog does, read off its key. */
enum class WifiDialogKind {
    /** A network a scan heard by name (`manage-connectivity.svg` 3). */
    Join,

    /** A network the operator names: Add hidden network, or a nameless one a scan heard. */
    Add,

    /** A stored network: Join's layout with Save, "Unchanged" and the two switches (board 3's note). */
    Edit,
}

/**
 * Join network, Add network and Edit network: a full-screen dialog over
 * the shell with a lease of its own on the device. The one place a Wi-Fi
 * password exists: it is typed here, held by this dialog's ViewModel
 * (never in saved state, so process death drops it), sent once, and gone
 * when the dialog closes. The device never sends one back.
 */
@Composable
fun WifiNetworkDialog(target: ManageTarget, ssid: ByteArray, kind: WifiDialogKind, offered: Int?, onClose: () -> Unit) {
    val viewModel = runtimeViewModel { WifiNetworkViewModel(it, target, readsStored = kind == WifiDialogKind.Edit) }
    val view by viewModel.view.collectAsStateWithLifecycle()
    val steppedDown by viewModel.steppedDown.collectAsStateWithLifecycle()
    val credential by viewModel.credential.collectAsStateWithLifecycle()
    val working by viewModel.working.collectAsStateWithLifecycle()
    val refusal by viewModel.refusal.collectAsStateWithLifecycle()
    val done by viewModel.done.collectAsStateWithLifecycle()
    LaunchedEffect(done) { if (done) onClose() }

    // The stored network an edit is about, as the device last reported it.
    val stored: UlcpWifiNetworkRecord? = if (kind == WifiDialogKind.Edit) {
        view?.readings?.get(UlcpManageCategory.WIFI)?.properties?.wifiNetworks?.firstOrNull { it.ssid.contentEquals(ssid) }
    } else {
        null
    }
    val plan = when (kind) {
        WifiDialogKind.Edit -> stored?.let { wifiEditPlan(it) }
        else -> wifiJoinPlan(offered?.toUShort())
    }
    var name by rememberSaveable { mutableStateOf("") }
    var security by rememberSaveable { mutableStateOf<Int?>(null) }
    var hidden by rememberSaveable { mutableStateOf<Boolean?>(null) }
    var autoJoin by rememberSaveable { mutableStateOf<Boolean?>(null) }
    val chosen = WifiSecurityChoice.chosen(steppedDown, security, stored?.security?.toInt(), plan?.initial?.toInt())
    val isHidden = hidden ?: stored?.hidden ?: (kind == WifiDialogKind.Add)
    val joinsAutomatically = autoJoin ?: stored?.autoJoin ?: true
    val sent = if (kind == WifiDialogKind.Add) name.toByteArray(Charsets.UTF_8) else ssid
    val check: MobileWifiEntryCheckRecord = wifiEntryCheck(
        sent,
        chosen.toUByte(),
        isHidden,
        joinsAutomatically,
        credential.toByteArray(Charsets.UTF_8),
        stored,
    )
    val canSend = check.problem == null && (kind != WifiDialogKind.Edit || (stored != null && check.changed))
    val submit = {
        if (canSend) {
            when (kind) {
                WifiDialogKind.Edit -> viewModel.update(ssid, chosen, isHidden, joinsAutomatically)
                else -> viewModel.join(sent, chosen, isHidden, offered)
            }
        }
    }

    FullScreenDialogScaffold(
        title = stringResource(
            when (kind) {
                WifiDialogKind.Join -> R.string.manage_wifi_join_title
                WifiDialogKind.Add -> R.string.manage_wifi_add_title
                WifiDialogKind.Edit -> R.string.manage_wifi_edit_title
            },
        ),
        navigationIcon = R.drawable.ic_close,
        navigationDescription = stringResource(R.string.action_close),
        onNavigate = onClose,
        action = DialogAction(
            label = stringResource(if (kind == WifiDialogKind.Edit) R.string.action_save else R.string.manage_wifi_join),
            enabled = view != null && canSend,
            tag = Tags.MANAGE_WIFI_SUBMIT,
            busy = working,
            busyDescription = stringResource(R.string.manage_waiting),
            onClick = submit,
        ),
        modifier = Modifier.testTag(Tags.MANAGE_WIFI_DIALOG),
    ) { padding ->
        Box(Modifier.padding(padding).fillMaxWidth(), contentAlignment = Alignment.TopCenter) {
            Column(Modifier.widthIn(max = 600.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(bottom = 24.dp)) {
                // The device's own state, as the page under the dialog shows it.
                val shown = view
                val strip = when {
                    shown == null -> null
                    shown.busy -> StripState.Waiting
                    else -> shown.problem?.let { StripState.Problem(reasonText(ManagementText.problem(it))) }
                }
                StatusStrip(strip, onCancel = viewModel::cancel, onDismiss = viewModel::dismissProblem)

                if (kind == WifiDialogKind.Add) {
                    TextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text(stringResource(R.string.manage_wifi_network_name)) },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false),
                        colors = dialogFieldColors(),
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp).testTag(Tags.MANAGE_WIFI_NAME),
                    )
                } else {
                    ReadingRow(stringResource(R.string.manage_wifi_network), ssidText(ssid), tag = Tags.MANAGE_WIFI_NETWORK_NAME)
                }
                val choices = plan?.choices?.map { it.toInt() and 0xFF }.orEmpty()
                MenuRow(
                    title = stringResource(R.string.manage_wifi_minimum_security),
                    current = reasonText(ConnectivityText.security(chosen)),
                    choices = choices.map { reasonTextOf(ConnectivityText.security(it)) to (it == chosen) },
                    problem = null,
                    subtitle = null,
                    tag = Tags.MANAGE_WIFI_SECURITY,
                ) { index ->
                    security = choices[index]
                    viewModel.securityPicked()
                }
                if (check.takesCredential) {
                    val entryProblem = check.problem?.takeIf(ConnectivityText::showsWhileTyping)?.let(ConnectivityText::entryProblem)
                    val problemText = (refusal ?: entryProblem)?.let { reasonText(it) }
                    TextField(
                        value = credential,
                        onValueChange = viewModel::setCredential,
                        label = { Text(stringResource(R.string.manage_wifi_password)) },
                        placeholder = {
                            Text(stringResource(if (check.keepsCredential) R.string.manage_wifi_password_unchanged else R.string.manage_wifi_password_required))
                        },
                        singleLine = true,
                        isError = problemText != null,
                        supportingText = { Text(problemText ?: stringResource(R.string.manage_wifi_password_kept)) },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
                        colors = dialogFieldColors(),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 4.dp)
                            .semantics { problemText?.let { error(it) } }
                            .testTag(Tags.MANAGE_WIFI_PASSWORD),
                    )
                } else {
                    val problemText = (refusal ?: check.problem?.takeIf(ConnectivityText::showsWhileTyping)?.let(ConnectivityText::entryProblem))
                        ?.let { reasonText(it) }
                    problemText?.let {
                        Text(
                            it,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.error,
                            modifier = Modifier
                                .padding(horizontal = 16.dp, vertical = 8.dp)
                                .semantics { liveRegion = LiveRegionMode.Polite }
                                .testTag(Tags.MANAGE_WIFI_PROBLEM),
                        )
                    }
                }
                if (kind == WifiDialogKind.Edit) {
                    DialogSwitch(stringResource(R.string.manage_wifi_auto_join), joinsAutomatically, Tags.MANAGE_WIFI_AUTO_JOIN) { autoJoin = it }
                    DialogSwitch(stringResource(R.string.manage_wifi_hidden_network_switch), isHidden, Tags.MANAGE_WIFI_HIDDEN) { hidden = it }
                }
            }
        }
    }
}

@Composable
private fun reasonTextOf(text: ReasonText): String = reasonText(text)

@Composable
private fun DialogSwitch(title: String, on: Boolean, tag: String, onChange: (Boolean) -> Unit) {
    ReflowingRow(
        headlineContent = { Text(title) },
        trailing = RowTrailing.Control,
        trailingContent = { Switch(checked = on, onCheckedChange = null) },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
        modifier = Modifier.toggleable(value = on, role = Role.Switch, onValueChange = onChange).testTag(tag),
    )
}

@Composable
private fun dialogFieldColors() = TextFieldDefaults.colors(
    focusedContainerColor = Color.Transparent,
    unfocusedContainerColor = Color.Transparent,
    disabledContainerColor = Color.Transparent,
    errorContainerColor = Color.Transparent,
)

/** Which security mode the dialog's picker shows. */
internal object WifiSecurityChoice {
    /** WPA2-Personal: the mode a network with nothing else to go on starts at. */
    private const val WPA2 = 2

    /**
     * The weaker mode a [MobileWifiRefusal.SecurityUnsupported] steps the
     * picker down to, or null. The core names it from the same join plan
     * the picker offers, so it is always one of the picker's choices.
     */
    fun stepDown(refusal: MobileWifiRefusal): Int? =
        (refusal as? MobileWifiRefusal.SecurityUnsupported)?.weaker?.let { it.toInt() and 0xFF }

    /**
     * The mode shown and sent: a step-down until the operator picks again,
     * then their pick, then the stored network's mode, then the plan's.
     */
    fun chosen(steppedDown: Int?, picked: Int?, stored: Int?, initial: Int?): Int = steppedDown ?: picked ?: stored ?: initial ?: WPA2
}

/**
 * A Wi-Fi network dialog's own lease on the device, the password it holds
 * while open, and what the last send came back as. A refusal stays in the
 * dialog with what was typed; a send that went through closes it ([done]).
 */
class WifiNetworkViewModel(
    runtime: AppRuntime,
    target: ManageTarget,
    readsStored: Boolean,
) : ManagedPageViewModel(runtime, target) {
    private val _credential = MutableStateFlow("")

    /** The password being typed. Only here, never in saved state or a log. */
    val credential: StateFlow<String> = _credential.asStateFlow()

    private val _working = MutableStateFlow(false)
    val working: StateFlow<Boolean> = _working.asStateFlow()

    private val _refusal = MutableStateFlow<ReasonText?>(null)

    /** Why the device refused the last send, in the dialog's words; null before one. */
    val refusal: StateFlow<ReasonText?> = _refusal.asStateFlow()

    private val _done = MutableStateFlow(false)

    /** The device took the network: the dialog closes. */
    val done: StateFlow<Boolean> = _done.asStateFlow()

    private val _steppedDown = MutableStateFlow<Int?>(null)

    /**
     * The weaker mode the last join's refusal offered, which the picker
     * shows until the operator picks again. Here rather than in the
     * dialog's composition, so a configuration change while the join is
     * outstanding still steps the picker.
     */
    val steppedDown: StateFlow<Int?> = _steppedDown.asStateFlow()

    init {
        // Edit finds its network in the device's Wi-Fi reading. The page
        // under the dialog reads it, but a dialog restored on its own
        // (after process death, on an engine the core made anew) has no
        // page under it, so it reads the card and the category itself.
        if (readsStored) {
            whenOpen { lease ->
                viewModelScope.launch {
                    if (lease.view.value.card == null) lease.loadCard().await()
                    if (lease.view.value.readings[UlcpManageCategory.WIFI] == null) lease.loadCategory(UlcpManageCategory.WIFI)
                }
            }
        }
    }

    /** The operator chose a mode: their choice now stands over a step-down. */
    fun securityPicked() {
        _steppedDown.value = null
    }

    fun setCredential(text: String) {
        _credential.value = text
        _refusal.value = null
    }

    /**
     * Send a network and join it. A device that cannot use the chosen mode
     * on a network offering a weaker one is not a failure to report but a
     * step down to offer: the weaker mode becomes [steppedDown], keeping
     * the operator in the dialog with what they typed and the choice theirs.
     */
    fun join(ssid: ByteArray, security: Int, hidden: Boolean, offered: Int?) {
        val lease = lease ?: return
        if (_working.value) return
        send(lease.joinNetwork(ssid, security, hidden, _credential.value.toByteArray(Charsets.UTF_8), offered)) { refusal ->
            WifiSecurityChoice.stepDown(refusal)?.let { _steppedDown.value = it }
            ConnectivityText.joinRefusal(refusal)
        }
    }

    /** Send an edit; an empty password under the stored mode keeps the stored one. */
    fun update(ssid: ByteArray, security: Int, hidden: Boolean, autoJoin: Boolean) {
        val lease = lease ?: return
        if (_working.value) return
        send(lease.updateNetwork(ssid, security, hidden, autoJoin, _credential.value.toByteArray(Charsets.UTF_8)), ConnectivityText::updateRefusal)
    }

    private fun send(sending: kotlinx.coroutines.Deferred<MobileWifiOutcome>, words: (MobileWifiRefusal) -> ReasonText) {
        _working.value = true
        _refusal.value = null
        viewModelScope.launch {
            val outcome = try {
                sending.await()
            } finally {
                _working.value = false
            }
            when (outcome) {
                MobileWifiOutcome.Done -> {
                    _credential.value = ""
                    _done.value = true
                }
                is MobileWifiOutcome.Refused -> _refusal.value = words(outcome.refusal)
                // The strip says what failed; the dialog keeps what was typed.
                MobileWifiOutcome.Cancelled, MobileWifiOutcome.Skipped, is MobileWifiOutcome.Failed -> Unit
            }
        }
    }

    override fun onCleared() {
        _credential.value = ""
        super.onCleared()
    }
}
