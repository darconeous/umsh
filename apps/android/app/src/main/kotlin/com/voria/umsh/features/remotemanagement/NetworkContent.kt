package com.voria.umsh.features.remotemanagement

import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobileChoiceField
import com.voria.umsh.core.MobileFieldProblem
import com.voria.umsh.core.MobileManagementDraft
import com.voria.umsh.core.MobileNetworkDraft
import com.voria.umsh.core.MobileOptionalIntegerField
import com.voria.umsh.core.MobileTextField
import com.voria.umsh.core.UlcpManageCategory
import com.voria.umsh.designsystem.FieldUnit
import com.voria.umsh.designsystem.SectionHeader
import com.voria.umsh.designsystem.isolated
import com.voria.umsh.designsystem.rememberListJoin
import com.voria.umsh.designsystem.reasonText
import com.voria.umsh.features.remotemanagement.fields.NotReadRow
import com.voria.umsh.features.remotemanagement.fields.OptionalIntegerRow
import com.voria.umsh.features.remotemanagement.fields.ProblemLine
import com.voria.umsh.features.remotemanagement.fields.RowProblems
import com.voria.umsh.features.remotemanagement.fields.TextRow
import com.voria.umsh.services.mobilecore.ReasonText

/**
 * Network (`manage-connectivity.svg` 4; iOS `RemoteNetworkScreen`): what
 * each IP family holds, how it gets its address, and the resolvers; and,
 * on a device whose medium is the local network's multicast group, the
 * group. A family the device does not have is never asked for, so its
 * absence is the device not having it. How to get an address is a
 * segmented button; Static adds Address, Prefix length and Router. Over
 * the mesh, a move onto a static address asks on Apply.
 */
@Composable
internal fun ColumnScope.NetworkContent(page: CategoryPage, onEdit: ((MobileManagementDraft) -> MobileManagementDraft) -> Unit) {
    val draft = (page.draft as? MobileManagementDraft.Network)?.draft
    val problems = RowProblems(page.view.writeRefusals[UlcpManageCategory.NETWORK].orEmpty(), page.review)
    val reasons = page.review?.problems.orEmpty()
    val properties = page.reading?.properties
    val ids = PropertyIds.all
    val asked = page.reading?.record?.propertyIds.orEmpty()
    val hasV4 = ids.ipv4State in asked
    val hasV6 = ids.ipv6State in asked
    val hasLocal = ids.lanBearerGroup in page.view.properties(UlcpManageCategory.NETWORK)
    val edit: ((MobileNetworkDraft) -> MobileNetworkDraft) -> Unit = { change ->
        onEdit { current -> (current as? MobileManagementDraft.Network)?.let { MobileManagementDraft.Network(change(it.draft)) } ?: current }
    }
    var freshnessShown = false

    if (draft == null) {
        EmptyReading()
        Freshness(page)
        return
    }

    if (hasLocal) {
        SectionHeader(stringResource(R.string.manage_network_section_local))
        ReadingRow(stringResource(R.string.manage_network_status), stringResource(ConnectivityText.lanState(properties?.lanBearerState?.toInt())))
        TextRow(
            title = stringResource(R.string.manage_network_group),
            field = draft.group,
            problem = problems[draft.group.propertyId],
            placeholder = stringResource(R.string.manage_network_default),
            machine = true,
            tag = Tags.MANAGE_NETWORK_GROUP,
        ) { text -> edit { it.copy(group = it.group.copy(text = text)) } }
        if (!hasV4) {
            Freshness(page)
            freshnessShown = true
        }
    }

    if (hasV4) {
        SectionHeader(stringResource(R.string.manage_network_ipv4))
        ReadingRow(stringResource(R.string.manage_network_status), stringResource(ConnectivityText.ipState(properties?.ipv4State?.toInt())), tag = Tags.MANAGE_V4_STATUS)
        if (properties?.ipv4State?.toInt() == ConnectivityText.IP_STATE_CONFLICT) {
            ProblemLine(stringResource(R.string.manage_network_conflict), Tags.MANAGE_V4_CONFLICT)
        }
        properties?.ipv4Address?.takeIf { it.address.isNotEmpty() }?.let { held ->
            ReadingRow(stringResource(R.string.manage_network_address), isolated("${ValueFormats.ipText(held.address)}/${held.prefix}"), machine = true)
            ReadingRow(
                stringResource(R.string.manage_network_router),
                if (ValueFormats.isUnspecified(held.gateway)) stringResource(R.string.manage_network_none) else isolated(ValueFormats.ipText(held.gateway)),
                machine = !ValueFormats.isUnspecified(held.gateway),
            )
        }
        if (!freshnessShown) {
            Freshness(page)
            freshnessShown = true
        }
        Configuration(
            family = Family.V4,
            method = draft.v4Method,
            address = draft.v4Address,
            prefix = draft.v4Prefix,
            gateway = draft.v4Gateway,
            general = problems[draft.v4Method.propertyId],
            reasons = reasons.filter { it.propertyId == draft.v4Method.propertyId }.map { it.problem },
            onMethod = { code -> edit { it.copy(v4Method = it.v4Method.copy(value = code)) } },
            onAddress = { text -> edit { it.copy(v4Address = it.v4Address.copy(text = text)) } },
            onPrefix = { value -> edit { it.copy(v4Prefix = it.v4Prefix.copy(value = value)) } },
            onGateway = { text -> edit { it.copy(v4Gateway = it.v4Gateway.copy(text = text)) } },
        )
    }

    if (hasV6) {
        SectionHeader(stringResource(R.string.manage_network_ipv6))
        ReadingRow(stringResource(R.string.manage_network_status), stringResource(ConnectivityText.ipState(properties?.ipv6State?.toInt())), tag = Tags.MANAGE_V6_STATUS)
        properties?.ipv6Addresses.orEmpty().forEach { item ->
            if (item.kind.toInt() == IPV6_ROUTER) {
                ReadingRow(stringResource(R.string.manage_network_router), isolated(ValueFormats.ipText(item.address)), machine = true)
            } else {
                ReadingRow(stringResource(R.string.manage_network_address), isolated("${ValueFormats.ipText(item.address)}/${item.prefix}"), machine = true)
            }
        }
        if (!freshnessShown) {
            Freshness(page)
            freshnessShown = true
        }
        Configuration(
            family = Family.V6,
            method = draft.v6Method,
            address = draft.v6Address,
            prefix = draft.v6Prefix,
            gateway = draft.v6Gateway,
            general = problems[draft.v6Method.propertyId],
            reasons = reasons.filter { it.propertyId == draft.v6Method.propertyId }.map { it.problem },
            onMethod = { code -> edit { it.copy(v6Method = it.v6Method.copy(value = code)) } },
            onAddress = { text -> edit { it.copy(v6Address = it.v6Address.copy(text = text)) } },
            onPrefix = { value -> edit { it.copy(v6Prefix = it.v6Prefix.copy(value = value)) } },
            onGateway = { text -> edit { it.copy(v6Gateway = it.v6Gateway.copy(text = text)) } },
        )
    }

    if (hasV4 || hasV6) {
        SectionHeader(stringResource(R.string.manage_network_dns))
        val dns = draft.dns
        if (!dns.known) {
            NotReadRow(stringResource(R.string.manage_network_resolvers), Tags.MANAGE_DNS_NOT_READ)
        } else {
            dns.value.forEachIndexed { index, resolver ->
                ResolverField(
                    text = resolver,
                    index = index,
                    onChange = { text ->
                        edit { it.copy(dns = it.dns.copy(value = it.dns.value.toMutableList().also { list -> if (index in list.indices) list[index] = text })) }
                    },
                    onRemove = { edit { it.copy(dns = it.dns.copy(value = it.dns.value.filterIndexed { at, _ -> at != index })) } },
                )
            }
            problems[dns.propertyId]?.let { ProblemLine(reasonText(it), Tags.MANAGE_DNS_PROBLEM) }
            ActionButton(stringResource(R.string.manage_network_add_resolver), Tags.MANAGE_DNS_ADD) {
                edit { it.copy(dns = it.dns.copy(value = it.dns.value + "")) }
            }
        }
        properties?.ipResolvers?.let { resolvers ->
            val inUse = if (resolvers.isEmpty()) {
                stringResource(R.string.manage_network_in_use_none)
            } else {
                stringResource(R.string.manage_network_in_use, rememberListJoin().join(resolvers.map { isolated(ValueFormats.ipText(it)) }))
            }
            Text(
                inUse,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp).testTag(Tags.MANAGE_DNS_IN_USE),
            )
        }
    }
    if (!freshnessShown) Freshness(page)
}

private enum class Family { V4, V6 }

/** The `IP_METHOD_*` codes, Automatic first: what all but a handful of devices should be on. */
private val METHODS = listOf(1L to R.string.manage_network_automatic, 2L to R.string.manage_network_static, 0L to R.string.manage_network_off)

/** The method that states its own address. */
private const val METHOD_STATIC = 2L

/** An `IPV6_*` item kind: a router, not an address. */
private const val IPV6_ROUTER = 1

/**
 * How one family gets its address, and the address itself when the
 * operator states it. The core reports the configuration's problems
 * against one property; each goes under the field it is about, and
 * anything else under the method.
 */
@Composable
private fun Configuration(
    family: Family,
    method: MobileChoiceField,
    address: MobileTextField,
    prefix: MobileOptionalIntegerField,
    gateway: MobileTextField,
    general: ReasonText?,
    reasons: List<MobileFieldProblem>,
    onMethod: (Long) -> Unit,
    onAddress: (String) -> Unit,
    onPrefix: (Long?) -> Unit,
    onGateway: (String) -> Unit,
) {
    val v4 = family == Family.V4
    if (!method.known) {
        NotReadRow(stringResource(R.string.manage_network_method), if (v4) Tags.MANAGE_V4_METHOD else Tags.MANAGE_V6_METHOD)
        return
    }
    val name = stringResource(R.string.manage_network_method)
    SingleChoiceSegmentedButtonRow(
        Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp)
            .semantics { contentDescription = name }
            .testTag(if (v4) Tags.MANAGE_V4_METHOD else Tags.MANAGE_V6_METHOD),
    ) {
        METHODS.forEachIndexed { index, (code, label) ->
            SegmentedButton(
                selected = method.value == code,
                onClick = { onMethod(code) },
                shape = SegmentedButtonDefaults.itemShape(index, METHODS.size),
                modifier = Modifier.testTag(Tags.manageIpMethod(v4, code.toInt())),
            ) { Text(stringResource(label)) }
        }
    }
    val routed = setOf(MobileFieldProblem.ADDRESS_INVALID, MobileFieldProblem.PREFIX_INVALID, MobileFieldProblem.GATEWAY_INVALID)
    val other = reasons.firstOrNull { it !in routed }?.let(ManagementText::field) ?: general.takeIf { reasons.isEmpty() }
    other?.let { ProblemLine(reasonText(it), if (v4) Tags.MANAGE_V4_PROBLEM else Tags.MANAGE_V6_PROBLEM) }
    if (method.value != METHOD_STATIC) return
    val problemFor = { kind: MobileFieldProblem -> reasons.firstOrNull { it == kind }?.let(ManagementText::field) }
    TextRow(
        stringResource(R.string.manage_network_address),
        address,
        problemFor(MobileFieldProblem.ADDRESS_INVALID),
        machine = true,
        tag = if (v4) Tags.MANAGE_V4_ADDRESS else Tags.MANAGE_V6_ADDRESS,
        onChange = onAddress,
    )
    OptionalIntegerRow(
        title = stringResource(R.string.manage_network_prefix),
        unit = FieldUnit.Bits,
        field = prefix,
        problem = problemFor(MobileFieldProblem.PREFIX_INVALID),
        tag = if (v4) Tags.MANAGE_V4_PREFIX else Tags.MANAGE_V6_PREFIX,
        onChange = onPrefix,
    )
    TextRow(
        stringResource(R.string.manage_network_router),
        gateway,
        problemFor(MobileFieldProblem.GATEWAY_INVALID),
        machine = true,
        tag = if (v4) Tags.MANAGE_V4_ROUTER else Tags.MANAGE_V6_ROUTER,
        onChange = onGateway,
    )
}

/** One resolver the device is told to use, with its remove button. */
@Composable
private fun ResolverField(text: String, index: Int, onChange: (String) -> Unit, onRemove: () -> Unit) {
    Row(Modifier.fillMaxWidth().padding(start = 16.dp, end = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        TextField(
            value = text,
            onValueChange = onChange,
            placeholder = { Text(stringResource(R.string.manage_network_address)) },
            singleLine = true,
            keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false, keyboardType = KeyboardType.Uri),
            colors = TextFieldDefaults.colors(
                focusedContainerColor = Color.Transparent,
                unfocusedContainerColor = Color.Transparent,
                errorContainerColor = Color.Transparent,
            ),
            modifier = Modifier.weight(1f).testTag(Tags.manageResolver(index)),
        )
        IconButton(onClick = onRemove, modifier = Modifier.testTag(Tags.manageResolverRemove(index))) {
            Icon(painterResource(R.drawable.ic_remove_circle), contentDescription = stringResource(R.string.manage_network_remove_resolver))
        }
    }
}
