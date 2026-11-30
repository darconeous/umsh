package com.voria.umsh.features.remotemanagement.fields

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.error
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.core.MobileChoiceField
import com.voria.umsh.core.MobileChoiceList
import com.voria.umsh.core.MobileIntegerField
import com.voria.umsh.core.MobileOptionalIntegerField
import com.voria.umsh.core.MobilePositionField
import com.voria.umsh.core.MobileTextField
import com.voria.umsh.designsystem.AddressGrouping
import com.voria.umsh.designsystem.FieldUnit
import com.voria.umsh.designsystem.Lengths
import com.voria.umsh.designsystem.readAs
import com.voria.umsh.designsystem.reasonText
import com.voria.umsh.services.mobilecore.ReasonText
import com.voria.umsh.designsystem.ReflowingRow

/**
 * A number the operator types where a value is required (iOS
 * `RemoteIntegerField`); "Not read" until the device has said.
 */
@Composable
fun IntegerRow(
    title: String,
    unit: FieldUnit?,
    field: MobileIntegerField?,
    problem: ReasonText?,
    signed: Boolean = false,
    onChange: (Long) -> Unit,
) {
    if (field == null || !field.known) {
        NotReadRow(title, Tags.manageProperty(field?.propertyId ?: 0u))
        return
    }
    NumberBoxField(
        title = title,
        unit = unit,
        value = field.value,
        allowsEmpty = false,
        signed = signed,
        decimal = false,
        problem = problem,
        tag = Tags.manageProperty(field.propertyId),
        read = { entry, text -> entry.integer(text) },
        format = { entry, value -> entry.text(value) },
        write = { value -> value?.let(onChange) },
        toShown = { Lengths.shown(it, unit) },
        toStored = { Lengths.stored(it, unit) },
    )
}

/**
 * A number where empty is a value of its own (iOS `RemoteOptionalIntegerField`).
 * A height ([FieldUnit.height]) shows and takes the reader's unit; the
 * device keeps meters.
 */
@Composable
fun OptionalIntegerRow(
    title: String,
    unit: FieldUnit?,
    field: MobileOptionalIntegerField?,
    problem: ReasonText?,
    signed: Boolean = false,
    placeholder: String? = null,
    tag: String = Tags.manageProperty(field?.propertyId ?: 0u),
    padding: PaddingValues = FieldPadding,
    onChange: (Long?) -> Unit,
) {
    if (field == null || !field.known) {
        NotReadRow(title, tag)
        return
    }
    NumberBoxField(
        title = title,
        unit = unit,
        value = field.value,
        allowsEmpty = true,
        signed = signed,
        decimal = false,
        problem = problem,
        placeholder = placeholder,
        padding = padding,
        tag = tag,
        read = { entry, text -> entry.integer(text) },
        format = { entry, value -> entry.text(value) },
        write = onChange,
        toShown = { Lengths.shown(it, unit) },
        toStored = { Lengths.stored(it, unit) },
    )
}

/**
 * A position as two coordinate boxes over one field (iOS
 * `RemotePositionField`), side by side as the board draws them. Either box
 * emptied leaves half a position, which is no edit; both emptied clears it.
 */
@Composable
fun PositionRows(
    field: MobilePositionField?,
    decimals: Int,
    problem: ReasonText?,
    onLatitude: (Double?) -> Unit,
    onLongitude: (Double?) -> Unit,
) {
    val latitudeTitle = stringResource(R.string.manage_identity_latitude)
    val longitudeTitle = stringResource(R.string.manage_identity_longitude)
    if (field == null || !field.known) {
        NotReadRow(latitudeTitle, Tags.MANAGE_LATITUDE)
        NotReadRow(longitudeTitle, Tags.MANAGE_LONGITUDE)
        return
    }
    Column {
        Row(Modifier.fillMaxWidth()) {
            Box(Modifier.weight(1f)) {
                NumberBoxField(
                    title = latitudeTitle,
                    unit = FieldUnit.Degrees,
                    value = field.latitude,
                    allowsEmpty = true,
                    signed = true,
                    decimal = true,
                    problem = problem,
                    showsProblem = false,
                    tag = Tags.MANAGE_LATITUDE,
                    padding = PairStartPadding,
                    read = { entry, text -> entry.decimal(text) },
                    format = { entry, value -> entry.text(value, decimals) },
                    write = onLatitude,
                )
            }
            Box(Modifier.weight(1f)) {
                NumberBoxField(
                    title = longitudeTitle,
                    unit = FieldUnit.Degrees,
                    value = field.longitude,
                    allowsEmpty = true,
                    signed = true,
                    decimal = true,
                    problem = problem,
                    showsProblem = false,
                    tag = Tags.MANAGE_LONGITUDE,
                    padding = PairEndPadding,
                    read = { entry, text -> entry.decimal(text) },
                    format = { entry, value -> entry.text(value, decimals) },
                    write = onLongitude,
                )
            }
        }
        problem?.let { ProblemLine(reasonText(it), Tags.MANAGE_POSITION_PROBLEM) }
    }
}

/**
 * A setting that is text rather than a number (iOS `RemoteTextField`).
 * A name capitalizes words; an address, host or key passes [machine],
 * which leaves case and spelling alone. A node address passes [address]
 * as well: the monospace, in groups of four, wrapping like the address
 * rows it is read beside.
 */
@Composable
fun TextRow(
    title: String,
    field: MobileTextField?,
    problem: ReasonText?,
    placeholder: String? = null,
    machine: Boolean = false,
    address: Boolean = false,
    tag: String = Tags.manageProperty(field?.propertyId ?: 0u),
    enabled: Boolean = true,
    onChange: (String) -> Unit,
) {
    if (field == null || !field.known) {
        NotReadRow(title, tag)
        return
    }
    val problemText = problem?.let { reasonText(it) }
    TextField(
        value = field.text,
        onValueChange = onChange,
        enabled = enabled,
        label = { Text(title) },
        placeholder = placeholder?.let { { Text(it) } },
        singleLine = !address,
        textStyle = if (address) LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace) else LocalTextStyle.current,
        visualTransformation = if (address) AddressGrouping.transformation else VisualTransformation.None,
        isError = problemText != null,
        supportingText = problemText?.let { { Text(it) } },
        keyboardOptions = if (machine || address) {
            KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false, keyboardType = KeyboardType.Uri)
        } else {
            KeyboardOptions(capitalization = KeyboardCapitalization.Words)
        },
        colors = fieldColors(),
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 4.dp)
            .semantics { problemText?.let { error(it) } }
            .testTag(tag),
    )
}

/**
 * One item a choice row offers: its value (null for the empty choice), its
 * words, and how TalkBack reads them where they carry a unit's symbol.
 */
data class ChoiceItem(val value: Long?, val label: String, val spoken: String? = null)

/**
 * The items a picker offers over a core choice list (P4-D5): the offered
 * values, and an off-list value the device holds first, so it shows as the
 * current item; once another value is picked it is no longer the field's
 * and leaves the list until Discard (the core's rule).
 */
fun choiceItems(list: MobileChoiceList?, spoken: (Long) -> String? = { null }, label: (Long) -> String): List<ChoiceItem> {
    list ?: return emptyList()
    return (listOfNotNull(list.other) + list.offered).map { ChoiceItem(it, label(it), spoken(it)) }
}

/**
 * A picked setting (iOS `RemoteChoiceField`): the title, the current value
 * in the accent with a menu arrow, and the menu of [items] with the
 * current one checked. "Not read" until the device has said. [subtitle]
 * sits under the title (Transmit limit's past-hour usage).
 */
@Composable
fun ChoiceRow(
    title: String,
    field: MobileChoiceField?,
    items: List<ChoiceItem>,
    problem: ReasonText?,
    subtitle: String? = null,
    tag: String = Tags.manageProperty(field?.propertyId ?: 0u),
    enabled: Boolean = true,
    onChoose: (Long?) -> Unit,
) {
    if (field == null || !field.known) {
        NotReadRow(title, tag)
        return
    }
    val chosen = items.firstOrNull { it.value == field.value }
    val current = chosen?.label ?: field.value?.toString().orEmpty()
    MenuRow(
        title,
        current,
        items.map { it.label to (it.value == field.value) },
        problem,
        subtitle,
        tag,
        enabled,
        spoken = items.map { it.spoken },
        currentSpoken = chosen?.spoken,
    ) { index -> onChoose(items[index].value) }
}

/**
 * A row that opens a menu of choices: the title (red with [problem] under
 * it), [current] in the accent with the arrow, and the menu with the
 * selected entry checked. [spoken] (by index) and [currentSpoken] read a
 * choice that carries a unit's symbol in words.
 */
@Composable
fun MenuRow(
    title: String,
    current: String,
    choices: List<Pair<String, Boolean>>,
    problem: ReasonText?,
    subtitle: String?,
    tag: String,
    enabled: Boolean = true,
    spoken: List<String?> = emptyList(),
    currentSpoken: String? = null,
    onChoose: (Int) -> Unit,
) {
    var open by rememberSaveable { mutableStateOf(false) }
    val problemText = problem?.let { reasonText(it) }
    Box {
        ReflowingRow(
            headlineContent = {
                Text(title, color = if (problemText != null) MaterialTheme.colorScheme.error else Color.Unspecified)
            },
            supportingContent = if (subtitle != null || problemText != null) {
                {
                    Column {
                        subtitle?.let { Text(it) }
                        problemText?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                    }
                }
            } else {
                null
            },
            trailingContent = {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(current, Modifier.weight(1f, fill = false).readAs(currentSpoken), color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodyMedium)
                    Icon(
                        painterResource(R.drawable.ic_arrow_drop_down),
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                    )
                }
            },
            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
            modifier = Modifier
                .clickable(enabled = enabled, role = Role.DropdownList) { open = true }
                .semantics(mergeDescendants = true) {
                    stateDescription = currentSpoken ?: current
                    problemText?.let { error(it) }
                }
                .testTag(tag),
        )
        DropdownMenu(expanded = open, onDismissRequest = { open = false }, modifier = Modifier.testTag(Tags.MANAGE_CHOICE_MENU)) {
            choices.forEachIndexed { index, (label, selected) ->
                DropdownMenuItem(
                    text = { Text(label, Modifier.readAs(spoken.getOrNull(index))) },
                    trailingIcon = if (selected) {
                        { Icon(painterResource(R.drawable.ic_check), contentDescription = null) }
                    } else {
                        null
                    },
                    onClick = {
                        open = false
                        onChoose(index)
                    },
                    modifier = Modifier.semantics { this.selected = selected }.testTag(Tags.manageChoice(index)),
                )
            }
        }
    }
}

/** A field's usual gutters: the page's 16 dp edges. */
val FieldPadding = PaddingValues(horizontal = 16.dp, vertical = 4.dp)

/** Gutters for two fields side by side: the page's edges outside, 8 dp between (the boards' pairs). */
val PairStartPadding = PaddingValues(start = 16.dp, end = 4.dp, top = 4.dp, bottom = 4.dp)
val PairEndPadding = PaddingValues(start = 4.dp, end = 16.dp, top = 4.dp, bottom = 4.dp)

/**
 * A text box over a [NumberBox], read and written in the locale (iOS
 * `NumberEntryBox`). [toShown] and [toStored] convert between the value the
 * draft holds and the one the box shows (a height in feet over the
 * device's meters); a value is written only when typed, so a value no one
 * typed is never converted back.
 */
@Composable
private fun <T> NumberBoxField(
    title: String,
    unit: FieldUnit?,
    value: T?,
    allowsEmpty: Boolean,
    signed: Boolean,
    decimal: Boolean,
    problem: ReasonText?,
    tag: String,
    read: (NumberEntry, String) -> NumberEntry.Reading<T>,
    format: (NumberEntry, T) -> String,
    write: (T?) -> Unit,
    placeholder: String? = null,
    showsProblem: Boolean = true,
    padding: PaddingValues = FieldPadding,
    toShown: (T) -> T = { it },
    toStored: (T) -> T = { it },
) {
    val locale = LocalConfiguration.current.locales[0]
    val entry = remember(locale) { NumberEntry(locale) }
    val box = remember { NumberBox<T>() }
    var focused by remember { mutableStateOf(false) }
    // Read in composition, so the box redraws as its own text changes.
    var text by remember { mutableStateOf("") }
    val reading = read(entry, text)
    // While typed in, a reading that stores as the draft's value is the value shown, so a
    // converted box keeps what was typed ("100" ft stays, though 30 m reads back as 98 ft).
    val showing = if (focused && reading is NumberEntry.Reading.Value && toStored(reading.value) == value) {
        reading.value
    } else {
        value?.let(toShown)
    }
    val shown = box.shown(showing, focused, reading, allowsEmpty) { format(entry, it) }
    val problemText = problem?.let { reasonText(it) }
    val resources = LocalResources.current
    val symbol = unit?.let { stringResource(it.symbol) }
    // A count with no unit (a port) is read by its title alone; a unit by its name, never its symbol.
    val spoken = if (unit == null) title else stringResource(R.string.manage_number_label, title, unit.spokenName(resources))
    val field: @Composable () -> Unit = {
        TextField(
            value = shown,
            onValueChange = { typed ->
                text = typed
                val written = box.typed(typed, read(entry, typed), allowsEmpty)
                if (written is NumberBox.Write.Value) write(written.value?.let(toStored))
            },
            label = { Text(title) },
            placeholder = placeholder?.let { { Text(it) } },
            // At the field's end even while it is empty (an empty threshold is the common case): a suffix shows only once typed into.
            trailingIcon = symbol?.let { { Text(it, color = MaterialTheme.colorScheme.onSurfaceVariant) } },
            singleLine = true,
            isError = problemText != null,
            supportingText = if (showsProblem && problemText != null) {
                { Text(problemText) }
            } else {
                null
            },
            keyboardOptions = KeyboardOptions(keyboardType = if (decimal) KeyboardType.Decimal else KeyboardType.Number),
            colors = fieldColors(),
            modifier = Modifier
                .fillMaxWidth()
                .padding(padding)
                .onFocusChanged { state ->
                    if (state.isFocused && !focused) {
                        box.begin(showing) { format(entry, it) }
                        text = box.text
                    }
                    focused = state.isFocused
                }
                .semantics {
                    contentDescription = spoken
                    problemText?.let { error(it) }
                }
                .testTag(tag),
        )
    }
    if (signed) SignedNumberInput(field) else field()
}

@Composable
private fun fieldColors() = TextFieldDefaults.colors(
    focusedContainerColor = Color.Transparent,
    unfocusedContainerColor = Color.Transparent,
    disabledContainerColor = Color.Transparent,
    errorContainerColor = Color.Transparent,
)

/** A row's problem on a line of its own, in the error color. */
@Composable
fun ProblemLine(text: String, tag: String? = null) {
    Text(
        text,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.error,
        modifier = Modifier
            .padding(horizontal = 16.dp, vertical = 4.dp)
            .let { if (tag != null) it.testTag(tag) else it },
    )
}
