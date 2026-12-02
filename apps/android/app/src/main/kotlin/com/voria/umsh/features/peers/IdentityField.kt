package com.voria.umsh.features.peers

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.designsystem.IdentifierTextStyle

/** The field: a link, an address or a key, as typed; never corrected or capitalized. */
@Composable
internal fun IdentityField(input: String, problem: AddPeerProblem?, onInput: (String) -> Unit, onGo: () -> Unit, onScan: (() -> Unit)?) {
    TextField(
        value = input,
        onValueChange = onInput,
        label = { Text(stringResource(R.string.add_peer_field)) },
        trailingIcon = onScan?.let { scan ->
            {
                IconButton(onClick = scan, modifier = Modifier.testTag(Tags.ADD_PEER_SCAN)) {
                    Icon(painterResource(R.drawable.ic_qr_code), contentDescription = stringResource(R.string.action_scan))
                }
            }
        },
        isError = problem != null,
        supportingText = problem?.let { shown ->
            {
                Text(
                    stringResource(
                        when (shown) {
                            AddPeerProblem.NotPeer -> R.string.add_peer_not_peer
                        },
                    ),
                    modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }.testTag(Tags.ADD_PEER_PROBLEM),
                )
            }
        },
        // An identifier: monospace and left to right whatever the language.
        textStyle = IdentifierTextStyle.copy(fontSize = MaterialTheme.typography.bodyLarge.fontSize, textDirection = TextDirection.Ltr),
        keyboardOptions = KeyboardOptions(
            capitalization = KeyboardCapitalization.None,
            autoCorrectEnabled = false,
            keyboardType = KeyboardType.Uri,
            imeAction = ImeAction.Go,
        ),
        keyboardActions = KeyboardActions(onGo = { if (input.isNotBlank()) onGo() }),
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp).testTag(Tags.ADD_PEER_FIELD),
    )
}
