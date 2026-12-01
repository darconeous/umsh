package com.voria.umsh.features.groups

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.voria.umsh.R
import com.voria.umsh.app.Tags
import com.voria.umsh.designsystem.groupTitle
import com.voria.umsh.designsystem.userIsolated
import com.voria.umsh.features.share.ShareCopy
import com.voria.umsh.features.share.ShareSheet
import com.voria.umsh.models.GroupKind
import com.voria.umsh.models.GroupSummary

/**
 * A group's Share (`groups.svg` 13): a private group's invitation,
 * which is its key, with its warning first, then the code, Copy
 * invitation (marked sensitive) and Share; a public group's name link,
 * with no warning. The core makes [link]; the app never keeps it.
 */
@Composable
fun GroupInvitationSheet(group: GroupSummary, link: String, onDismiss: () -> Unit) {
    val title = groupTitle(group)
    val secret = group.kind == GroupKind.PrivateKey
    ShareSheet(
        address = null,
        link = link,
        qrDescription = stringResource(
            if (secret) R.string.group_invitation_qr_description else R.string.group_link_qr_description,
            userIsolated(title),
        ),
        onDismiss = onDismiss,
        header = {
            Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.semantics(mergeDescendants = true) {}) {
                Text(title, style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center, modifier = Modifier.semantics { heading() })
                Text(
                    stringResource(if (secret) R.string.group_preview_private else R.string.group_preview_public),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.testTag(Tags.GROUP_SHARE_KIND),
                )
            }
        },
        copy = if (secret) ShareCopy.Invitation else ShareCopy.Link,
        notice = if (secret) {
            { InvitationWarning(title) }
        } else {
            null
        },
    )
}

/** Anyone holding the invitation is a full member, and can pass it on. */
@Composable
private fun InvitationWarning(title: String) {
    Row(
        Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.tertiaryContainer, MaterialTheme.shapes.medium)
            .padding(12.dp)
            .semantics(mergeDescendants = true) {}
            .testTag(Tags.GROUP_SHARE_WARNING),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(
            painterResource(R.drawable.ic_warning),
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onTertiaryContainer,
            modifier = Modifier.size(20.dp),
        )
        Text(
            stringResource(R.string.group_invitation_warning, userIsolated(title)),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onTertiaryContainer,
        )
    }
}
