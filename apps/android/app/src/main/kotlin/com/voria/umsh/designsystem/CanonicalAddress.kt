package com.voria.umsh.designsystem

import androidx.compose.foundation.clickable
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.input.OffsetMapping
import androidx.compose.ui.text.input.TransformedText
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.LineBreak
import androidx.compose.ui.text.style.TextAlign
import com.voria.umsh.R

/**
 * A node's full address, all 44 characters, in groups of four that wrap
 * like words, balanced across the lines (`identity.svg`: six groups and five
 * on a phone held upright).
 * Tapping copies it with no spaces, unless [copyable] is false because an
 * enclosing row is the copy target, so TalkBack reads row and address as one.
 * Never truncated, never abbreviated.
 */
@Composable
fun CanonicalAddress(
    address: String,
    modifier: Modifier = Modifier,
    textAlign: TextAlign = TextAlign.Center,
    color: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    copyable: Boolean = true,
) {
    val copier = rememberCopier()
    val copyLabel = stringResource(R.string.action_copy_address)
    Text(
        text = identifierAnnotated(AddressGrouping.grouped(address), monospace = false),
        // The minimum size inside the clickable, so the target it reports
        // (and its ripple) is 48 dp even when the address fits two lines.
        modifier = if (copyable) {
            modifier
                .clickable(onClickLabel = copyLabel) { copier.copy(address, R.string.copied_address) }
                .minimumInteractiveComponentSize()
        } else {
            modifier
        },
        // Balanced, so the eleven groups split six and five rather than
        // leaving one group alone on the second line.
        style = IdentifierTextStyle.copy(
            lineBreak = LineBreak(LineBreak.Strategy.Balanced, LineBreak.Strictness.Strict, LineBreak.WordBreak.Default),
        ),
        color = if (color == Color.Unspecified) LocalContentColor.current else color,
        textAlign = textAlign,
    )
}

object AddressGrouping {
    /** [address] in groups of four separated by spaces; the copy carries none. */
    fun grouped(address: String): String = address.chunked(4).joinToString(" ")

    /**
     * An address being typed, shown in [grouped]'s groups while the text
     * itself stays as typed: the field's value, and what is sent, carry no
     * spaces it did not have.
     */
    val transformation: VisualTransformation = VisualTransformation { text ->
        val length = text.length
        TransformedText(
            AnnotatedString(grouped(text.text)),
            object : OffsetMapping {
                // One space after each full group the offset is past.
                override fun originalToTransformed(offset: Int): Int = if (offset == 0) 0 else offset + (offset - 1) / 4

                // Every fifth character shown is a space.
                override fun transformedToOriginal(offset: Int): Int = (offset - offset / 5).coerceIn(0, length)
            },
        )
    }
}
