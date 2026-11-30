package com.voria.umsh.designsystem

import android.content.res.Resources
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.text
import androidx.compose.ui.text.AnnotatedString
import com.voria.umsh.R
import java.util.Locale

/**
 * The language, and its variety, the app's strings resolved to, for words
 * the app builds from ICU (a unit's name, a list's conjunction) inside one
 * of its strings. A phone set to German reads the English app as English
 * ("Frequency in kilohertz", never "in Kilohertz"), and one set to British
 * English reads it as the American English it is written in ("meters").
 * Digits and the measurement system still follow the phone's locale.
 */
fun wordsLocale(resources: Resources): Locale = Locale.forLanguageTag(resources.getString(R.string.app_language))

/**
 * Read as [spoken] where TalkBack would spell out what is drawn ("−97 dBm"
 * as "minus 97 d B m"); the drawn text is unchanged. Null keeps the text's
 * own reading.
 */
fun Modifier.readAs(spoken: String?): Modifier =
    if (spoken == null) this else clearAndSetSemantics { text = AnnotatedString(spoken) }
