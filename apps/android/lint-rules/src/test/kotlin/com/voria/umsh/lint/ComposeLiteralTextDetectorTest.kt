package com.voria.umsh.lint

import com.android.tools.lint.checks.infrastructure.LintDetectorTest
import com.android.tools.lint.checks.infrastructure.TestFile
import com.android.tools.lint.detector.api.Detector
import com.android.tools.lint.detector.api.Issue

class ComposeLiteralTextDetectorTest : LintDetectorTest() {
    override fun getDetector(): Detector = ComposeLiteralTextDetector()

    override fun getIssues(): List<Issue> = listOf(ComposeLiteralTextDetector.ISSUE)

    /** Just enough of Compose for the calls below to resolve. */
    private val material3Stubs: TestFile = kotlin(
        """
        package androidx.compose.material3

        fun Text(text: String, maxLines: Int = 1) {}
        fun Icon(id: Int, contentDescription: String?) {}
        class SnackbarHostState {
            suspend fun showSnackbar(message: String, actionLabel: String? = null): Boolean = true
        }
        """,
    ).indented()

    private val foundationStubs: TestFile = kotlin(
        """
        package androidx.compose.foundation

        fun clickable(onClickLabel: String? = null, onClick: () -> Unit) {}
        fun toggleable(stateDescription: String? = null) {}
        """,
    ).indented()

    private val semanticsStubs: TestFile = kotlin(
        """
        package androidx.compose.ui.semantics

        class SemanticsPropertyReceiver
        var SemanticsPropertyReceiver.contentDescription: String
            get() = ""
            set(value) {}
        var SemanticsPropertyReceiver.stateDescription: String
            get() = ""
            set(value) {}
        fun semantics(properties: SemanticsPropertyReceiver.() -> Unit) {}
        """,
    ).indented()

    private val annotatedStringStubs: TestFile = kotlin(
        """
        package androidx.compose.ui.text

        class AnnotatedString(val text: String, val spanCount: Int = 0) {
            class Builder {
                fun append(text: String) {}
                fun append(char: Char) {}
                fun toAnnotatedString(): AnnotatedString = AnnotatedString("")
            }
        }
        fun buildAnnotatedString(builder: AnnotatedString.Builder.() -> Unit): AnnotatedString =
            AnnotatedString.Builder().apply(builder).toAnnotatedString()
        """,
    ).indented()

    /** Names that look like text but are not shown. */
    private val nonUiStubs: TestFile = kotlin(
        """
        package androidx.compose.animation.core

        fun animateFloatAsState(targetValue: Float, label: String = "FloatAnimation"): Float = targetValue
        """,
    ).indented()

    private val appLogger: TestFile = kotlin(
        """
        package com.voria.umsh.runtime

        object CoreLogger {
            fun log(message: String) {}
        }
        """,
    ).indented()

    private val glyphs: TestFile = kotlin(
        "src/main/kotlin/com/voria/umsh/designsystem/Glyphs.kt",
        """
        package com.voria.umsh.designsystem

        import androidx.compose.material3.Text

        object Glyphs {
            const val HEART = "❤️"
            const val SEPARATOR = "·"
        }

        fun glyphPreview() {
            Text("❤️")
        }
        """,
    ).indented()

    fun testLiteralsAreFlagged() {
        lint().files(
            material3Stubs,
            foundationStubs,
            semanticsStubs,
            annotatedStringStubs,
            kotlin(
                """
                package com.voria.umsh.features

                import android.content.Context
                import android.widget.Toast
                import androidx.compose.foundation.clickable
                import androidx.compose.foundation.toggleable
                import androidx.compose.material3.Icon
                import androidx.compose.material3.SnackbarHostState
                import androidx.compose.material3.Text
                import androidx.compose.ui.semantics.contentDescription
                import androidx.compose.ui.semantics.semantics
                import androidx.compose.ui.semantics.stateDescription
                import androidx.compose.ui.text.AnnotatedString
                import androidx.compose.ui.text.buildAnnotatedString

                suspend fun Screen(name: String?, flag: Boolean, mode: Int, host: SnackbarHostState, context: Context) {
                    Text("Welcome to UMSH")
                    Text(text = "Hello, ${'$'}name")
                    Text(if (flag) "On" else "")
                    Text(name ?: "Unknown")
                    Text(when (mode) { 0 -> "Zero"; else -> "" })
                    Icon(1, contentDescription = "Search")
                    semantics { contentDescription = "Muted" }
                    semantics { stateDescription = "Selected" }
                    clickable(onClickLabel = "Open") {}
                    toggleable(stateDescription = "Checked")
                    host.showSnackbar(message = "Link copied", actionLabel = "Undo")
                    AnnotatedString("Styled")
                    buildAnnotatedString { append("Draft: ") }
                    Toast.makeText(context, "Copied", Toast.LENGTH_SHORT)
                }
                """,
            ).indented(),
        ).run().expect(
            """
            src/com/voria/umsh/features/test.kt:17: Error: Literal text for text: use a string resource [ComposeLiteralText]
                Text("Welcome to UMSH")
                     ~~~~~~~~~~~~~~~~~
            src/com/voria/umsh/features/test.kt:18: Error: Literal text for text: use a string resource [ComposeLiteralText]
                Text(text = "Hello, ＄name")
                            ~~~~~~~~~~~~~~
            src/com/voria/umsh/features/test.kt:19: Error: Literal text for text: use a string resource [ComposeLiteralText]
                Text(if (flag) "On" else "")
                     ~~~~~~~~~~~~~~~~~~~~~~
            src/com/voria/umsh/features/test.kt:20: Error: Literal text for text: use a string resource [ComposeLiteralText]
                Text(name ?: "Unknown")
                     ~~~~~~~~~~~~~~~~~
            src/com/voria/umsh/features/test.kt:21: Error: Literal text for text: use a string resource [ComposeLiteralText]
                Text(when (mode) { 0 -> "Zero"; else -> "" })
                     ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
            src/com/voria/umsh/features/test.kt:22: Error: Literal text for contentDescription: use a string resource [ComposeLiteralText]
                Icon(1, contentDescription = "Search")
                                             ~~~~~~~~
            src/com/voria/umsh/features/test.kt:23: Error: Literal text for contentDescription: use a string resource [ComposeLiteralText]
                semantics { contentDescription = "Muted" }
                                                 ~~~~~~~
            src/com/voria/umsh/features/test.kt:24: Error: Literal text for stateDescription: use a string resource [ComposeLiteralText]
                semantics { stateDescription = "Selected" }
                                               ~~~~~~~~~~
            src/com/voria/umsh/features/test.kt:25: Error: Literal text for onClickLabel: use a string resource [ComposeLiteralText]
                clickable(onClickLabel = "Open") {}
                                         ~~~~~~
            src/com/voria/umsh/features/test.kt:26: Error: Literal text for stateDescription: use a string resource [ComposeLiteralText]
                toggleable(stateDescription = "Checked")
                                              ~~~~~~~~~
            src/com/voria/umsh/features/test.kt:27: Error: Literal text for actionLabel: use a string resource [ComposeLiteralText]
                host.showSnackbar(message = "Link copied", actionLabel = "Undo")
                                                                         ~~~~~~
            src/com/voria/umsh/features/test.kt:27: Error: Literal text for message: use a string resource [ComposeLiteralText]
                host.showSnackbar(message = "Link copied", actionLabel = "Undo")
                                            ~~~~~~~~~~~~~
            src/com/voria/umsh/features/test.kt:28: Error: Literal text for text: use a string resource [ComposeLiteralText]
                AnnotatedString("Styled")
                                ~~~~~~~~
            src/com/voria/umsh/features/test.kt:29: Error: Literal text for text: use a string resource [ComposeLiteralText]
                buildAnnotatedString { append("Draft: ") }
                                              ~~~~~~~~~
            src/com/voria/umsh/features/test.kt:30: Error: Literal text for text: use a string resource [ComposeLiteralText]
                Toast.makeText(context, "Copied", Toast.LENGTH_SHORT)
                                        ~~~~~~~~
            15 errors
            """,
        )
    }

    fun testResourcesGlyphsBlanksAndNonUiNamesAreClean() {
        lint().files(
            material3Stubs,
            annotatedStringStubs,
            nonUiStubs,
            appLogger,
            glyphs,
            kotlin(
                """
                package com.voria.umsh.features

                import androidx.compose.animation.core.animateFloatAsState
                import androidx.compose.material3.Icon
                import androidx.compose.material3.Text
                import androidx.compose.ui.text.buildAnnotatedString
                import com.voria.umsh.designsystem.Glyphs
                import com.voria.umsh.runtime.CoreLogger

                fun Screen(name: String, resource: (Int) -> String, count: Int) {
                    Text(Glyphs.HEART)
                    Text(resource(1))
                    Text(name)
                    Text("${'$'}count")
                    Text("")
                    Icon(1, contentDescription = null)
                    animateFloatAsState(1f, label = "pillFill")
                    CoreLogger.log(message = "store opened")
                    buildAnnotatedString { append(name); append(' ') }
                }
                """,
            ).indented(),
        ).run().expectClean()
    }

    /** Just enough of `androidx.core`'s notification builders. */
    private val notificationStubs: TestFile = kotlin(
        """
        package androidx.core.app

        class NotificationCompat {
            class Builder {
                fun setContentTitle(title: CharSequence?): Builder = this
                fun setContentText(text: CharSequence?): Builder = this
                fun setSubText(text: CharSequence?): Builder = this
            }
            class BigTextStyle {
                fun bigText(text: CharSequence?): BigTextStyle = this
            }
            class MessagingStyle {
                fun setConversationTitle(title: CharSequence?): MessagingStyle = this
            }
            class Action {
                class Builder(icon: Int, title: CharSequence?, intent: Any?)
            }
        }
        class NotificationChannelCompat {
            class Builder(id: String, importance: Int) {
                fun setName(name: CharSequence?): Builder = this
                fun setDescription(description: String?): Builder = this
            }
        }
        class RemoteInput {
            class Builder(key: String) {
                fun setLabel(label: CharSequence?): Builder = this
            }
        }
        """,
    ).indented()

    private val paneTitleStub: TestFile = kotlin(
        """
        package androidx.compose.ui.semantics

        class SemanticsPropertyReceiver
        var SemanticsPropertyReceiver.paneTitle: String
            get() = ""
            set(value) {}
        fun semantics(properties: SemanticsPropertyReceiver.() -> Unit) {}
        """,
    ).indented()

    /** Text outside Compose that the user still reads: notifications, share sheets, the clipboard, panes. */
    fun testSystemSurfaceLiteralsAreFlagged() {
        lint().files(
            notificationStubs,
            paneTitleStub,
            kotlin(
                """
                package com.voria.umsh.services

                import android.content.ClipData
                import android.content.Intent
                import androidx.core.app.NotificationChannelCompat
                import androidx.core.app.NotificationCompat
                import androidx.core.app.RemoteInput
                import androidx.compose.ui.semantics.paneTitle
                import androidx.compose.ui.semantics.semantics

                fun post(builder: NotificationCompat.Builder, style: NotificationCompat.BigTextStyle, messaging: NotificationCompat.MessagingStyle, share: Intent, copied: String) {
                    builder.setContentTitle("New message").setContentText("Hello").setSubText("Radio")
                    style.bigText("Body")
                    messaging.setConversationTitle("Group")
                    NotificationCompat.Action.Builder(0, "Reply", null)
                    NotificationChannelCompat.Builder("direct", 3).setName("Direct").setDescription("Messages")
                    RemoteInput.Builder("reply").setLabel("Reply")
                    Intent.createChooser(share, "Share")
                    ClipData.newPlainText("Address", copied)
                    semantics { paneTitle = "Peers" }
                }
                """,
            ).indented(),
        ).run().expect(
            """
            src/com/voria/umsh/services/test.kt:12: Error: Literal text for text: use a string resource [ComposeLiteralText]
                builder.setContentTitle("New message").setContentText("Hello").setSubText("Radio")
                                                                      ~~~~~~~
            src/com/voria/umsh/services/test.kt:12: Error: Literal text for text: use a string resource [ComposeLiteralText]
                builder.setContentTitle("New message").setContentText("Hello").setSubText("Radio")
                                                                                          ~~~~~~~
            src/com/voria/umsh/services/test.kt:12: Error: Literal text for title: use a string resource [ComposeLiteralText]
                builder.setContentTitle("New message").setContentText("Hello").setSubText("Radio")
                                        ~~~~~~~~~~~~~
            src/com/voria/umsh/services/test.kt:13: Error: Literal text for text: use a string resource [ComposeLiteralText]
                style.bigText("Body")
                              ~~~~~~
            src/com/voria/umsh/services/test.kt:14: Error: Literal text for title: use a string resource [ComposeLiteralText]
                messaging.setConversationTitle("Group")
                                               ~~~~~~~
            src/com/voria/umsh/services/test.kt:15: Error: Literal text for title: use a string resource [ComposeLiteralText]
                NotificationCompat.Action.Builder(0, "Reply", null)
                                                     ~~~~~~~
            src/com/voria/umsh/services/test.kt:16: Error: Literal text for description: use a string resource [ComposeLiteralText]
                NotificationChannelCompat.Builder("direct", 3).setName("Direct").setDescription("Messages")
                                                                                                ~~~~~~~~~~
            src/com/voria/umsh/services/test.kt:16: Error: Literal text for name: use a string resource [ComposeLiteralText]
                NotificationChannelCompat.Builder("direct", 3).setName("Direct").setDescription("Messages")
                                                                       ~~~~~~~~
            src/com/voria/umsh/services/test.kt:17: Error: Literal text for label: use a string resource [ComposeLiteralText]
                RemoteInput.Builder("reply").setLabel("Reply")
                                                      ~~~~~~~
            src/com/voria/umsh/services/test.kt:18: Error: Literal text for title: use a string resource [ComposeLiteralText]
                Intent.createChooser(share, "Share")
                                            ~~~~~~~
            src/com/voria/umsh/services/test.kt:19: Error: Literal text for label: use a string resource [ComposeLiteralText]
                ClipData.newPlainText("Address", copied)
                                      ~~~~~~~~~
            src/com/voria/umsh/services/test.kt:20: Error: Literal text for paneTitle: use a string resource [ComposeLiteralText]
                semantics { paneTitle = "Peers" }
                                        ~~~~~~~
            12 errors
            """,
        )
    }

    /** The builders' identifiers (a channel ID, a reply key) and copied data are not text. */
    fun testNotificationIdentifiersAndCopiedDataAreClean() {
        lint().files(
            notificationStubs,
            kotlin(
                """
                package com.voria.umsh.services

                import android.content.ClipData
                import androidx.core.app.NotificationChannelCompat
                import androidx.core.app.RemoteInput

                fun post(label: String) {
                    NotificationChannelCompat.Builder("direct", 3)
                    RemoteInput.Builder("reply")
                    ClipData.newPlainText(label, "9hSR6Sx")
                }
                """,
            ).indented(),
        ).run().expectClean()
    }

    fun testGlyphsFileIsExempt() {
        lint().files(material3Stubs, glyphs).run().expectClean()
    }

    /** Only the design system's `Glyphs.kt` is exempt, not any file by that name. */
    fun testOtherGlyphsFileIsNotExempt() {
        lint().files(
            material3Stubs,
            kotlin(
                "src/main/kotlin/com/voria/umsh/features/Glyphs.kt",
                """
                package com.voria.umsh.features

                import androidx.compose.material3.Text

                fun glyphPreview() {
                    Text("Hello")
                }
                """,
            ).indented(),
        ).run().expect(
            """
            src/main/kotlin/com/voria/umsh/features/Glyphs.kt:6: Error: Literal text for text: use a string resource [ComposeLiteralText]
                Text("Hello")
                     ~~~~~~~
            1 error
            """,
        )
    }
}
