package com.voria.umsh.lint

import com.android.tools.lint.client.api.UElementHandler
import com.android.tools.lint.detector.api.Category
import com.android.tools.lint.detector.api.Detector
import com.android.tools.lint.detector.api.Implementation
import com.android.tools.lint.detector.api.Issue
import com.android.tools.lint.detector.api.JavaContext
import com.android.tools.lint.detector.api.Scope
import com.android.tools.lint.detector.api.Severity
import com.android.tools.lint.detector.api.SourceCodeScanner
import org.jetbrains.uast.UBinaryExpression
import org.jetbrains.uast.UBlockExpression
import org.jetbrains.uast.UCallExpression
import org.jetbrains.uast.UElement
import org.jetbrains.uast.UExpression
import org.jetbrains.uast.UExpressionList
import org.jetbrains.uast.UIfExpression
import org.jetbrains.uast.ULiteralExpression
import org.jetbrains.uast.UPolyadicExpression
import org.jetbrains.uast.UQualifiedReferenceExpression
import org.jetbrains.uast.USimpleNameReferenceExpression
import org.jetbrains.uast.USwitchClauseExpressionWithBody
import org.jetbrains.uast.USwitchExpression
import org.jetbrains.uast.UYieldExpression
import org.jetbrains.uast.UastBinaryOperator
import org.jetbrains.uast.skipParenthesizedExprDown

/**
 * Flags a string literal shown to the user: passed to `Text`/`BasicText`, to a
 * Compose UI parameter that names visible or spoken text (a label, a title, a
 * snackbar message), to an `AnnotatedString` or its builder's `append`, or to
 * `Toast.makeText`, or assigned to a semantics description. Those strings
 * belong in resources. Text that leaves the app's own drawing counts too:
 * notification titles, text, actions and channels, a reply's label, a share
 * sheet's title, a clipboard label and a pane's title.
 *
 * Parameter names are matched only on the UI toolkits and the app's own code:
 * the `label` that `animateFloatAsState` and the transition APIs take names
 * the animation for tooling and is never shown.
 *
 * The design system's `Glyphs.kt` holds the app's non-linguistic constants
 * (the reaction emoji) and is exempt; code that
 * uses its constants passes references, not literals. Empty and
 * whitespace-only strings are not text and are not flagged.
 */
class ComposeLiteralTextDetector : Detector(), SourceCodeScanner {
    override fun getApplicableUastTypes(): List<Class<out UElement>> =
        listOf(UCallExpression::class.java, UBinaryExpression::class.java)

    override fun createUastHandler(context: JavaContext): UElementHandler? {
        if (context.file.invariantSeparatorsPath.endsWith(EXEMPT_FILE)) return null
        return object : UElementHandler() {
            override fun visitCallExpression(node: UCallExpression) {
                val method = node.resolve() ?: return
                // A compiled function with value-class parameters (Compose's
                // `Text` takes `Color`, `TextUnit`) has a mangled JVM name,
                // `Text-Nvy7gAk`; its source name is the part before the dash.
                val methodName = method.name.substringBefore('-')
                val pkg = "${context.evaluator.getPackage(method)?.qualifiedName}."
                val uiCall = UI_PACKAGES.any { pkg.startsWith(it) }
                val textCall = uiCall && methodName in TEXT_FUNCTIONS
                val owner = method.containingClass?.qualifiedName
                // Not `in`: a key that maps to null (every string parameter) is still a text method.
                val stringCall = TEXT_METHODS.containsKey("$owner.$methodName")
                val positions = TEXT_METHODS["$owner.$methodName"]
                val parameters = method.parameterList.parameters
                for ((argument, parameter) in context.evaluator.computeArgumentMapping(node, method)) {
                    val name = parameter.name
                    val shown = when {
                        uiCall && name in TEXT_PARAMETERS -> true
                        pkg.startsWith(MATERIAL3) && name in MATERIAL3_TEXT_PARAMETERS -> true
                        textCall -> name == "text"
                        // These take the text as a string parameter: every one, or the
                        // positions listed (the platform's compiled parameters carry no names).
                        stringCall ->
                            parameter.type.canonicalText in STRING_TYPES &&
                                (positions == null || parameters.indexOf(parameter) in positions)
                        else -> false
                    }
                    if (shown && isLiteralText(argument)) report(context, argument, name)
                }
            }

            override fun visitBinaryExpression(node: UBinaryExpression) {
                if (node.operator != UastBinaryOperator.ASSIGN) return
                val name = assignedName(node.leftOperand) ?: return
                if (name in SEMANTICS_PROPERTIES && isLiteralText(node.rightOperand)) {
                    report(context, node.rightOperand, name)
                }
            }
        }
    }

    private fun report(context: JavaContext, argument: UExpression, name: String) {
        context.report(
            ISSUE,
            argument,
            context.getLocation(argument),
            "Literal text for `$name`: use a string resource",
        )
    }

    /** The property name an assignment's left side names, qualified or not. */
    private fun assignedName(target: UExpression): String? =
        when (val e = target.skipParenthesizedExprDown()) {
            is USimpleNameReferenceExpression -> e.identifier
            is UQualifiedReferenceExpression -> assignedName(e.selector)
            else -> null
        }

    /** True when [expression] is a string that carries literal characters. */
    private fun isLiteralText(expression: UExpression): Boolean {
        val type = expression.getExpressionType()?.canonicalText
        if (type != null && type != "java.lang.String") return false
        return when (val e = expression.skipParenthesizedExprDown()) {
            is ULiteralExpression -> (e.value as? String)?.isNotBlank() == true
            // String templates and concatenations.
            is UPolyadicExpression -> e.operands.any(::isLiteralText)
            is UIfExpression -> listOfNotNull(e.thenExpression, e.elseExpression).any(::isLiteralText)
            is USwitchExpression ->
                e.body.expressions.filterIsInstance<USwitchClauseExpressionWithBody>().any { clause ->
                    clause.body.expressions.lastOrNull()?.let(::isLiteralText) == true
                }
            // A branch written as a block yields its last expression.
            is UBlockExpression -> e.expressions.lastOrNull()?.let(::isLiteralText) == true
            is UExpressionList -> e.expressions.lastOrNull()?.let(::isLiteralText) == true
            is UYieldExpression -> e.expression?.let(::isLiteralText) == true
            else -> false
        }
    }

    companion object {
        private const val EXEMPT_FILE = "/com/voria/umsh/designsystem/Glyphs.kt"

        /** Owners whose parameter names are trusted to mean shown text. */
        private val UI_PACKAGES = listOf(
            "androidx.compose.material3.",
            "androidx.compose.foundation.",
            "androidx.compose.ui.",
            "com.voria.umsh.",
        )
        private val TEXT_FUNCTIONS = setOf("Text", "BasicText")
        private val TEXT_PARAMETERS = setOf(
            "contentDescription",
            "label",
            "placeholder",
            "title",
            "onClickLabel",
            "onLongClickLabel",
            "stateDescription",
        )

        /**
         * `SnackbarHostState.showSnackbar`'s text. Matched on Material 3 only:
         * `message` is a log or exception message almost everywhere else.
         */
        private const val MATERIAL3 = "androidx.compose.material3."
        private val MATERIAL3_TEXT_PARAMETERS = setOf("message", "actionLabel")

        /**
         * Calls, as `owner.method` (a constructor as `owner.Name`), whose string
         * parameters are shown text: every one (null), or those at the positions
         * given, where the others are data (a clipboard's copied text).
         */
        private val TEXT_METHODS: Map<String, Set<Int>?> = buildMap {
            put("androidx.compose.ui.text.AnnotatedString.AnnotatedString", null)
            put("androidx.compose.ui.text.AnnotatedString.Builder.append", null)
            put("android.widget.Toast.makeText", null)
            put("android.content.Intent.createChooser", setOf(1))
            put("android.content.ClipData.newPlainText", setOf(0))
            val compat = "androidx.core.app.NotificationCompat"
            for (setter in listOf("setContentTitle", "setContentText", "setSubText", "setTicker", "setContentInfo", "setSettingsText")) {
                put("$compat.Builder.$setter", null)
                put("android.app.Notification.Builder.$setter", null)
            }
            for (style in listOf("BigTextStyle", "InboxStyle")) {
                put("$compat.$style.setBigContentTitle", null)
                put("$compat.$style.setSummaryText", null)
            }
            put("$compat.BigTextStyle.bigText", null)
            put("$compat.InboxStyle.addLine", null)
            put("$compat.MessagingStyle.setConversationTitle", null)
            put("$compat.Action.Builder.Builder", null)
            put("androidx.core.app.NotificationChannelCompat.Builder.setName", null)
            put("androidx.core.app.NotificationChannelCompat.Builder.setDescription", null)
            put("androidx.core.app.RemoteInput.Builder.setLabel", null)
            put("android.app.NotificationChannel.NotificationChannel", setOf(1))
            put("android.app.NotificationChannel.setName", null)
            put("android.app.NotificationChannel.setDescription", null)
        }
        private val STRING_TYPES = setOf("java.lang.String", "java.lang.CharSequence")
        private val SEMANTICS_PROPERTIES = setOf("contentDescription", "stateDescription", "paneTitle")

        @JvmField
        val ISSUE: Issue = Issue.create(
            id = "ComposeLiteralText",
            briefDescription = "Literal text in Compose code",
            explanation = """
                Every string the user sees or hears is a string resource, so it can be \
                translated and reviewed. Use `stringResource`, `pluralStringResource` or a \
                resource read through `Context`. Non-linguistic glyphs go in `Glyphs.kt`.
                """,
            category = Category.I18N,
            priority = 7,
            severity = Severity.ERROR,
            implementation = Implementation(ComposeLiteralTextDetector::class.java, Scope.JAVA_FILE_SCOPE),
        )
    }
}
