package com.voria.umsh.lint

import com.android.tools.lint.detector.api.Category
import com.android.tools.lint.detector.api.Detector
import com.android.tools.lint.detector.api.Implementation
import com.android.tools.lint.detector.api.Issue
import com.android.tools.lint.detector.api.JavaContext
import com.android.tools.lint.detector.api.Scope
import com.android.tools.lint.detector.api.Severity
import com.android.tools.lint.detector.api.SourceCodeScanner
import com.intellij.psi.PsiMethod
import org.jetbrains.uast.UCallExpression
import org.jetbrains.uast.UMethod
import org.jetbrains.uast.evaluateString
import org.jetbrains.uast.getParentOfType
import org.jetbrains.uast.skipParenthesizedExprDown

/**
 * Flags `joinToString` with a literal separator that is not whitespace, in
 * the app's screens (`features/`) and design system (`designsystem/`): a list
 * the user reads or hears is joined by ICU's `ListFormatter` (the app's
 * `ListJoin`), whose separators and conjunctions follow the language. The
 * twin of iOS's "no `joined`" rule.
 *
 * Identifiers have fixed separators (a MAC's colons, an IPv4 address's
 * dots): they are formatted inside a function annotated `@IdentifierFormat`,
 * which this check skips. Anything else that is never shown (a key) takes a
 * `@Suppress` with its reason.
 */
class JoinedWithSeparatorDetector : Detector(), SourceCodeScanner {
    override fun getApplicableMethodNames(): List<String> = listOf("joinToString")

    override fun visitMethodCall(context: JavaContext, node: UCallExpression, method: PsiMethod) {
        val path = context.file.invariantSeparatorsPath
        if (SCOPES.none { path.contains(it) }) return
        if (!context.evaluator.getPackage(method)?.qualifiedName.orEmpty().startsWith("kotlin.collections")) return
        val separator = context.evaluator.computeArgumentMapping(node, method).entries
            .firstOrNull { (_, parameter) -> parameter.name == "separator" }?.key
        val text = if (separator == null) {
            // Left out, the separator is the standard library's default: a literal ", ".
            if (method.parameterList.parameters.none { it.name == "separator" }) return
            DEFAULT_SEPARATOR
        } else {
            // A Kotlin string literal is a template of literal parts; one with a value in it is not a literal.
            separator.skipParenthesizedExprDown().evaluateString() ?: return
        }
        if (text.isBlank()) return
        var owner = node.getParentOfType<UMethod>(strict = true)
        while (owner != null) {
            if (owner.uAnnotations.any { it.qualifiedName?.endsWith(".$ANNOTATION") == true }) return
            owner = owner.getParentOfType<UMethod>(strict = true)
        }
        context.report(
            ISSUE,
            node,
            if (separator != null) context.getLocation(separator) else context.getCallLocation(node, includeReceiver = false, includeArguments = true),
            "A list joined with `\"$text\"`: join shown text with `ListJoin`, or format an identifier in an `@$ANNOTATION` function",
        )
    }

    companion object {
        private const val ANNOTATION = "IdentifierFormat"
        private const val DEFAULT_SEPARATOR = ", "
        private val SCOPES = listOf("/com/voria/umsh/features/", "/com/voria/umsh/designsystem/")

        @JvmField
        val ISSUE: Issue = Issue.create(
            id = "JoinedWithSeparator",
            briefDescription = "A list joined with a literal separator",
            explanation = """
                A list the user reads or hears is joined in the reader's language: commas, \
                spacing and the conjunction differ between languages. Use `ListJoin` (ICU's \
                `ListFormatter`). An identifier with fixed separators is formatted in a function \
                annotated `@IdentifierFormat`.
                """,
            category = Category.I18N,
            priority = 6,
            severity = Severity.ERROR,
            implementation = Implementation(JoinedWithSeparatorDetector::class.java, Scope.JAVA_FILE_SCOPE),
        )
    }
}
