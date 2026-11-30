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

/**
 * Flags Material 3's `AlertDialog` and `BasicAlertDialog` outside the design
 * system. Every dialog goes through `UmshAlertDialog`, whose body scrolls, so
 * its buttons stay on screen at large text and in landscape.
 */
class RawAlertDialogDetector : Detector(), SourceCodeScanner {
    override fun getApplicableMethodNames(): List<String> = NAMES.toList()

    override fun visitMethodCall(context: JavaContext, node: UCallExpression, method: PsiMethod) {
        if (context.file.invariantSeparatorsPath.contains(DESIGN_SYSTEM)) return
        if (context.evaluator.getPackage(method)?.qualifiedName != MATERIAL3) return
        context.report(
            ISSUE,
            node,
            context.getLocation(node.methodIdentifier ?: node),
            "`${method.name.substringBefore('-')}` outside the design system: use `UmshAlertDialog`",
        )
    }

    companion object {
        private const val MATERIAL3 = "androidx.compose.material3"
        private const val DESIGN_SYSTEM = "/com/voria/umsh/designsystem/"
        private val NAMES = setOf("AlertDialog", "BasicAlertDialog")

        @JvmField
        val ISSUE: Issue = Issue.create(
            id = "RawAlertDialog",
            briefDescription = "Material dialog outside the design system",
            explanation = """
                Dialogs go through `UmshAlertDialog`, whose body scrolls so the buttons stay \
                reachable at large text sizes and in landscape.
                """,
            category = Category.A11Y,
            priority = 6,
            severity = Severity.ERROR,
            implementation = Implementation(RawAlertDialogDetector::class.java, Scope.JAVA_FILE_SCOPE),
        )
    }
}
