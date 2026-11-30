package com.voria.umsh.lint

import com.android.tools.lint.checks.infrastructure.LintDetectorTest
import com.android.tools.lint.checks.infrastructure.TestFile
import com.android.tools.lint.detector.api.Detector
import com.android.tools.lint.detector.api.Issue

class RawAlertDialogDetectorTest : LintDetectorTest() {
    override fun getDetector(): Detector = RawAlertDialogDetector()

    override fun getIssues(): List<Issue> = listOf(RawAlertDialogDetector.ISSUE)

    private val material3Stubs: TestFile = kotlin(
        """
        package androidx.compose.material3

        fun AlertDialog(onDismissRequest: () -> Unit, confirmButton: () -> Unit) {}
        fun BasicAlertDialog(onDismissRequest: () -> Unit, content: () -> Unit) {}
        """,
    ).indented()

    private val otherDialog: TestFile = kotlin(
        """
        package com.example.dialogs

        fun AlertDialog(onDismissRequest: () -> Unit) {}
        """,
    ).indented()

    fun testMaterialDialogsOutsideTheDesignSystemAreFlagged() {
        lint().files(
            material3Stubs,
            kotlin(
                """
                package com.voria.umsh.features

                import androidx.compose.material3.AlertDialog
                import androidx.compose.material3.BasicAlertDialog

                fun Screen() {
                    AlertDialog(onDismissRequest = {}, confirmButton = {})
                    BasicAlertDialog(onDismissRequest = {}) {}
                }
                """,
            ).indented(),
        ).run().expect(
            """
            src/com/voria/umsh/features/test.kt:7: Error: AlertDialog outside the design system: use UmshAlertDialog [RawAlertDialog]
                AlertDialog(onDismissRequest = {}, confirmButton = {})
                ~~~~~~~~~~~
            src/com/voria/umsh/features/test.kt:8: Error: BasicAlertDialog outside the design system: use UmshAlertDialog [RawAlertDialog]
                BasicAlertDialog(onDismissRequest = {}) {}
                ~~~~~~~~~~~~~~~~
            2 errors
            """,
        )
    }

    fun testTheDesignSystemAndOtherDialogsAreClean() {
        lint().files(
            material3Stubs,
            otherDialog,
            kotlin(
                "src/main/kotlin/com/voria/umsh/designsystem/UmshAlertDialog.kt",
                """
                package com.voria.umsh.designsystem

                import androidx.compose.material3.AlertDialog

                fun UmshAlertDialog() {
                    AlertDialog(onDismissRequest = {}, confirmButton = {})
                }
                """,
            ).indented(),
            kotlin(
                """
                package com.voria.umsh.features

                import com.example.dialogs.AlertDialog

                fun Screen() {
                    AlertDialog(onDismissRequest = {})
                }
                """,
            ).indented(),
        ).run().expectClean()
    }
}
