package com.voria.umsh.lint

import com.android.tools.lint.checks.infrastructure.LintDetectorTest
import com.android.tools.lint.checks.infrastructure.TestFile
import com.android.tools.lint.detector.api.Detector
import com.android.tools.lint.detector.api.Issue

class JoinedWithSeparatorDetectorTest : LintDetectorTest() {
    override fun getDetector(): Detector = JoinedWithSeparatorDetector()

    override fun getIssues(): List<Issue> = listOf(JoinedWithSeparatorDetector.ISSUE)

    private val annotation: TestFile = kotlin(
        """
        package com.voria.umsh.designsystem

        @Target(AnnotationTarget.FUNCTION)
        annotation class IdentifierFormat
        """,
    ).indented()

    fun testLiteralAndDefaultSeparatorsInScreensAreFlagged() {
        lint().files(
            kotlin(
                """
                package com.voria.umsh.features

                fun cities(names: List<String>): String = names.joinToString(", ")
                fun spoken(parts: List<String>): String = parts.joinToString(separator = "; ") { it }
                fun defaulted(names: List<String>): String = names.joinToString()
                fun transformed(names: List<String>): String = names.joinToString { it.trim() }
                """,
            ).indented(),
        ).run().expect(
            """
            src/com/voria/umsh/features/test.kt:3: Error: A list joined with ", ": join shown text with ListJoin, or format an identifier in an @IdentifierFormat function [JoinedWithSeparator]
            fun cities(names: List<String>): String = names.joinToString(", ")
                                                                         ~~~~
            src/com/voria/umsh/features/test.kt:4: Error: A list joined with "; ": join shown text with ListJoin, or format an identifier in an @IdentifierFormat function [JoinedWithSeparator]
            fun spoken(parts: List<String>): String = parts.joinToString(separator = "; ") { it }
                                                                                     ~~~~
            src/com/voria/umsh/features/test.kt:5: Error: A list joined with ", ": join shown text with ListJoin, or format an identifier in an @IdentifierFormat function [JoinedWithSeparator]
            fun defaulted(names: List<String>): String = names.joinToString()
                                                               ~~~~~~~~~~~~~~
            src/com/voria/umsh/features/test.kt:6: Error: A list joined with ", ": join shown text with ListJoin, or format an identifier in an @IdentifierFormat function [JoinedWithSeparator]
            fun transformed(names: List<String>): String = names.joinToString { it.trim() }
                                                                 ~~~~~~~~~~~~~~~~~~~~~~~~~~
            4 errors
            """,
        )
    }

    fun testWhitespaceIdentifiersSuppressionsAndOtherPackagesAreClean() {
        lint().files(
            annotation,
            kotlin(
                """
                package com.voria.umsh.designsystem

                fun lines(parts: List<String>): String = parts.joinToString("\n") + parts.joinToString("") + parts.joinToString(" ")

                @IdentifierFormat
                fun mac(octets: List<Int>): String = octets.joinToString(":") { it.toString(16) }

                @IdentifierFormat
                fun ipv6(groups: List<Int>): String {
                    val text = { range: IntRange -> range.joinToString(":") { groups[it].toString(16) } }
                    return text(0..7)
                }

                @Suppress("JoinedWithSeparator") // A cache key, never shown.
                fun key(parts: List<String>): String = parts.joinToString("|")
                """,
            ).indented(),
            kotlin(
                """
                package com.voria.umsh.services

                fun log(parts: List<String>): String = parts.joinToString(", ")
                """,
            ).indented(),
        ).run().expectClean()
    }
}
