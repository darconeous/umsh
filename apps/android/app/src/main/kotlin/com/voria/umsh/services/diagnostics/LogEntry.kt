package com.voria.umsh.services.diagnostics

/**
 * One line of this app's system log, as `logcat` returns it. Private
 * values are absent in release builds: they are never written (P4-D14).
 */
data class LogEntry(
    /** Its place in the read, oldest first. */
    val id: Int,
    /** When it was logged, in milliseconds since the epoch. */
    val timeMs: Long,
    /** The process that logged it: a line from an earlier process of this app has another. */
    val pid: Int,
    val level: Level,
    val tag: String,
    val message: String,
) {
    /** Android's log priorities, with the words the export writes. */
    enum class Level(val word: String) {
        Verbose("verbose"),
        Debug("debug"),
        Info("info"),
        Warn("warn"),
        Error("error"),
        Fatal("fatal"),
        ;

        val isError: Boolean get() = this == Error || this == Fatal

        companion object {
            /** `android.util.Log`'s priorities: 2 verbose … 7 assert, read as fatal. */
            fun of(priority: Int): Level = when {
                priority <= 2 -> Verbose
                priority == 3 -> Debug
                priority == 4 -> Info
                priority == 5 -> Warn
                priority == 6 -> Error
                else -> Fatal
            }
        }
    }
}
