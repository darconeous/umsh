package com.voria.umsh.features.settings

import android.app.Application
import android.net.Uri
import android.os.Build
import android.os.Process
import android.os.SystemClock
import androidx.core.content.FileProvider
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.voria.umsh.BuildConfig
import com.voria.umsh.R
import com.voria.umsh.app.AppPaths
import com.voria.umsh.core.mobileApiVersion
import com.voria.umsh.services.diagnostics.DiagnosticsExport
import com.voria.umsh.services.diagnostics.DiagnosticsHeader
import com.voria.umsh.services.diagnostics.ExitReasons
import com.voria.umsh.services.diagnostics.LogEntry
import com.voria.umsh.services.diagnostics.NativeCrash
import com.voria.umsh.services.diagnostics.SystemLogReader
import com.voria.umsh.services.mobilecore.AppLog
import com.voria.umsh.services.radio.RadioSnapshot
import java.time.ZoneId
import java.util.Locale
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Diagnostics (`settings.svg` 7 as redrawn, P4-D14): the system log's lines
 * for this app (P4-D15), and the export Share diagnostics hands to the
 * Sharesheet. [radio] is the companion's snapshot, read when an export is
 * written.
 */
class DiagnosticsViewModel(
    private val application: Application,
    private val radio: StateFlow<RadioSnapshot?>,
    private val reader: SystemLogReader = SystemLogReader(),
    /** The newest native crash among the exits Android kept, if any (P5-D39). */
    private val nativeCrash: () -> NativeCrash? = { NativeCrash.last(application) },
) : ViewModel() {
    sealed interface Read {
        data object Reading : Read

        data class Lines(val entries: List<LogEntry>) : Read

        data object Unreadable : Read
    }

    private val _read = MutableStateFlow<Read>(Read.Reading)
    val read: StateFlow<Read> = _read.asStateFlow()

    private val _refreshing = MutableStateFlow(false)

    /** A pull to refresh is reading; the lines already read stay shown. */
    val refreshing: StateFlow<Boolean> = _refreshing.asStateFlow()

    private val _sharing = MutableStateFlow(false)
    val sharing: StateFlow<Boolean> = _sharing.asStateFlow()

    private val shares = Channel<Uri>(Channel.BUFFERED)

    private val _shareFailure = MutableStateFlow<Throwable?>(null)

    /** Why the last export could not be written, until dismissed (D-8). */
    val shareFailure: StateFlow<Throwable?> = _shareFailure.asStateFlow()

    /** Each written export's content URI, once, for the Sharesheet. */
    val exports: Flow<Uri> = shares.receiveAsFlow()

    private var reading: Job? = null

    init {
        reload()
    }

    /** Read the log again; a pull keeps what is shown until the new lines arrive. */
    fun reload(pulled: Boolean = false) {
        reading?.cancel()
        if (pulled) _refreshing.value = true
        val job = viewModelScope.launch(start = CoroutineStart.LAZY) {
            _read.value = try {
                Read.Lines(withCrash(reader.read()))
            } catch (canceled: CancellationException) {
                throw canceled
            } catch (error: Exception) {
                AppLog.e(TAG, "log not read: ${error.javaClass.simpleName}")
                Read.Unreadable
            } finally {
                // A read canceled by a newer one leaves the newer one's pull showing.
                if (reading === coroutineContext[Job]) _refreshing.value = false
            }
        }
        reading = job
        job.start()
    }

    /** [lines] with the last native crash's, in time order, numbered again. */
    private suspend fun withCrash(lines: List<LogEntry>): List<LogEntry> {
        val crash = withContext(Dispatchers.IO) { nativeCrash() }?.entries().orEmpty()
        if (crash.isEmpty()) return lines
        return (lines + crash).sortedBy { it.timeMs }.mapIndexed { index, entry -> entry.copy(id = index) }
    }

    /** Writes the export of the lines read and hands its URI to [exports]. */
    fun share() {
        val entries = (_read.value as? Read.Lines)?.entries ?: return
        if (_sharing.value) return
        _sharing.value = true
        viewModelScope.launch {
            try {
                val now = System.currentTimeMillis()
                val uri = withContext(Dispatchers.IO) {
                    val header = DiagnosticsHeader.of(
                        app = appVersion,
                        android = androidVersion,
                        device = deviceDetail,
                        coreApi = mobileApiVersion(),
                        launchedMs = launchedMs(now),
                        exportedMs = now,
                        lastExit = ExitReasons.last(application),
                        radio = radio.value,
                    )
                    val name = application.getString(
                        R.string.diagnostics_file_name,
                        DiagnosticsExport.fileStamp(now, ZoneId.systemDefault()),
                    )
                    val file = DiagnosticsExport.write(DiagnosticsExport.text(header, entries), name, folder(application))
                    FileProvider.getUriForFile(application, authority(application), file)
                }
                shares.send(uri)
            } catch (canceled: CancellationException) {
                throw canceled
            } catch (error: Exception) {
                AppLog.e(TAG, "diagnostics not written: ${error.javaClass.simpleName}")
                _shareFailure.value = error
            } finally {
                _sharing.value = false
            }
        }
    }

    fun dismissShareFailure() {
        _shareFailure.value = null
    }

    companion object {
        private const val TAG = "umsh.diagnostics"

        /** The one folder the `FileProvider` exposes, which Start over empties. */
        fun folder(application: Application) = AppPaths.of(application).diagnosticsExports

        fun authority(application: Application) = "${application.packageName}.diagnostics"

        /** `0.1 (1)`. */
        val appVersion: String get() = "${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})"

        /** The release, as the Versions row shows it: `16`. */
        val androidRelease: String get() = Build.VERSION.RELEASE

        /** The export's: `16 (API 36, BP22.250325.006)`. */
        val androidVersion: String get() = "${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}, ${Build.ID})"

        /** The phone, as the Versions row shows it: `Google Pixel 9`, the maker said once. */
        val deviceName: String
            get() {
                val maker = Build.MANUFACTURER.replaceFirstChar { it.titlecase(Locale.ROOT) }
                val model = Build.MODEL
                return if (model.startsWith(maker, ignoreCase = true)) model else "$maker $model"
            }

        /** The export's: the name and the device's code name, `Google Pixel 9 (tokay)`. */
        val deviceDetail: String get() = "$deviceName (${Build.DEVICE})"

        /** When this process started, on the wall clock. */
        fun launchedMs(nowMs: Long): Long = nowMs - (SystemClock.elapsedRealtime() - Process.getStartElapsedRealtime())
    }
}
