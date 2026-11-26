package com.voria.umsh.services.map

import android.content.Context
import com.voria.umsh.services.mobilecore.AppLog
import java.io.File
import kotlin.coroutines.resume
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import org.maplibre.android.offline.OfflineManager

/**
 * MapLibre's ambient tile cache (its default, up to 50 MB in the app's
 * files): a record of the places the map has shown. Start over clears it
 * (P4-D13); nothing else does.
 */
fun interface TileCache {
    /** True when nothing cached is left. */
    suspend fun clear(): Boolean

    companion object {
        /** Nothing cached, ever: hosts that draw no map (tests). */
        val None = TileCache { true }

        /**
         * The app's cache. With MapLibre running, it clears its own
         * database; with it never loaded in this process, the database's
         * files go, so a Start over never loads `libmaplibre.so` to do it.
         */
        fun of(context: Context): TileCache = TileCache {
            val app = context.applicationContext
            if (MapLibreInit.started) {
                withContext(Dispatchers.Main) {
                    suspendCancellableCoroutine { done ->
                        OfflineManager.getInstance(app).clearAmbientCache(
                            object : OfflineManager.FileSourceCallback {
                                override fun onSuccess() = done.resume(true)

                                override fun onError(message: String) {
                                    AppLog.w(TAG, "tile cache not cleared")
                                    done.resume(false)
                                }
                            },
                        )
                    }
                }
            } else {
                withContext(Dispatchers.IO) {
                    val files = app.filesDir.listFiles { file -> file.name.startsWith(DATABASE) }.orEmpty()
                    files.map(File::delete).all { it }
                }
            }
        }

        /** MapLibre's cache database in the app's files, with its journal. */
        private const val DATABASE = "mbgl-offline.db"
        private const val TAG = "umsh.map"
    }
}
