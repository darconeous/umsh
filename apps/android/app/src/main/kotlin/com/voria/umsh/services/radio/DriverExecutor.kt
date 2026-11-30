package com.voria.umsh.services.radio

import com.voria.umsh.services.mobilecore.AppLog
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import kotlin.coroutines.resume
import kotlinx.coroutines.suspendCancellableCoroutine

/**
 * The one thread a radio transport runs on: every driver callback hops to
 * it ([DriverLinkBridge]), and so does every platform callback (sockets,
 * GATT, broadcasts). No lock ever covers a call into the driver or the
 * platform. Shared by the companion's transports ([RadioDriverAdapter])
 * and administrative sessions ([AdministrativeBleSession]).
 */
class DriverExecutor(private val name: String) : LinkScheduler {
    @Volatile
    private var thread: Thread? = null

    private val executor = ScheduledThreadPoolExecutor(1) { runnable ->
        Thread(runnable, name).apply { isDaemon = true }.also { thread = it }
    }.apply {
        removeOnCancelPolicy = true
        executeExistingDelayedTasksAfterShutdownPolicy = false
    }

    /** Run [block] on the executor; false once it has shut down. */
    fun tryPost(block: () -> Unit): Boolean = try {
        executor.execute { guarded(block) }
        true
    } catch (_: RejectedExecutionException) {
        false
    }

    override fun post(block: () -> Unit) {
        tryPost(block)
    }

    override fun schedule(delayMs: Long, block: () -> Unit) {
        try {
            executor.schedule({ guarded(block) }, delayMs, TimeUnit.MILLISECONDS)
        } catch (_: RejectedExecutionException) {
            // Shut down: nothing more is scheduled.
        }
    }

    /** Run [block] on the executor and wait for it; returns at once once shut down. */
    suspend fun run(block: () -> Unit) {
        suspendCancellableCoroutine { continuation ->
            val posted = tryPost {
                try {
                    block()
                } finally {
                    continuation.resume(Unit)
                }
            }
            if (!posted) continuation.resume(Unit)
        }
    }

    val onExecutor: Boolean get() = Thread.currentThread() === thread

    fun check() {
        check(onExecutor) { "off the $name executor" }
    }

    /**
     * Nothing queued or delayed runs from here on; call it from the
     * executor, last, or from anywhere before anything was posted.
     */
    fun shutdown() {
        executor.shutdown()
    }

    val isShutdown: Boolean get() = executor.isShutdown

    private fun guarded(block: () -> Unit) {
        try {
            block()
        } catch (error: Exception) {
            AppLog.e(TAG, "$name task failed: ${error.javaClass.simpleName}")
        }
    }

    private companion object {
        const val TAG = "umsh.radio"
    }
}
