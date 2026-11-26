package com.voria.umsh.services.radio

import java.util.Collections
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The bridge lifted out of [RadioDriverAdapter] for administrative sessions
 * too: the driver's calls reach the transport on its executor, in order,
 * and a call carried out before the transport adopts them is dropped. The
 * companion's own behavior after the lift is [RadioDriverAdapterCloseTest]'s
 * and the attach tests'.
 */
class DriverLinkBridgeTest {
    private class Recording(private val executor: DriverExecutor) : DriverLinkCalls {
        val calls: MutableList<String> = Collections.synchronizedList(mutableListOf())
        var offExecutor = false

        private fun record(call: String) {
            if (!executor.onExecutor) offExecutor = true
            calls += call
        }

        override fun send(frame: ByteArray, rawTransactionId: UByte?) = record("send ${frame.size} $rawTransactionId")

        override fun resetFraming() = record("resetFraming")

        override fun invalidate(retry: Boolean) = record("invalidate $retry")

        override fun didAttach() = record("didAttach")

        override fun didReportName(name: String) = record("name $name")

        override fun abandonBinding() = record("abandonBinding")

        override fun didEnterDfu() = record("didEnterDfu")
    }

    @Test
    fun callsReachTheTransportOnItsExecutorInOrder() = runBlocking {
        val executor = DriverExecutor("test")
        val bridge = DriverLinkBridge(executor)
        val target = Recording(executor)
        bridge.send(byteArrayOf(1), null)
        executor.run { }
        bridge.adopt(target)
        bridge.send(byteArrayOf(1, 2), 7u)
        bridge.resetFraming()
        bridge.didReportName("Spencer Butte")
        bridge.didAttach()
        bridge.abandonBinding()
        bridge.didEnterDfu()
        bridge.invalidate(false)
        executor.run { }
        assertEquals(
            listOf(
                "send 2 7", "resetFraming", "name Spencer Butte", "didAttach", "abandonBinding", "didEnterDfu",
                "invalidate false",
            ),
            target.calls,
        )
        assertTrue("every call on the executor", !target.offExecutor)
        executor.run { executor.shutdown() }
        // Shut down: later calls are dropped, never thrown.
        bridge.resetFraming()
        assertEquals(7, target.calls.size)
    }
}
