package com.voria.umsh.services.mobilecore

import com.voria.umsh.core.MobileMeetAskEndRecord
import com.voria.umsh.core.MobileMeetDeviceRecord
import com.voria.umsh.core.MobileMeetEnd
import com.voria.umsh.core.MobileMeetExchange
import com.voria.umsh.core.MobileMeetStateRecord
import com.voria.umsh.models.MeetAskEnd
import com.voria.umsh.models.MeetDevice
import com.voria.umsh.models.MeetEnd
import com.voria.umsh.models.MeetExchange
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * [RecordMapping.meet] maps the core's exchange as it stands: every asker
 * marked and listed, this phone's own exchange beside them, and how its
 * last ask ended, with nothing folded into a single asker.
 */
class MeetMappingTest {
    private fun device(id: Int, asks: Boolean = false, nearness: Int? = null) = MobileMeetDeviceRecord(
        id = id.toUInt(),
        model = 0x0101u,
        colorRgb = 0x3A7BD5u,
        nearness = nearness?.toUByte(),
        asks = asks,
    )

    private fun record(
        exchange: MobileMeetExchange,
        devices: List<MobileMeetDeviceRecord>,
        device: MobileMeetDeviceRecord? = null,
        askEnded: MobileMeetAskEndRecord? = null,
    ) = MobileMeetStateRecord(
        ownColorRgb = 0xE0457Bu,
        devices = devices,
        device = device,
        exchange = exchange,
        askers = devices.filter { it.asks }.map { it.id },
        askEnded = askEnded,
    )

    @Test
    fun askersStayListedBesideAnIdleExchange() {
        val meet = RecordMapping.meet(record(MobileMeetExchange.Idle, listOf(device(1), device(2, asks = true), device(3, asks = true, nearness = 3))))
        assertEquals(MeetExchange.Idle, meet.exchange)
        assertNull("no device is offered in their place", meet.device)
        assertEquals(listOf(false, true, true), meet.devices.map { it.asks })
        assertEquals(listOf(2L, 3L), meet.askers)
        assertEquals(MeetDevice(3, 0x0101, 0x3A7BD5, 3, asks = true), meet.devices[2])
        assertEquals(0xE0457B, meet.ownColorRgb)
    }

    @Test
    fun anAskOfThisPhonesKeepsItsAskersToo() {
        val asked = device(1)
        val meet = RecordMapping.meet(record(MobileMeetExchange.Asking(asked), listOf(asked, device(2, asks = true)), device = asked))
        assertEquals(MeetExchange.Asking(MeetDevice(1, 0x0101, 0x3A7BD5, null)), meet.exchange)
        assertEquals(listOf(2L), meet.askers)
        assertEquals(1L, meet.device?.id)
    }

    @Test
    fun anAskEndCarriesItsDeviceReasonAndSeq() {
        val gone = device(7)
        val meet = RecordMapping.meet(
            record(
                MobileMeetExchange.Idle,
                emptyList(),
                askEnded = MobileMeetAskEndRecord(gone, MobileMeetEnd.BUSY, 4_000_000_000u),
            ),
        )
        assertEquals(MeetAskEnd(MeetDevice(7, 0x0101, 0x3A7BD5, null), MeetEnd.Busy, 4_000_000_000L), meet.askEnded)
        assertNull(RecordMapping.meet(record(MobileMeetExchange.Idle, emptyList())).askEnded)
    }
}
