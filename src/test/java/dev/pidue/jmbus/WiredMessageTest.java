/**
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
package dev.pidue.jmbus;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.math.BigDecimal;
import java.util.Calendar;
import java.util.Date;
import java.util.GregorianCalendar;

import org.junit.jupiter.api.Test;

class WiredMessageTest {

    private static final String VOLUME = "0c13 45230100"; // 12.345 m3

    private static DataRecord only(String record) throws Exception {
        VariableDataStructure data = Frames.decodeWired(record);
        assertEquals(1, data.getDataRecords().size());
        return data.getDataRecords().get(0);
    }

    @Test
    void readsTheMeterAndItsRecords() throws Exception {
        VariableDataStructure data = Frames.decodeWired(VOLUME + "0406 0a000000");

        assertEquals("12345678", data.getSecondaryAddress().getDeviceId().toString());
        assertEquals("TST", data.getSecondaryAddress().getManufacturerId());
        assertEquals(0x72, data.getCiField());
        assertEquals(2, data.getDataRecords().size());
        assertEquals(DataRecord.Description.VOLUME, data.getDataRecords().get(0).getDescription());
        assertEquals(new BigDecimal("12.345"), data.getDataRecords().get(0).getScaledDecimalValue());
        assertEquals(-1, data.getTruncatedAt());
        assertNull(data.getTruncationCause());
    }

    @Test
    void refusesEveryFrameWithOneDamagedByte() throws Exception {
        byte[] good = Frames.wired(VOLUME);
        MBusMessage.decode(good, good.length);

        for (int i = 4; i < good.length - 1; i++) {
            byte[] damaged = good.clone();
            damaged[i] ^= 0x01;
            assertThrows(IOException.class, () -> MBusMessage.decode(damaged, damaged.length), "byte " + i);
        }
    }

    @Test
    void scalesWithoutRoundingErrors() throws Exception {
        DataRecord volume = only("0415 0db52500"); // 2471181 * 0.1 m3
        assertEquals(new BigDecimal("247118.1"), volume.getScaledDecimalValue());

        for (int raw = 0; raw < 3000; raw++) {
            DataRecord record = only(String.format("0213 %02x%02x", raw & 0xff, raw >> 8)); // 0.001 m3
            assertEquals(Double.parseDouble(BigDecimal.valueOf(raw, 3).toString()), record.getScaledDataValue());
        }
    }

    @Test
    void scalesANegativeBcdAndAFloat() throws Exception {
        assertEquals(new BigDecimal("-2.5"), only("0a66 25f0").getScaledDecimalValue());
        assertEquals(0, new BigDecimal("0.1").compareTo(only("0516 cdcccc3d").getScaledDecimalValue()));
        assertEquals(0.1, only("0516 cdcccc3d").getScaledDataValue());
    }

    @Test
    void aFloatThatIsNotANumberHasNoDecimal() throws Exception {
        DataRecord record = only("0516 0000c07f");
        assertNull(record.getScaledDecimalValue());
        assertTrue(record.getScaledDataValue().isNaN());
    }

    @Test
    void theSummerTimeBitDoesNotMoveTheDate() throws Exception {
        Date wallTime = new GregorianCalendar(2026, Calendar.JULY, 15, 10, 26).getTime();

        DataRecord summer = only("046d 1a8a4f37");
        assertTrue(summer.isSummerTime());
        assertEquals(wallTime.getTime() / 1000, ((Date) summer.getDataValue()).getTime() / 1000);

        DataRecord notSaid = only("046d 1a0a4f37");
        assertFalse(notSaid.isSummerTime());
        assertEquals(wallTime.getTime() / 1000, ((Date) notSaid.getDataValue()).getTime() / 1000);
    }

    @Test
    void keepsTheBytesOfAVariableLengthField() throws Exception {
        assertArrayEquals(Frames.hex("01ff80fe"), only("0d78 04 01ff80fe").getVariableData());
        assertNull(only(VOLUME).getVariableData());
    }

    @Test
    void aRecordThatRunsPastTheFrameKeepsTheOnesBeforeIt() throws Exception {
        VariableDataStructure data = Frames.decodeWired(VOLUME + "0d13 b5 04001a");

        assertEquals(1, data.getDataRecords().size());
        assertEquals(6, data.getTruncatedAt());
        assertTrue(data.getTruncationCause() != null);
    }

    @Test
    void aMakersRecordWithNoLengthByteIsManufacturerData() throws Exception {
        VariableDataStructure data = Frames.decodeWired(VOLUME + "0d7f b504001a");

        assertEquals(1, data.getDataRecords().size());
        assertEquals(-1, data.getTruncatedAt());
        // without the checksum and the stop byte
        assertArrayEquals(Frames.hex("b504001a"), data.getManufacturerData());
    }

    @Test
    void manufacturerDataEndsBeforeTheChecksum() throws Exception {
        assertArrayEquals(Frames.hex("a1a2a3"), Frames.decodeWired(VOLUME + "0f a1a2a3").getManufacturerData());
    }
}
