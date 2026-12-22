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

import java.math.BigDecimal;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.Test;

import dev.pidue.jmbus.DecodingException.Reason;
import dev.pidue.jmbus.MessagePart.Kind;
import dev.pidue.jmbus.wireless.WMBusMessage;

/** Where the decoder says it read each byte, and why it says it could not. */
class MessagePartsTest {

    private static final byte[] KEY = Frames.hex("000102030405060708090a0b0c0d0e0f");
    private static final String VOLUME = "0c13 45230100"; // 12.345 m3
    private static final String BLOCK = "2f2f 0c13 45230100 2f2f2f2f2f2f2f2f";

    private static VariableDataStructure wireless(String afterLinkLayer, byte[] key) throws Exception {
        SecondaryAddress address = SecondaryAddress.newFromWMBusHeader(Frames.hex(Frames.RADIO_ADDRESS), 0);
        Map<SecondaryAddress, byte[]> keys = key == null ? Collections.emptyMap()
                : Collections.singletonMap(address, key);
        return WMBusMessage.decode(Frames.wireless(Frames.hex(afterLinkLayer)), null, keys).getVariableDataResponse();
    }

    private static VariableDataStructure decoded(String afterLinkLayer, byte[] key) throws Exception {
        VariableDataStructure data = wireless(afterLinkLayer, key);
        data.decode();
        return data;
    }

    private static String said(List<MessagePart> parts) {
        return parts.stream().map(p -> p.getKind() + "@" + p.getOffset() + "+" + p.getLength())
                .collect(Collectors.joining(" "));
    }

    private static String cipher(String mode, byte[] iv, String plain) throws Exception {
        Cipher cipher = Cipher.getInstance(mode);
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(KEY, "AES"), new IvParameterSpec(iv));
        return HexUtils.bytesToHex(cipher.doFinal(Frames.hex(plain)));
    }

    private static String mode5() throws Exception {
        return cipher("AES/CBC/NoPadding", Frames.hex(Frames.RADIO_ADDRESS, "9292929292929292"), BLOCK);
    }

    private static Reason refusal(VariableDataStructure data) {
        return assertThrows(DecodingException.class, data::decode).getReason();
    }

    @Test
    void aPayloadThatWasNotEncryptedIsAtItsPlaceInTheMessage() throws Exception {
        VariableDataStructure data = decoded("7a 92 10 0000 2f2f" + VOLUME + "0d78 02 4142 0f a1a2", null);

        assertEquals("CI_FIELD@10+1 ACCESS_NUMBER@11+1 STATUS@12+1 CONFIGURATION_FIELD@13+2",
                said(data.getMessageParts()));
        assertEquals("FILLER@15+2 RECORD@17+6 RECORD@23+5 MANUFACTURER_DATA@28+3", said(data.getPayloadParts()));
        assertFalse(data.isDecrypted());

        DataRecord text = data.getDataRecords().get(1);
        assertEquals(23, text.getOffset());
        assertEquals(25, text.getDataOffset());
        assertArrayEquals(Frames.hex("02 4142"), text.getRawData());
        assertEquals(text, data.getPayloadParts().get(2).getDataRecord());
        assertNull(data.getPayloadParts().get(0).getDataRecord());
    }

    @Test
    void aLongHeaderIsTakenApart() throws Exception {
        assertEquals(
                "CI_FIELD@6+1 IDENTIFICATION_NUMBER@7+4 MANUFACTURER@11+2 VERSION@13+1 DEVICE_TYPE@14+1 "
                        + "ACCESS_NUMBER@15+1 STATUS@16+1 CONFIGURATION_FIELD@17+2",
                said(Frames.decodeWired(VOLUME).getMessageParts()));
        assertEquals("RECORD@19+6", said(Frames.decodeWired(VOLUME).getPayloadParts()));
    }

    @Test
    void whatIsNotReadIsSaidToo() throws Exception {
        assertEquals("RECORD@11+6 NOT_READ@17+4", said(decoded("78" + VOLUME + "0d13 b5 04", null).getPayloadParts()));
        // one byte at the end is no record that was cut
        VariableDataStructure stray = decoded("78" + VOLUME + "04", null);
        assertEquals("RECORD@11+6 NOT_READ@17+1", said(stray.getPayloadParts()));
        assertEquals(-1, stray.getTruncatedAt());
    }

    @Test
    void aWiredRecordDoesNotReadTheChecksumAsData() throws Exception {
        VariableDataStructure data = Frames.decodeWired(VOLUME + "0413 0000"); // two of its four bytes
        assertEquals(1, data.getDataRecords().size());
        assertEquals(6, data.getTruncatedAt());
    }

    @Test
    void aCutBcdValueIsNotFilledWithZeros() throws Exception {
        VariableDataStructure data = decoded("78" + VOLUME + "0c13 4523", null);
        assertEquals(1, data.getDataRecords().size());
        assertEquals("RECORD@11+6 NOT_READ@17+4", said(data.getPayloadParts()));
        assertEquals(6, data.getTruncatedAt());
    }

    @Test
    void theHeadersNeedNoKey() throws Exception {
        VariableDataStructure data = wireless("7a 92 04 1105" + mode5() + VOLUME, null);
        data.decodeHeader();

        assertEquals("CI_FIELD@10+1 ACCESS_NUMBER@11+1 STATUS@12+1 CONFIGURATION_FIELD@13+2 ENCRYPTED@15+16 "
                + "UNENCRYPTED@31+6", said(data.getMessageParts()));
        assertEquals(0x92, data.getAccessNumber());
        assertEquals(4, data.getStatus());
        assertEquals(5, data.getSecurityMode());
        assertEquals(0x0511, data.getConfigurationField());
        assertTrue(data.isRepeated());
        assertEquals(Reason.KEY_MISSING, refusal(data));
    }

    @Test
    void recordsAfterTheEncryptedBlocksAreReadToo() throws Exception {
        VariableDataStructure data = decoded("7a 92 00 1005" + mode5() + VOLUME, KEY);

        assertTrue(data.isDecrypted());
        assertEquals("FILLER@0+2 RECORD@2+6 FILLER@8+8 RECORD@16+6", said(data.getPayloadParts()));
        assertArrayEquals(Frames.hex(BLOCK, VOLUME), data.getVdr());
    }

    @Test
    void aRefusalSaysWhetherItIsAboutTheKey() throws Exception {
        String locked = "7a 92 00 1005" + mode5();
        assertEquals(Reason.KEY_MISSING, refusal(wireless(locked, null)));
        assertEquals(Reason.KEY_WRONG, refusal(wireless(locked, new byte[16])));
        assertEquals(Reason.KEY_WRONG, refusal(wireless(locked, new byte[8])));
        assertEquals(Reason.MALFORMED, refusal(wireless("7a 92 00 2005" + mode5(), KEY)));
        assertEquals(Reason.UNSUPPORTED, refusal(wireless("7a 92 00 1002" + mode5(), KEY)));
        assertEquals(Reason.UNSUPPORTED, refusal(wireless("a1 92 00", KEY)));
        assertEquals(Reason.MALFORMED, refusal(wireless("7a 92", KEY)));
    }

    @Test
    void decryptsAWiredMessage() throws Exception {
        byte[] iv = Frames.hex(Frames.RADIO_ADDRESS, "2a2a2a2a2a2a2a2a");
        byte[] frame = Frames.wired("1005", cipher("AES/CBC/NoPadding", iv, BLOCK) + VOLUME);
        SecondaryAddress address = SecondaryAddress.newFromLongHeader(Frames.hex(Frames.LONG_ADDRESS), 0);

        VariableDataStructure data = MBusMessage.decode(frame, frame.length, Collections.singletonMap(address, KEY))
                .getVariableDataResponse();
        data.decode();
        assertEquals(2, data.getDataRecords().size());
        assertEquals(new BigDecimal("12.345"), data.getDataRecords().get(0).getScaledDecimalValue());

        assertEquals(Reason.KEY_MISSING, refusal(MBusMessage.decode(frame, frame.length).getVariableDataResponse()));
        assertEquals(Reason.KEY_WRONG, refusal(MBusMessage
                .decode(frame, frame.length, Collections.singletonMap(address, new byte[16]))
                .getVariableDataResponse()));
    }

    /** The mode has five bits. Mode 16 was read as mode 0, and records were read out of what holds none. */
    @Test
    void aSecurityModeAboveFifteenIsNotNoEncryption() throws Exception {
        DecodingException refused = assertThrows(DecodingException.class,
                () -> decoded("7a 2a 10 0610" + "918c2205b6bf2b0f" + VOLUME, null));
        assertEquals(Reason.UNSUPPORTED, refused.getReason());
        // two fill bytes at the start say that it is readable
        assertEquals(1, decoded("7a 2a 00 0610 2f2f" + VOLUME, null).getDataRecords().size());
    }

    /** Mode 10 has no number of blocks where mode 5 has it, and a zero there does not mean a readable payload. */
    @Test
    void aSecurityModeWithoutABlockCountIsNotNoEncryption() {
        DecodingException refused = assertThrows(DecodingException.class,
                () -> decoded("7a 2a 00 0d2a 1001" + "918c2205b6bf2b0f" + VOLUME, null));
        assertEquals(Reason.UNSUPPORTED, refused.getReason());
    }

    /** A receiver may pass on a payload it has decrypted, and leave the mode in the header. */
    @Test
    void twoFillBytesSayThatAPayloadIsReadable() throws Exception {
        assertEquals(1, decoded("7a 2a 00 1005" + BLOCK, null).getDataRecords().size());
    }

    private static String checksum(String bytes) {
        return HexUtils.bytesToHex(CRC16.calculateCrc16(Frames.hex(bytes)));
    }

    /** Records behind an extended link layer whose session is not encrypted. */
    private static String open(String inner) {
        return "8d 20 91 01020300" + checksum(inner) + inner;
    }

    @Test
    void aCompactFrameTakesItsRecordsFromTheFullOneBefore() throws Exception {
        VariableDataStructure full = decoded(open("78" + VOLUME + "02fd17 0400"), null);

        // the volume in BCD and the error flags, with no DIF and no VIF
        String format = checksum("0c13 02fd17");
        String compact = "79" + format + checksum("0c13 78563400 02fd17 0800") + "78563400 0800";
        VariableDataStructure data = decoded(open(compact), null);
        assertEquals(2, data.getDataRecords().size());
        assertEquals(new BigDecimal("345.678"), data.getDataRecords().get(0).getScaledDecimalValue());
        assertEquals("0800", HexUtils.bytesToHex(data.getDataRecords().get(1).getRawData()));
        // the message before keeps its own values
        assertEquals(new BigDecimal("12.345"), full.getDataRecords().get(0).getScaledDecimalValue());

        String wrongValues = "79" + format + "0000" + "78563400 0800";
        assertEquals(Reason.MALFORMED, refusal(wireless(open(wrongValues), null)));
        String otherFormat = "79" + "0000" + checksum("0c13 78563400 02fd17 0800") + "78563400 0800";
        assertEquals(Reason.UNSUPPORTED, refusal(wireless(open(otherFormat), null)));
        String cut = "79" + format + checksum("0c13 78563400 02fd17 0800") + "785634";
        assertEquals(Reason.MALFORMED, refusal(wireless(open(cut), null)));
        assertEquals(Reason.MALFORMED, refusal(wireless(open("79" + format), null)));
    }

    @Test
    void aBcdNumberOfVariableLengthHasTwoDigitsInAByte() throws Exception {
        VariableDataStructure data = decoded("78" + "0d78 c4 78563412" + "0d78 d1 05" + VOLUME, null);
        assertEquals("RECORD@11+7 RECORD@18+4 RECORD@22+6", said(data.getPayloadParts()));
        assertEquals("78563412", HexUtils.bytesToHex(data.getDataRecords().get(0).getVariableData()));
        assertEquals(new BigDecimal("12.345"), data.getDataRecords().get(2).getScaledDecimalValue());
    }

    @Test
    void readsAnEncryptedExtendedLinkLayer() throws Exception {
        String inner = "78" + VOLUME;
        String plain = HexUtils.bytesToHex(CRC16.calculateCrc16(Frames.hex(inner))) + inner;
        String session = "01020320"; // encryption in the three high bits: AES-128 in counter mode
        byte[] iv = Frames.hex(Frames.RADIO_ADDRESS, "20", session, "000000");
        String message = "8d 30 91" + session + cipher("AES/CTR/NoPadding", iv, plain);

        VariableDataStructure data = decoded(message, KEY);
        assertEquals("CI_FIELD@10+1 COMMUNICATION_CONTROL@11+1 ACCESS_NUMBER@12+1 SESSION_NUMBER@13+4 ENCRYPTED@17+9",
                said(data.getMessageParts()));
        assertEquals("PAYLOAD_CHECKSUM@0+2 CI_FIELD@2+1 RECORD@3+6", said(data.getPayloadParts()));
        assertTrue(data.isRepeated());
        assertEquals(Reason.KEY_MISSING, refusal(wireless(message, null)));
        assertEquals(Reason.KEY_WRONG, refusal(wireless(message, new byte[16])));

        VariableDataStructure open = decoded("8d 20 91 01020300" + plain, null);
        assertEquals("PAYLOAD_CHECKSUM@17+2 CI_FIELD@19+1 RECORD@20+6", said(open.getPayloadParts()));
        // a payload its checksum is right for has been decrypted already, whatever the session number says
        assertFalse(decoded("8d 20 91" + session + plain, null).isDecrypted());
    }

    @Test
    void aRepeaterIsNamedByEitherLayer() throws Exception {
        assertFalse(decoded("8c 20 91 78" + VOLUME, null).isRepeated());
        assertEquals(11, decoded("8c 30 91 78" + VOLUME, null).repeatedPart().getOffset());
        assertFalse(decoded("7a 92 00 0000" + VOLUME, null).isRepeated());
        assertEquals(13, decoded("7a 92 00 0100" + VOLUME, null).repeatedPart().getOffset());
        assertEquals(16, decoded("8c 20 91 7a 92 00 0100" + VOLUME, null).repeatedPart().getOffset());
    }

    @Test
    void aMessageWithNoStatusByteSaysSo() throws Exception {
        assertFalse(decoded("78" + VOLUME, null).hasStatus());
        assertFalse(decoded("8c 20 91 78" + VOLUME, null).hasStatus());
        VariableDataStructure wrapped = decoded("8c 20 91 7a 92 10 0000" + VOLUME, null);
        assertTrue(wrapped.hasStatus());
        assertEquals(0x10, wrapped.getStatus());
    }

    @Test
    void theLinkLayerOfADamagedFrameIsStillTakenApart() {
        byte[] frame = Frames.wired(VOLUME);
        String whole = "START@0+1 LENGTH@1+1 LENGTH@2+1 START@3+1 CONTROL_FIELD@4+1 ADDRESS_FIELD@5+1";
        assertEquals(whole + " CHECKSUM@25+1 STOP@26+1", said(MBusMessage.linkLayerParts(frame)));
        assertEquals(whole, said(MBusMessage.linkLayerParts(Arrays.copyOf(frame, 20))));
        assertEquals(whole, said(MBusMessage.linkLayerParts(Arrays.copyOf(frame, 26))));
        assertEquals("START@0+1 LENGTH@1+1", said(MBusMessage.linkLayerParts(Arrays.copyOf(frame, 2))));

        byte[] radio = Frames.wireless(Frames.hex("78", VOLUME));
        assertEquals("LENGTH@0+1 CONTROL_FIELD@1+1 MANUFACTURER@2+2 IDENTIFICATION_NUMBER@4+4 VERSION@8+1 "
                + "DEVICE_TYPE@9+1", said(WMBusMessage.linkLayerParts(radio)));
        assertEquals("LENGTH@0+1 CONTROL_FIELD@1+1", said(WMBusMessage.linkLayerParts(Arrays.copyOf(radio, 3))));
        assertEquals(0x12345678, WMBusMessage.linkLayerParts(radio).get(3).getValue());
    }
}
