/**
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
package dev.pidue.jmbus;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.text.MessageFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.macs.CMac;
import org.bouncycastle.crypto.params.KeyParameter;

import dev.pidue.jmbus.DecodingException.Reason;
import dev.pidue.jmbus.MessagePart.Kind;

/**
 * Representation of the data transmitted in RESP-UD (M-Bus) and SND-NR (wM-Bus) messages.
 * 
 * @see #decode()
 */
public class VariableDataStructure {

    private static final ConcurrentHashMap<SecondaryAddress, List<DataRecord>> deviceHistory = new ConcurrentHashMap<>();

    private final byte[] buffer;
    private final int offset;
    private final int length;
    private byte[] header = new byte[0];
    private final SecondaryAddress linkLayerSecondaryAddress;
    private final Map<SecondaryAddress, byte[]> keyMap;

    private SecondaryAddress secondaryAddress;
    private int accessNumber;
    private int status;

    /* Extended Link Layer (ELL) (0x8d) specific */
    private int communicationControl = -1;
    private byte[] sessionNumber;
    /* End of ELL specific */

    private int configurationField = -1;
    private boolean hasStatus = false;

    private EncryptionMode encryptionMode;
    private int numberOfEncryptedBlocks;
    private byte[] manufacturerData = new byte[0];
    private byte[] vdr = new byte[0];
    private boolean moreRecordsFollow = false;

    private int truncatedAt = -1;
    private String truncationCause = null;

    private boolean headerDecoded = false;
    private boolean decoded = false;

    private final List<MessagePart> messageParts = new ArrayList<>();
    private final List<MessagePart> payloadParts = new ArrayList<>();
    private int payloadAt;
    private int encryptedLength;
    private boolean decrypted = false;

    private List<DataRecord> dataRecords;

    private int ciField;

    /* Authentication and Fragmentation Layer (AFL) (0x90) specific: the message counter, and the key derivation function
     * the configuration field extension names. 1 is the KDF of EN 13757-7, 0 means the key is used as it is. */
    private byte[] messageCounter;
    private int kdfScheme = 0;
    private boolean authenticated = false;

    public VariableDataStructure(byte[] buffer, int offset, int length, SecondaryAddress linkLayerSecondaryAddress,
            Map<SecondaryAddress, byte[]> keyMap) {
        this.buffer = buffer;
        this.offset = offset;
        this.length = length;
        this.linkLayerSecondaryAddress = linkLayerSecondaryAddress;
        this.keyMap = keyMap;
        this.dataRecords = new LinkedList<>();
    }

    /**
     * Decodes the headers: everything before the payload. It needs no key, because no header is encrypted.
     * 
     * If it fails, {@link #getMessageParts()} holds the parts read before that.
     * 
     * @throws DecodingException
     *             if the message is damaged or has a header this library does not decode.
     */
    public void decodeHeader() throws DecodingException {
        if (headerDecoded) {
            return;
        }
        messageParts.clear();
        try {
            readHeader();
        } catch (RuntimeException e) {
            throw new DecodingException(e);
        }
        headerDecoded = true;
    }

    /**
     * Decodes the headers and the data records.
     * 
     * @throws DecodingException
     *             if the message could not be decoded. {@link DecodingException#getReason()} says whether it is for want
     *             of a key.
     */
    public void decode() throws DecodingException {
        if (decoded) {
            return;
        }
        decodeHeader();
        payloadParts.clear();
        dataRecords = new LinkedList<>();
        try {
            readPayload();
        } catch (RuntimeException e) {
            throw new DecodingException(e);
        }
        decoded = true;
    }

    private void readHeader() throws DecodingException {
        ciField = (int) part(Kind.CI_FIELD, offset, 1).getValue();

        switch (ciField) {
        case 0x72: /* long header */
        case 0x78: /* no header */
        case 0x7a: /* short header */
            readTransportHeader(offset, ciField);
            break;
        case 0x8c: /* Extended Link Layer without encryption, around a transport layer */
            readExtendedLinkLayer();
            header = Arrays.copyOfRange(buffer, offset, offset + 3);
            readWrappedHeader(offset + 3);
            break;
        case 0x8d: /* Extended Link Layer with encryption */
            readExtendedLinkLayer();
            readSession();
            header = Arrays.copyOfRange(buffer, offset, offset + 7);
            break;
        case 0x8e: /* Extended Link Layers with an address of their own */
        case 0x8f:
            readExtendedLinkLayer();
            throw unsupported("Unable to decode message with this CI Field: 0x%02X.", ciField);
        default:
            if (ciField >= 0xa0 && ciField <= 0xb7) {
                throw unsupported("Manufacturer specific CI: 0x%02X.", ciField);
            }
            throw unsupported("Unable to decode message with this CI Field: 0x%02X.", ciField);
        }
    }

    private static DecodingException unsupported(String format, Object value) {
        return new DecodingException(Reason.UNSUPPORTED, String.format(format, value));
    }

    /** Notes a part of the message and returns it. */
    private MessagePart part(Kind kind, int at, int partLength) {
        if (partLength < 0 || at + partLength > offset + length) {
            throw new IndexOutOfBoundsException("The message ends inside its " + kind + ".");
        }
        MessagePart part = new MessagePart(kind, buffer, at, partLength, at, null);
        messageParts.add(part);
        return part;
    }

    /**
     * Reads a transport layer header.
     * 
     * @param at
     *            the offset of its CI field.
     */
    private void readTransportHeader(int at, int ci) throws DecodingException {
        int i = at + 1;
        switch (ci) {
        case 0x72:
            secondaryAddress = SecondaryAddress.newFromLongHeader(buffer, i);
            part(Kind.IDENTIFICATION_NUMBER, i, 4);
            part(Kind.MANUFACTURER, i + 4, 2);
            part(Kind.VERSION, i + 6, 1);
            part(Kind.DEVICE_TYPE, i + 7, 1);
            i = readShortHeader(i + 8);
            if (at == offset) {
                header = Arrays.copyOfRange(buffer, offset, i);
            }
            break;
        case 0x7a:
            i = readShortHeader(i);
            break;
        default:
            encryptionMode = EncryptionMode.NONE;
        }
        payloadAt = i;
        noteEncryption();
    }

    /** Notes which bytes of the payload are encrypted. In mode 5 the configuration field counts them in blocks. */
    private void noteEncryption() {
        int payloadLength = offset + length - payloadAt;
        if (encryptionMode == EncryptionMode.NONE) {
            return;
        }
        encryptedLength = encryptionMode == EncryptionMode.AES_CBC_IV ? numberOfEncryptedBlocks * 16 : payloadLength;
        part(Kind.ENCRYPTED, payloadAt, encryptedLength);
        if (encryptedLength < payloadLength) {
            part(Kind.UNENCRYPTED, payloadAt + encryptedLength, payloadLength - encryptedLength);
        }
    }

    /** Reads access number, status and configuration field, and returns the offset after them. */
    private int readShortHeader(int at) throws DecodingException {
        accessNumber = (int) part(Kind.ACCESS_NUMBER, at, 1).getValue();
        status = (int) part(Kind.STATUS, at + 1, 1).getValue();
        hasStatus = true;
        configurationField = (int) part(Kind.CONFIGURATION_FIELD, at + 2, 2).getValue();
        numberOfEncryptedBlocks = configurationField >> 4 & 0x0f;
        boolean readable = msgIsNotEnc(buffer, at + 4);
        if (getSecurityMode() > 7 && !readable) {
            // these have no number of encrypted blocks in this field, and none of them can be decrypted here
            throw new DecodingException(Reason.UNSUPPORTED,
                    "Security mode " + getSecurityMode() + " is not supported.");
        }
        encryptionMode = readable || numberOfEncryptedBlocks == 0 ? EncryptionMode.NONE
                : EncryptionMode.getInstance(configurationField >> 8 & 0x0f);
        return at + 4;
    }

    /** Reads the communication control field and the access number every extended link layer begins with. */
    private void readExtendedLinkLayer() {
        communicationControl = (int) part(Kind.COMMUNICATION_CONTROL, offset + 1, 1).getValue();
        accessNumber = (int) part(Kind.ACCESS_NUMBER, offset + 2, 1).getValue();
    }

    private void readSession() {
        sessionNumber = part(Kind.SESSION_NUMBER, offset + 3, 4).getBytes();
        payloadAt = offset + 7;
        // the checksum is part of the encrypted data
        encryptionMode = EncryptionMode.getInstance((sessionNumber[3] & 0xff) >> 5);
        byte[] crc = CRC16.calculateCrc16(Arrays.copyOfRange(buffer, payloadAt + 2, offset + length));
        if (buffer[payloadAt] == crc[0] && buffer[payloadAt + 1] == crc[1]) {
            encryptionMode = EncryptionMode.NONE;
        }
        noteEncryption();
    }

    /**
     * Reads the headers an extended link layer is followed by.
     * 
     * @param at
     *            the offset of the next CI field.
     */
    private void readWrappedHeader(int at) throws DecodingException {
        int wrapped = (int) part(Kind.CI_FIELD, at, 1).getValue();

        switch (wrapped) {
        case 0x78: /* no header */
        case 0x7a: /* short header */
            readTransportHeader(at, wrapped);
            break;
        case 0x90: /* AFL */
            readAuthenticatedHeader(at);
            break;
        default:
            throw unsupported("Unable to decode the CI Field after the extended link layer: 0x%02X.", wrapped);
        }
    }

    /** Reads an AFL and the short header after it, whose records are encrypted in security mode 7. */
    private void readAuthenticatedHeader(int aflStart) throws DecodingException {
        // the length byte does not count itself
        int aflLength = 1 + readUnsignedByte(buffer, aflStart + 1);
        MessagePart afl = part(Kind.AUTHENTICATION, aflStart + 1, aflLength);
        // length, fragmentation control (2), message control, and then the message counter
        messageCounter = Arrays.copyOfRange(afl.getBytes(), 4, 8);

        int at = aflStart + 1 + aflLength;
        int next = (int) part(Kind.CI_FIELD, at, 1).getValue();
        if (next != 0x7a) {
            throw unsupported("Unable to decode the CI Field after the AFL: 0x%02X.", next);
        }
        int extension = readShortHeader(at + 1);
        // the key derivation function: bits 4 and 5
        kdfScheme = (int) part(Kind.CONFIGURATION_FIELD_EXTENSION, extension, 1).getValue() >> 4 & 0x03;
        encryptionMode = EncryptionMode.AES_128;
        authenticated = true;
        payloadAt = extension + 1;
        noteEncryption();
    }

    private void readPayload() throws DecodingException {
        vdr = Arrays.copyOfRange(buffer, payloadAt, offset + length);
        decrypted = false;

        if (encryptionMode != EncryptionMode.NONE) {
            decryptPayload();
            decrypted = true;
        }

        if (ciField == 0x8d) {
            readSessionPayload();
        }
        else {
            decodeDataRecords(0);
        }
    }

    private void decryptPayload() throws DecodingException {
        if (authenticated) {
            // the key derivation uses the identification number alone
            byte[] deviceId = Arrays.copyOfRange(linkLayerSecondaryAddress.asByteArray(), 2, 6);
            byte[] key = kdfScheme == 1 ? deriveMessageKey(getKey(), deviceId) : getKey();
            byte[] plain = AesCrypt.newAesCrypt(key, new byte[16]).decrypt(vdr, vdr.length);
            // a wrong key gives noise and no error: these two filler bytes are the only check of it
            if (plain[0] != 0x2f || plain[1] != 0x2f) {
                throw wrongKey();
            }
            vdr = plain;
            return;
        }
        switch (encryptionMode) {
        case AES_CBC_IV:
        case AES_128:
            decryptMessage(getKey());
            break;
        default:
            throw unsupported("Unsupported encryption mode used: %s", encryptionMode);
        }
    }

    /** Reads what an extended link layer with encryption carries: a checksum, a CI field and the records. */
    private void readSessionPayload() throws DecodingException {
        payloadPart(Kind.PAYLOAD_CHECKSUM, 0, 2, null);
        int inner = (int) payloadPart(Kind.CI_FIELD, 2, 1, null).getValue();

        if (inner == 0x78) {
            decodeDataRecords(3);
            return;
        }
        if (inner == 0x79) {
            decodeCompactFrame(3);
        }
        payloadPart(Kind.NOT_READ, 3, vdr.length - 3, null);
    }

    /** Notes a part of the payload and returns it. */
    private MessagePart payloadPart(Kind kind, int at, int partLength, DataRecord record) {
        MessagePart part = new MessagePart(kind, vdr, at, partLength, at + payloadBase(), record);
        payloadParts.add(part);
        return part;
    }

    /** What to add to an offset in the payload: a payload that was not encrypted is still at its place in the message. */
    private int payloadBase() {
        return decrypted ? 0 : payloadAt;
    }

    /**
     * Returns the parts of the message in the order the decoder read them, from the first CI field to the last byte of
     * the headers, and which bytes after them are encrypted.
     * 
     * @return the parts, whose offsets are from the start of the message buffer.
     */
    public List<MessagePart> getMessageParts() {
        return Collections.unmodifiableList(messageParts);
    }

    /**
     * Returns the parts of the payload in order: the data records, the fill bytes, the manufacturer specific data and
     * the bytes that were not read. Together they are the whole payload.
     * 
     * @return the parts. Their offsets are from the start of {@link #getVdr()} if {@link #isDecrypted()}, and from the
     *         start of the message buffer if not.
     */
    public List<MessagePart> getPayloadParts() {
        return Collections.unmodifiableList(payloadParts);
    }

    /**
     * Returns whether the payload was encrypted and has been decrypted.
     * 
     * @return true if it was decrypted.
     */
    public boolean isDecrypted() {
        return decrypted;
    }

    /**
     * Returns whether a header carries a status byte. {@link #getStatus()} is 0 if none does.
     * 
     * @return true if there is a status byte.
     */
    public boolean hasStatus() {
        return hasStatus;
    }

    /**
     * Returns the configuration field of the transport layer, which says how the payload is encrypted.
     * 
     * @return the field, or -1 if the message has none.
     */
    public int getConfigurationField() {
        return configurationField;
    }

    /**
     * Returns the security mode the configuration field declares, also if no block is encrypted.
     * 
     * @return the mode, or -1 if the message has no configuration field.
     */
    public int getSecurityMode() {
        return configurationField == -1 ? -1 : configurationField >> 8 & 0x1f;
    }

    /**
     * Returns the communication control field of the extended link layer.
     * 
     * @return the field, or -1 if the message has none.
     */
    public int getCommunicationControl() {
        return communicationControl;
    }

    /**
     * Returns whether a repeater sent this wireless message again. The extended link layer says so, and the
     * configuration field in security modes 0 and 5.
     * 
     * @return true if a hop counter is set. {@link #decodeHeader()} is enough to know.
     */
    public boolean isRepeated() {
        return repeatedPart() != null;
    }

    /**
     * Returns the part whose hop counter is set.
     * 
     * @return a {@link Kind#COMMUNICATION_CONTROL} (bit 4) or a {@link Kind#CONFIGURATION_FIELD} (bit 0), or null if no
     *         repeater sent this message.
     */
    public MessagePart repeatedPart() {
        if (linkLayerSecondaryAddress == null) {
            return null;
        }
        for (MessagePart part : messageParts) {
            if (part.getKind() == Kind.COMMUNICATION_CONTROL && (part.getValue() & 0x10) != 0) {
                return part;
            }
            if (part.getKind() == Kind.CONFIGURATION_FIELD && (part.getValue() & 0x01) != 0) {
                long mode = part.getValue() >> 8 & 0x1f;
                if (mode == 0 || mode == 5) {
                    return part;
                }
            }
        }
        return null;
    }

    public SecondaryAddress getSecondaryAddress() {
        return secondaryAddress;
    }

    public int getAccessNumber() {
        return accessNumber;
    }

    public EncryptionMode getEncryptionMode() {
        return encryptionMode;
    }

    public byte[] getManufacturerData() {
        return manufacturerData;
    }

    public int getNumberOfEncryptedBlocks() {
        return numberOfEncryptedBlocks;
    }

    public int getStatus() {
        return status;
    }

    public List<DataRecord> getDataRecords() {
        return dataRecords;
    }

    public boolean moreRecordsFollow() {
        return moreRecordsFollow;
    }

    /**
     * Returns the CI field, which says how the rest of this structure is laid out.
     * 
     * @return the CI field, or 0 if this structure has not been decoded.
     */
    public int getCiField() {
        return ciField;
    }

    /**
     * Returns the payload the data records were read from: the plain text if the message was encrypted.
     * 
     * @return the payload, empty if this structure has not been decoded.
     */
    public byte[] getVdr() {
        return vdr;
    }

    /**
     * The key derivation function of EN 13757-7: AES-CMAC over
     * <code>0x00 || message counter (4) || identification number (4) || 7 * 0x07</code> with the key of the device.
     */
    private byte[] deriveMessageKey(byte[] masterKey, byte[] deviceId) throws DecodingException {
        try {
            ByteArrayOutputStream input = new ByteArrayOutputStream();
            input.write(0x00);
            input.write(messageCounter);
            input.write(deviceId);
            input.write(new byte[] { 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07 });

            CMac cmac = new CMac(new AESEngine());
            cmac.init(new KeyParameter(masterKey));
            byte[] bytes = input.toByteArray();
            cmac.update(bytes, 0, bytes.length);
            byte[] derived = new byte[16];
            cmac.doFinal(derived, 0);
            return derived;
        } catch (IOException e) {
            throw new DecodingException("Failed to derive the per-message key", e);
        }
    }

    private static boolean msgIsNotEnc(byte[] buffer, int i) {
        byte b = buffer[i];
        byte b2 = buffer[i + 1];
        return b == (byte) 0x2f && b2 == (byte) 0x2f;
    }

    private static int readUnsignedByte(byte[] msg, int i) {
        return msg[i] & 0xff;
    }

    public byte[] getHeader() {
        return this.header;
    }

    /**
     * Returns where the decoding stopped because a data record could not be read, for example because it runs past the
     * end of the message. The records before it are in {@link #getDataRecords()}.
     * 
     * @return the offset from the first data record, or -1 if all records were read.
     */
    public int getTruncatedAt() {
        return this.truncatedAt;
    }

    /**
     * Returns why the decoding stopped at {@link #getTruncatedAt()}.
     * 
     * @return the cause, or null if all records were read.
     */
    public String getTruncationCause() {
        return this.truncationCause;
    }

    /**
     * Whether a data record is of variable length (DIF 0x0d) and manufacturer specific (VIF 0x7f), with at least one byte
     * after its VIF.
     */
    private static boolean isMakersOwnVariable(byte[] buffer, int i, int end) {
        return i + 2 < end && buffer[i] == (byte) 0x0d && buffer[i + 1] == (byte) 0x7f;
    }

    /**
     * Decodes the data records of the payload.
     * 
     * @param start
     *            the offset of the first one in the payload.
     */
    private void decodeDataRecords(int start) {
        int end = vdr.length;
        int i = start;

        while (i < end) {

            if ((vdr[i] & 0xef) == 0x0f) {
                // manufacturer specific data
                moreRecordsFollow = (vdr[i] & 0x10) == 0x10;
                manufacturerData = Arrays.copyOfRange(vdr, i + 1, end);
                payloadPart(Kind.MANUFACTURER_DATA, i, end - i, null);
                return;
            }

            if (vdr[i] == 0x2f) {
                // fill bytes, because some encryption mechanisms need multiples of 8 bytes to encode data
                int from = i;
                while (i < end && vdr[i] == 0x2f) {
                    i++;
                }
                payloadPart(Kind.FILLER, from, i - from, null);
                continue;
            }

            DataRecord dataRecord = new DataRecord();
            int next;
            try {
                next = dataRecord.decode(vdr, i);
            } catch (RuntimeException | DecodingException e) {
                // The records already read are kept. Some meters leave out the length byte of a last record 0d 7f, so a
                // byte of data is read as its length: that record is manufacturer specific data to the end.
                if (isMakersOwnVariable(vdr, i, end)) {
                    manufacturerData = Arrays.copyOfRange(vdr, i + 2, end);
                    payloadPart(Kind.MANUFACTURER_DATA, i, end - i, null);
                    break;
                }
                payloadPart(Kind.NOT_READ, i, end - i, null);
                // one or two bytes at the end are no record that was cut
                if (end - i > 2) {
                    truncatedAt = i - start;
                    truncationCause = e.getMessage() == null ? e.toString() : e.getMessage();
                }
                break;
            }

            dataRecord.setOffset(i + payloadBase());
            dataRecords.add(dataRecord);
            payloadPart(Kind.RECORD, i, next - i, dataRecord);
            i = next;
        }

        if (linkLayerSecondaryAddress != null) {
            deviceHistory.put(linkLayerSecondaryAddress, dataRecords);
        }
    }

    /**
     * Decodes a compact frame: only the data of the records. Their DIBs and VIBs are those of the last full message of
     * the same device, and two checksums show that they are the right ones: one of the DIBs and VIBs, and one of the
     * records as a full message holds them.
     */
    private void decodeCompactFrame(int at) throws DecodingException {
        final int checksums = 4;
        if (vdr.length < at + checksums) {
            throw new DecodingException("The message ends inside the header of a compact frame.");
        }
        List<DataRecord> known = linkLayerSecondaryAddress == null ? null : deviceHistory.get(linkLayerSecondaryAddress);
        ByteArrayOutputStream format = new ByteArrayOutputStream();
        if (known != null) {
            for (DataRecord record : known) {
                format.write(record.getDib(), 0, record.getDib().length);
                format.write(record.getVib(), 0, record.getVib().length);
            }
        }
        if (known == null || !hasChecksum(format.toByteArray(), at)) {
            throw new DecodingException(Reason.UNSUPPORTED,
                    "This is a compact frame, and no full message of this device with the same records was decoded before.");
        }

        ByteArrayOutputStream full = new ByteArrayOutputStream();
        int next = at + checksums;
        for (DataRecord record : known) {
            int length = record.getRawData().length;
            if (next + length > vdr.length) {
                throw new DecodingException("The message ends inside a compact frame.");
            }
            full.write(record.getDib(), 0, record.getDib().length);
            full.write(record.getVib(), 0, record.getVib().length);
            full.write(vdr, next, length);
            next += length;
        }
        if (!hasChecksum(full.toByteArray(), at + 2)) {
            throw new DecodingException("The checksum of a compact frame is wrong.");
        }

        List<DataRecord> records = new ArrayList<>();
        byte[] bytes = full.toByteArray();
        for (int i = 0; i < bytes.length;) {
            DataRecord record = new DataRecord();
            i = record.decode(bytes, i);
            record.setOffset(-1); // its DIB and VIB came from an earlier message
            records.add(record);
        }
        this.dataRecords = records;
        deviceHistory.put(linkLayerSecondaryAddress, records);
    }

    /** Whether the two bytes of the payload at this place are the checksum of these bytes. */
    private boolean hasChecksum(byte[] bytes, int at) {
        byte[] crc = CRC16.calculateCrc16(bytes);
        return vdr[at] == crc[0] && vdr[at + 1] == crc[1];
    }

    public byte[] decryptMessage(byte[] key) throws DecodingException {

        if (encryptionMode == EncryptionMode.NONE) {
            return vdr;
        }

        if (key == null) {
            throw new DecodingException(Reason.KEY_MISSING, "AES key for given address not specified.");
        }

        final int len = numberOfEncryptedBlocks * 16;

        if (len > vdr.length) {
            throw new DecodingException("Number of encrypted exceeds payload size!");
        }

        switch (encryptionMode) {
        case AES_CBC_IV:
            decryptAesCbcIv(key, len);
            break;
        case AES_128:
            decryptAes128(key, len);
            break;
        default:
            throw new DecodingException("Unsupported encryption mode: " + encryptionMode);
        }

        return vdr;
    }

    private void decryptAes128(byte[] key, final int len) throws DecodingException {
        byte[] iv = createIvKamstrup();
        byte[] result = AesCrypt.newAesCtrCrypt(key, iv).decrypt(vdr, len);

        byte[] crc = CRC16.calculateCrc16(Arrays.copyOfRange(result, 2, result.length));

        if (result[0] != crc[0] || result[1] != crc[1]) {
            throw wrongKey();
        }
        vdr = result;
    }

    private void decryptAesCbcIv(byte[] key, final int len) throws DecodingException {
        byte[] iv = createIv();
        byte[] result = AesCrypt.newAesCrypt(key, iv).decrypt(this.vdr, len);

        if (!(result[0] == 0x2f && result[1] == 0x2f)) {
            throw wrongKey();
        }
        System.arraycopy(result, 0, vdr, 0, len);

    }

    /** The address a key is held for: the one of the link layer, or of the long header of a wired message. */
    private SecondaryAddress keyAddress() {
        return linkLayerSecondaryAddress != null ? linkLayerSecondaryAddress : secondaryAddress;
    }

    private DecodingException wrongKey() {
        String deviceId = keyAddress().getDeviceId().toString();
        String manId = keyAddress().getManufacturerId();
        return new DecodingException(Reason.KEY_WRONG,
                String.format("%s - %s - Decryption unsuccessful! Wrong AES/CTR Key?", deviceId, manId));
    }

    private byte[] createIv() {
        byte[] iv = new byte[16];
        byte[] saBytes = keyAddress().asByteArray();

        if (linkLayerSecondaryAddress != null && linkLayerSecondaryAddress.isLongHeader()) {
            System.arraycopy(saBytes, 0, iv, 4, 2); // Manufacture
            System.arraycopy(saBytes, 2, iv, 0, 4); // Identification
            System.arraycopy(saBytes, 6, iv, 6, 2); // Version and Device Type
        }
        else if (secondaryAddress != null) {
            saBytes = secondaryAddress.asByteArray();
            System.arraycopy(saBytes, 0, iv, 2, 4); // Identification
            System.arraycopy(saBytes, 4, iv, 0, 2); // Manufacture
            System.arraycopy(saBytes, 6, iv, 6, 2); // Version and Device Type
        }
        else {
            System.arraycopy(saBytes, 0, iv, 0, 8);
        }

        for (int i = 8; i < iv.length; i++) {
            iv[i] = (byte) accessNumber;
        }

        return iv;
    }

    private byte[] createIvKamstrup() throws DecodingException {
        try (ByteArrayOutputStream os = new ByteArrayOutputStream()) {

            os.write(linkLayerSecondaryAddress.asByteArray(), 0, 8);
            /* set hop count to 0 in case a repeater is used */
            os.write(communicationControl & ~(1 << 4));
            os.write(sessionNumber);
            os.write(new byte[3]); // 3 * 0x00

            return os.toByteArray();
        } catch (IOException e) {
            throw new DecodingException("Unable to create initial vector for decryption.", e);
        }
    }

    private byte[] getKey() throws DecodingException {
        byte[] key = keyMap == null ? null : keyMap.get(keyAddress());
        if (key != null) {
            if (key.length != 16) {
                throw new DecodingException(Reason.KEY_WRONG, "An AES-128 key has 16 bytes, not " + key.length + ".");
            }
            return key;
        }

        throw new DecodingException(Reason.KEY_MISSING,
                "Unable to decode encrypted payload because no key for the following secondary address was registered: "
                        + keyAddress());
    }

    @Override
    public String toString() {
        StringBuilder builder = new StringBuilder();
        if (!decoded) {
            if (dataRecords.isEmpty()) {
                int from = offset;
                int to = from + length;
                String hexString = HexUtils.bytesToHex(Arrays.copyOfRange(buffer, from, to));
                return MessageFormat.format("VariableDataResponse has not been decoded. Bytes:\n{0}", hexString);
            }
            else {
                builder.append("VariableDataResponse has not been fully decoded. " + dataRecords.size()
                        + " data records decoded.\n");
            }
        }

        if (secondaryAddress != null) {
            builder.append("Secondary address: {").append(secondaryAddress).append("}\n");
        }

        builder.append("Short Header: {Access No.: ")
                .append(accessNumber)
                .append(", status: ")
                .append(status)
                .append(", encryption mode: ")
                .append(encryptionMode)
                .append(", number of encrypted blocks: ")
                .append(numberOfEncryptedBlocks)
                .append("}");

        for (DataRecord dataRecord : dataRecords) {
            builder.append("\n").append(dataRecord.toString());
        }

        if (manufacturerData.length != 0) {
            String manDaraHexStr = HexUtils.bytesToHex(manufacturerData);
            builder.append("\nManufacturer specific bytes:\n").append(manDaraHexStr);
        }

        if (moreRecordsFollow) {
            builder.append("\nMore records follow ...");
        }
        return builder.toString();
    }

}
