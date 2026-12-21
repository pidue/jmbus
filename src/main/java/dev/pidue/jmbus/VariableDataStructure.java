/**
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
package dev.pidue.jmbus;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.GeneralSecurityException;
import java.text.MessageFormat;
import java.util.Arrays;
import java.util.LinkedList;
import java.util.List;
import java.util.ListIterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.macs.CMac;
import org.bouncycastle.crypto.params.KeyParameter;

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
    private byte communicationControl;
    private byte[] sessionNumber;
    /* End of ELL specific */

    private EncryptionMode encryptionMode;
    private int numberOfEncryptedBlocks;
    private byte[] manufacturerData = new byte[0];
    private byte[] vdr = new byte[0];
    private boolean moreRecordsFollow = false;

    private int truncatedAt = -1;
    private String truncationCause = null;

    private boolean decoded = false;

    private List<DataRecord> dataRecords;

    private int ciField;

    /* Authentication and Fragmentation Layer (AFL) (0x90) specific: the message counter, and the key derivation function
     * the configuration field extension names. 1 is the KDF of EN 13757-7, 0 means the key is used as it is. */
    private byte[] messageCounter;
    private int kdfScheme = 0;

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
     * This method is used to
     * 
     * @throws DecodingException
     */
    public void decode() throws DecodingException {
        if (!decoded) {
            try {
                ciField = readUnsignedByte(buffer, offset);

                switch (ciField) {
                case 0x72:
                    decodeLongHeaderData();
                    break;
                case 0x78: /* no header */
                    encryptionMode = EncryptionMode.NONE;
                    decodeDataRecords(buffer, offset + 1, length - 1);
                    break;
                case 0x7a: /* short header */
                    decodeShortHeader();
                    break;
                case 0x8c: /* Extended Link Layer without encryption: CI, communication control, access number */
                    accessNumber = readUnsignedByte(buffer, offset + 2);
                    header = Arrays.copyOfRange(buffer, offset, offset + 3);
                    decodeWrappedTransportLayer(offset + 3);
                    break;
                case 0x8d: /* Extended Link Layer */
                    decodeExtendedLinkLayer(buffer, offset + 1); // 6 bytes header + CRC
                    header = Arrays.copyOfRange(buffer, offset, offset + 7); // don't include CRC
                    vdr = new byte[length - 7];
                    System.arraycopy(buffer, offset + 7, vdr, 0, length - 7);
                    if (encryptionMode.equals(EncryptionMode.AES_128)) {
                        decryptMessage(getKey());
                    }

                    if ((vdr[2] & 0xff) == 0x78) {
                        decodeDataRecords(vdr, 3, length - 10);
                    }
                    else if ((vdr[2] & 0xff) == 0x79) {
                        decodeShortFrame(vdr, 3, length - 10);
                    }
                    break;
                case 0x33:
                    String msg = String.format(
                            "Received telegram with CI 0x33. Decoding not implemented. Device Serial: %s, Manufacturer: %s.",
                            linkLayerSecondaryAddress.getDeviceId().toString(),
                            linkLayerSecondaryAddress.getManufacturerId());
                    throw new DecodingException(msg);
                default:
                    String strFormat = "Unable to decode message with this CI Field: 0x%02X.";
                    if ((ciField >= 0xA0) && (ciField <= 0xB7)) {
                        strFormat = "Manufacturer specific CI: 0x%02X.";
                    }

                    throw new DecodingException(String.format(strFormat, ciField));
                }
            } catch (RuntimeException e) {
                throw new DecodingException(e);
            }
            decoded = true;
        }
    }

    private void decodeShortHeader() throws DecodingException {
        decodeShortHeaderAt(offset);
    }

    /**
     * Decodes a short header and the records after it.
     * 
     * @param at
     *            the offset of its CI field.
     */
    private void decodeShortHeaderAt(int at) throws DecodingException {
        decodeShortHeader(buffer, at + 1);

        int payload = at + 5;
        int remaining = offset + length - payload;

        switch (encryptionMode) {
        case NONE:
            decodeDataRecords(buffer, payload, remaining);
            break;
        case AES_CBC_IV:
            decryptAesCbcIv(buffer, payload, numberOfEncryptedBlocks * 16);
            break;
        case AES_128:
        case AES_CBC_IV_0:
        case DES_CBC:
        case DES_CBC_IV:
        case RESERVED_04:
        case RESERVED_06:
        case RESERVED_08:
        case RESERVED_09:
        case RESERVED_10:
        case RESERVED_11:
        case RESERVED_12:
        case RESERVED_14:
        case RESERVED_15:
        case TLS:
        default:
            throw new DecodingException("Unsupported encryption mode used: " + encryptionMode);
        }
    }

    private void decryptAesCbcIv(byte[] buffer, int offset, int encryptedDataLength) throws DecodingException {
        vdr = new byte[encryptedDataLength];

        System.arraycopy(buffer, offset, vdr, 0, encryptedDataLength);

        byte[] key = keyMap.get(linkLayerSecondaryAddress);
        if (key == null) {
            String msg = MessageFormat.format(
                    "Unable to decode encrypted payload. \nSecondary address key was not registered: \n{0}",
                    linkLayerSecondaryAddress);
            throw new DecodingException(msg);
        }

        decodeDataRecords(decryptMessage(key), 0, encryptedDataLength);
    }

    private void decodeLongHeaderData() throws DecodingException {
        final int headerLength = 13;
        header = Arrays.copyOfRange(buffer, offset, offset + headerLength);

        secondaryAddress = SecondaryAddress.newFromLongHeader(buffer, offset + 1);

        decodeShortHeader(buffer, offset + 1 + 8);

        vdr = new byte[length - headerLength];
        System.arraycopy(buffer, offset + headerLength, vdr, 0, length - headerLength);

        switch (encryptionMode) {
        case NONE:
            // nothing to do
            break;
        case AES_CBC_IV:
            decryptMessage(getKey());
            break;
        case AES_128:
        case AES_CBC_IV_0:
        case DES_CBC:
        case DES_CBC_IV:
        case RESERVED_04:
        case RESERVED_06:
        case RESERVED_08:
        case RESERVED_09:
        case RESERVED_10:
        case RESERVED_11:
        case RESERVED_12:
        case RESERVED_14:
        case RESERVED_15:
        case TLS:
        default:
            throw new DecodingException("Unsupported encryption mode used: " + encryptionMode);
        }
        decodeDataRecords(vdr, 0, length - headerLength);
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
     * @return the payload, empty if the records were read from the message buffer itself.
     */
    public byte[] getVdr() {
        return vdr;
    }

    /**
     * Decodes the transport layer that follows an extended link layer.
     * 
     * @param at
     *            the offset of its CI field.
     */
    private void decodeWrappedTransportLayer(int at) throws DecodingException {
        int wrapped = readUnsignedByte(buffer, at);

        switch (wrapped) {
        case 0x78: /* no header */
            encryptionMode = EncryptionMode.NONE;
            decodeDataRecords(buffer, at + 1, offset + length - (at + 1));
            break;
        case 0x7a: /* short header */
            decodeShortHeaderAt(at);
            break;
        case 0x90: /* AFL */
            decodeAuthenticatedMessage(at);
            break;
        default:
            throw new DecodingException(
                    String.format("Unable to decode the CI Field after the extended link layer: 0x%02X.", wrapped));
        }
    }

    /**
     * Decodes an AFL and the short header after it, whose records are encrypted with a key made for this message
     * (security mode 7).
     */
    private void decodeAuthenticatedMessage(int aflStart) throws DecodingException {
        int aflEnd = decodeAfl(buffer, aflStart);

        int tplStart = findCiField(buffer, aflEnd, 0x7a);
        if (tplStart == -1) {
            throw new DecodingException("No short header (CI 0x7a) after the AFL.");
        }
        decodeTplWithKdf(buffer, tplStart);

        // the key derivation uses the identification number alone
        byte[] deviceId = Arrays.copyOfRange(linkLayerSecondaryAddress.asByteArray(), 2, 6);
        byte[] key = kdfScheme == 1 ? deriveMessageKey(getKey(), deviceId) : getKey();

        byte[] encryptedPayload = Arrays.copyOfRange(buffer, tplStart + 6, offset + length);
        vdr = decryptPayload(encryptedPayload, key);

        // a wrong key gives noise and no error: these two filler bytes are the only check of it
        if (vdr[0] != 0x2f || vdr[1] != 0x2f) {
            throw new DecodingException(newDecyptionExceptionMsg());
        }
        decodeDataRecords(vdr, 2, vdr.length - 2);
    }

    /** The next byte with this value at or after an offset, or -1. */
    private static int findCiField(byte[] buffer, int startOffset, int ciFieldValue) {
        for (int i = startOffset; i < buffer.length; i++) {
            if ((buffer[i] & 0xff) == ciFieldValue) {
                return i;
            }
        }
        return -1;
    }

    /**
     * Reads the message counter of an AFL and returns the offset after it.
     */
    private int decodeAfl(byte[] buffer, int aflStart) {
        int i = aflStart + 1; // past the AFL's own CI
        int aflLength = buffer[i++] & 0xff;
        i += 2; // FragmentControl
        i++; // MacControl
        this.messageCounter = Arrays.copyOfRange(buffer, i, i + 4);
        return aflStart + 1 + aflLength;
    }

    /**
     * Reads the key derivation function, bits 4 and 5 of the configuration field extension.
     */
    private void decodeTplWithKdf(byte[] buffer, int tplStart) {
        int extConfig = buffer[tplStart + 1 + 4] & 0xff;
        this.kdfScheme = (extConfig >> 4) & 0x03;
        this.encryptionMode = EncryptionMode.AES_128;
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

    private byte[] decryptPayload(byte[] encrypted, byte[] key) throws DecodingException {
        try {
            Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, 0, 16, "AES"), new IvParameterSpec(new byte[16]));
            return cipher.doFinal(encrypted);
        } catch (GeneralSecurityException e) {
            throw new DecodingException("Failed to decrypt the compact frame's payload", e);
        }
    }

    private void decodeExtendedLinkLayer(byte[] buffer, int offset) {
        int i = offset;

        communicationControl = buffer[i++];
        accessNumber = buffer[i++];
        sessionNumber = new byte[] { buffer[i++], buffer[i++], buffer[i++], buffer[i++] };
        encryptionMode = EncryptionMode.getInstance(sessionNumber[3] >> 5);
        byte[] checksum = new byte[] { buffer[i++], buffer[i++] };

        byte[] crc = CRC16.calculateCrc16(Arrays.copyOfRange(buffer, i, buffer.length - 1));
        if (checksum[0] == crc[0] && checksum[1] == crc[1]) {
            encryptionMode = EncryptionMode.NONE;
        }
    }

    private void decodeShortHeader(byte[] buffer, int offset) {
        int i = offset;

        accessNumber = readUnsignedByte(buffer, i++);
        status = readUnsignedByte(buffer, i++);
        numberOfEncryptedBlocks = (buffer[i++] & 0xf0) >> 4;
        encryptionMode = EncryptionMode.getInstance(buffer[i++] & 0x0f);

        if (msgIsNotEnc(buffer, i) || numberOfEncryptedBlocks == 0) {
            encryptionMode = EncryptionMode.NONE;
        }
    }

    private static boolean msgIsNotEnc(byte[] buffer, int i) {
        byte b = buffer[i];
        byte b2 = buffer[i + 1];
        return b == (byte) 0x2f && b2 == (byte) 0x02;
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

    private void decodeDataRecords(byte[] buffer, int offset, int length) throws DecodingException {
        int i = offset;
        // a wired message has its checksum and stop byte after the records, a wireless one has nothing
        int end = linkLayerSecondaryAddress == null ? offset + length - 2 : offset + length;

        while (i < offset + length - 2) {

            if ((buffer[i] & 0xef) == 0x0f) {
                // manufacturer specific data

                moreRecordsFollow = (buffer[i] & 0x10) == 0x10;

                manufacturerData = Arrays.copyOfRange(buffer, i + 1, end);
                return;
            }

            if (buffer[i] == 0x2f) {
                // this is a fill byte because some encryption mechanisms need multiples of 8 bytes to encode data
                i++;
                continue;
            }

            DataRecord dataRecord = new DataRecord();
            try {
                i = dataRecord.decode(buffer, i);
            } catch (RuntimeException | DecodingException e) {
                // The records already read are kept. Some meters leave out the length byte of a last record 0d 7f, so a
                // byte of data is read as its length: that record is manufacturer specific data to the end.
                if (isMakersOwnVariable(buffer, i, end)) {
                    manufacturerData = Arrays.copyOfRange(buffer, i + 2, end);
                    break;
                }
                truncatedAt = i - offset;
                truncationCause = e.getMessage() == null ? e.toString() : e.getMessage();
                break;
            }

            dataRecords.add(dataRecord);
        }

        if (linkLayerSecondaryAddress != null) {
            deviceHistory.put(linkLayerSecondaryAddress, dataRecords);
        }
    }

    private void decodeShortFrame(byte[] data, int offset, int length) throws DecodingException {
        if (!deviceHistory.containsKey(linkLayerSecondaryAddress)) {
            deviceHistory.put(linkLayerSecondaryAddress, new LinkedList<DataRecord>());
        }

        ByteBuffer buf = ByteBuffer.wrap(data, offset, length);
        buf.order(ByteOrder.nativeOrder());

        // skip checksum data
        buf.position(4);

        this.dataRecords = deviceHistory.get(linkLayerSecondaryAddress);

        ListIterator<DataRecord> iter = this.dataRecords.listIterator();
        while (iter.hasNext()) {
            DataRecord dr = iter.next();
            try (ByteArrayOutputStream os = new ByteArrayOutputStream()) {
                os.write(dr.getDib());
                os.write(dr.getVib());

                int tempOffset = dr.getDib().length + dr.getVib().length;

                // This might not be right
                int dataLegth = tempOffset + dr.getDataLength();
                byte[] b = new byte[dataLegth - tempOffset];
                buf.get(b);
                os.write(b);

                DataRecord newDataRecord = new DataRecord();
                newDataRecord.decode(os.toByteArray(), 0);
                iter.set(newDataRecord);
            } catch (IOException e) {
                // ignore
            }

        }
    }

    public byte[] decryptMessage(byte[] key) throws DecodingException {

        if (encryptionMode == EncryptionMode.NONE) {
            return vdr;
        }

        if (key == null) {
            throw new DecodingException("AES key for given address not specified.");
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
            throw new DecodingException(newDecyptionExceptionMsg());
        }
        vdr = result;
    }

    private void decryptAesCbcIv(byte[] key, final int len) throws DecodingException {
        byte[] iv = createIv();
        byte[] result = AesCrypt.newAesCrypt(key, iv).decrypt(this.vdr, len);

        if (!(result[0] == 0x2f && result[1] == 0x2f)) {
            throw new DecodingException(newDecyptionExceptionMsg());
        }
        System.arraycopy(result, 0, vdr, 0, len);

    }

    private String newDecyptionExceptionMsg() {
        String deviceId = linkLayerSecondaryAddress.getDeviceId().toString();
        String manId = linkLayerSecondaryAddress.getManufacturerId();
        return String.format("%s - %s - Decryption unsuccessful! Wrong AES/CTR Key?", deviceId, manId);
    }

    private byte[] createIv() {
        byte[] iv = new byte[16];
        byte[] saBytes = linkLayerSecondaryAddress.asByteArray();

        if (linkLayerSecondaryAddress.isLongHeader()) {
            System.arraycopy(saBytes, 0, iv, 4, 2); // Manufacture
            System.arraycopy(saBytes, 2, iv, 0, 4); // Identification
            System.arraycopy(saBytes, 6, iv, 6, 2); // Version and Device Type
        }
        else if (ciField == 0x72) {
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
        byte[] key = keyMap.get(linkLayerSecondaryAddress);
        if (key != null) {
            return key;
        }

        String msg = "Unable to decode encrypted payload because no key for the following secondary address was registered: "
                + linkLayerSecondaryAddress;
        throw new DecodingException(msg);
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
