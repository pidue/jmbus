/**
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
package dev.pidue.jmbus;

import java.util.Arrays;

/**
 * A run of bytes of a message and what the decoder read it as.
 * 
 * The decoder makes these while it decodes, so they say what it did and not what it should have done.
 * 
 * @see VariableDataStructure#getMessageParts()
 * @see VariableDataStructure#getPayloadParts()
 */
public final class MessagePart {

    /** What a part is. */
    public enum Kind {
        /** The start byte of a wired frame, 0x68. It is sent twice. */
        START,
        /** The length field of the link layer. A wired frame has it twice. */
        LENGTH,
        CONTROL_FIELD,
        /** The primary address of a wired frame. */
        ADDRESS_FIELD,
        MANUFACTURER,
        IDENTIFICATION_NUMBER,
        VERSION,
        DEVICE_TYPE,
        /** A CI field. A message has more than one if one layer wraps another. */
        CI_FIELD,
        /** The communication control field of an extended link layer. */
        COMMUNICATION_CONTROL,
        ACCESS_NUMBER,
        /** The session number of an extended link layer. */
        SESSION_NUMBER,
        /** The checksum an extended link layer has of its payload. */
        PAYLOAD_CHECKSUM,
        /** An authentication and fragmentation layer (AFL), after its CI field. */
        AUTHENTICATION,
        STATUS,
        CONFIGURATION_FIELD,
        CONFIGURATION_FIELD_EXTENSION,
        /** Encrypted data. */
        ENCRYPTED,
        /** Data after the encrypted blocks that is not encrypted. */
        UNENCRYPTED,
        /** A data record. */
        RECORD,
        /** One or more fill bytes, 0x2f. */
        FILLER,
        /** Manufacturer specific data, with the bytes that announce it. */
        MANUFACTURER_DATA,
        /** Bytes the decoder did not read. */
        NOT_READ,
        /** The checksum of a wired frame. */
        CHECKSUM,
        /** The stop byte of a wired frame, 0x16. */
        STOP
    }

    private final Kind kind;
    private final int offset;
    private final byte[] bytes;
    private final DataRecord dataRecord;

    /**
     * Makes a part of a message.
     * 
     * @param kind
     *            what the part is.
     * @param buffer
     *            the message.
     * @param offset
     *            the offset of the part in the message.
     * @param length
     *            the number of bytes of the part.
     */
    public MessagePart(Kind kind, byte[] buffer, int offset, int length) {
        this(kind, buffer, offset, length, offset, null);
    }

    MessagePart(Kind kind, byte[] buffer, int from, int length, int offset, DataRecord dataRecord) {
        this.kind = kind;
        this.offset = offset;
        this.bytes = Arrays.copyOfRange(buffer, from, from + length);
        this.dataRecord = dataRecord;
    }

    public Kind getKind() {
        return kind;
    }

    /**
     * Returns the offset of the first byte of this part.
     * 
     * @return the offset from the start of the message, or from the start of the payload if the payload was decrypted.
     */
    public int getOffset() {
        return offset;
    }

    /**
     * Returns the number of bytes of this part.
     * 
     * @return the length.
     */
    public int getLength() {
        return bytes.length;
    }

    /**
     * Returns the bytes of this part.
     * 
     * @return a copy of the bytes.
     */
    public byte[] getBytes() {
        return bytes.clone();
    }

    /**
     * Returns the bytes of this part as an unsigned integer, least significant byte first.
     * 
     * @return the value of the first four bytes at most.
     */
    public long getValue() {
        long value = 0;
        for (int i = Math.min(bytes.length, 4) - 1; i >= 0; i--) {
            value = value << 8 | bytes[i] & 0xff;
        }
        return value;
    }

    /**
     * Returns the data record this part is.
     * 
     * @return the record, or null if this part is not a {@link Kind#RECORD}.
     */
    public DataRecord getDataRecord() {
        return dataRecord;
    }

    @Override
    public String toString() {
        return kind + " at " + offset + ": " + HexUtils.bytesToHex(bytes);
    }

}
