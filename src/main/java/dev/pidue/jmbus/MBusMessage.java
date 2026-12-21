/**
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
package dev.pidue.jmbus;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import dev.pidue.jmbus.MessagePart.Kind;

/**
 * 
 * Represents a wired M-Bus link layer message according to EN 13757-2. The messages are in format class FT 1.2
 * according to IEC 60870-5-2.
 * 
 * If the M-Bus message is of frame type Long Frame it contains user data and it contains the following fields:
 * <ul>
 * <li>Length (1 byte) -</li>
 * <li>Control field (1 byte) -</li>
 * <li>Address field (1 byte) -</li>
 * <li>CI field (1 byte) -</li>
 * <li>The APDU (Variable Data Response) -</li>
 * </ul>
 */
public class MBusMessage {

    private static final int RSP_UD_HEADER_LENGTH = 6;
    /** The length field counts the C and the A field too. */
    private static final int LENGTH_BEFORE_CI = 2;

    public enum MessageType {
        // the other message types (e.g. SND_NKE, REQ_UD2) cannot be sent from slave to master and are therefore
        // omitted.
        SINGLE_CHARACTER(0xE5),
        RSP_UD(0x68);

        private static final MessageType[] VALUES = values();
        private final int value;

        private MessageType(int value) {
            this.value = value;
        }

        private static MessageType messageTypeFor(byte value) throws IOException {
            int vAsint = value & 0xff;
            for (MessageType messageType : VALUES) {
                if (vAsint == messageType.value) {
                    return messageType;
                }
            }
            throw new IOException(String.format("Unexpected first frame byte: 0x%02X.", value));
        }
    }

    private final MessageType messageType;
    private final int addressField;
    private final VariableDataStructure variableDataStructure;

    private MBusMessage(MessageType messageType, int addressField, VariableDataStructure variableDataStructure) {
        this.messageType = messageType;
        this.addressField = addressField;
        this.variableDataStructure = variableDataStructure;
    }

    /**
     * Decodes the link layer of a wired M-Bus message. Call {@link VariableDataStructure#decode()} on
     * {@link #getVariableDataResponse()} to decode the data records.
     * 
     * @param buffer
     *            the message, from its start byte to its stop byte.
     * @param length
     *            the number of bytes of the message.
     * @return the message.
     * @throws IOException
     *             if the frame is damaged: a wrong start byte, length or checksum.
     */
    public static MBusMessage decode(byte[] buffer, int length) throws IOException {
        return decode(buffer, length, Collections.<SecondaryAddress, byte[]>emptyMap());
    }

    /**
     * Decodes the link layer of a wired M-Bus message whose data may be encrypted.
     * 
     * @param buffer
     *            the message, from its start byte to its stop byte.
     * @param length
     *            the number of bytes of the message.
     * @param keyMap
     *            the AES keys, by the secondary address in the long header of the message.
     * @return the message.
     * @throws IOException
     *             if the frame is damaged: a wrong start byte, length or checksum.
     */
    public static MBusMessage decode(byte[] buffer, int length, Map<SecondaryAddress, byte[]> keyMap)
            throws IOException {
        MessageType messageType = MessageType.messageTypeFor(buffer[0]);
        int addressField;
        VariableDataStructure variableDataStructure;

        switch (messageType) {
        case SINGLE_CHARACTER:
            addressField = 0;
            variableDataStructure = null;
            break;
        case RSP_UD:
            int messageLength = getLongFrameMessageLength(buffer, length);
            checkLongFrameFields(buffer);
            checkLongFrameChecksum(buffer, length);
            addressField = buffer[5] & 0xff;
            variableDataStructure = new VariableDataStructure(buffer, RSP_UD_HEADER_LENGTH,
                    messageLength - LENGTH_BEFORE_CI, null, keyMap);
            break;
        default:
            // should not occur.
            throw new RuntimeException("Case not supported " + messageType);
        }

        return new MBusMessage(messageType, addressField, variableDataStructure);
    }

    private static void checkLongFrameFields(byte[] buffer) throws IOException {
        if (buffer[1] != buffer[2]) {
            throw new IOException("Length fields are not identical in long frame!");
        }

        if (buffer[3] != MessageType.RSP_UD.value) {
            throw new IOException("Fourth byte of long frame was not 0x68.");
        }

        int controlField = buffer[4] & 0xff;

        if ((controlField & 0xcf) != 0x08) {
            throw new IOException(String.format("Unexpected control field value: 0x%02X.", controlField));
        }
    }

    private static void checkLongFrameChecksum(byte[] buffer, int length) throws IOException {
        // the checksum covers the C field to the last byte of user data
        int checksum = 0;
        for (int i = 4; i < length - 2; i++) {
            checksum += buffer[i];
        }
        checksum &= 0xff;

        int received = buffer[length - 2] & 0xff;
        if (checksum != received) {
            throw new IOException(String.format("Wrong checksum in long frame. Received: 0x%02X, calculated: 0x%02X.",
                    received, checksum));
        }
    }

    private static int getLongFrameMessageLength(byte[] buffer, int length) throws IOException {
        int messageLength = buffer[1] & 0xff;

        if (messageLength != length - RSP_UD_HEADER_LENGTH) {
            throw new IOException("Wrong length field in frame header does not match the buffer length. Length field: "
                    + messageLength + ", buffer length: " + length + " !");
        }
        return messageLength;
    }

    /**
     * Returns the parts of the link layer of a long frame. It checks nothing, so it also reads a damaged frame, as far as
     * the frame goes.
     * 
     * @param buffer
     *            the message, from its start byte on.
     * @return the parts, without the data between the link layer's own fields.
     */
    public static List<MessagePart> linkLayerParts(byte[] buffer) {
        List<MessagePart> parts = new ArrayList<>();
        Kind[] first = { Kind.START, Kind.LENGTH, Kind.LENGTH, Kind.START, Kind.CONTROL_FIELD, Kind.ADDRESS_FIELD };
        for (int i = 0; i < first.length && i < buffer.length; i++) {
            parts.add(new MessagePart(first[i], buffer, i, 1));
        }
        if (buffer.length > 1) {
            int checksumAt = 4 + (buffer[1] & 0xff);
            if (checksumAt >= RSP_UD_HEADER_LENGTH && checksumAt + 2 <= buffer.length) {
                parts.add(new MessagePart(Kind.CHECKSUM, buffer, checksumAt, 1));
                parts.add(new MessagePart(Kind.STOP, buffer, checksumAt + 1, 1));
            }
        }
        return parts;
    }

    public int getAddressField() {
        return addressField;
    }

    public MessageType getMessageType() {
        return messageType;
    }

    public VariableDataStructure getVariableDataResponse() {
        return variableDataStructure;
    }

    @Override
    public String toString() {
        return new StringBuilder().append("message type: ")
                .append(messageType)
                .append("\naddress field: ")
                .append(addressField & 0xff)
                .append("\nVariable Data Structure:\n")
                .append(variableDataStructure)
                .toString();
    }

}
