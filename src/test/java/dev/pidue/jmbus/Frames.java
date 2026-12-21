/**
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
package dev.pidue.jmbus;

import java.io.ByteArrayOutputStream;

/** Builds invented messages. No frame in these tests comes from a real meter. */
final class Frames {

    /** Device 12345678 of the invented manufacturer "TST", version 1, heat meter, as in a long header. */
    static final String LONG_ADDRESS = "78563412" + "7452" + "01" + "04";
    /** The same device as in a wireless link layer. */
    static final String RADIO_ADDRESS = "7452" + "78563412" + "01" + "04";

    static byte[] hex(String... parts) {
        return HexUtils.hexToBytes(String.join("", parts).replace(" ", ""));
    }

    /** A wired RSP_UD frame with a long header and these records. */
    static byte[] wired(String records) {
        return wired("0000", records);
    }

    /** The same with this configuration field. */
    static byte[] wired(String configuration, String records) {
        byte[] user = hex("08", "01", "72", LONG_ADDRESS, "2a", "00", configuration, records);
        ByteArrayOutputStream frame = new ByteArrayOutputStream();
        frame.write(0x68);
        frame.write(user.length);
        frame.write(user.length);
        frame.write(0x68);
        int sum = 0;
        for (byte b : user) {
            frame.write(b);
            sum += b;
        }
        frame.write(sum);
        frame.write(0x16);
        return frame.toByteArray();
    }

    /** A wireless SND_NR message whose link layer is followed by these bytes. */
    static byte[] wireless(byte[] afterLinkLayer) {
        String body = "44" + RADIO_ADDRESS + HexUtils.bytesToHex(afterLinkLayer);
        return hex(String.format("%02x", body.length() / 2), body);
    }

    static VariableDataStructure decodeWired(String records) throws Exception {
        byte[] frame = wired(records);
        VariableDataStructure data = MBusMessage.decode(frame, frame.length).getVariableDataResponse();
        data.decode();
        return data;
    }

    private Frames() {
    }
}
