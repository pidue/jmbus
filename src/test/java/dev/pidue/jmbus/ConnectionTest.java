/**
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
package dev.pidue.jmbus;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import org.junit.jupiter.api.Test;

/** Reads through a real socket, from a converter that answers each request with the next prepared answer. */
class ConnectionTest {

    private static final byte[] ACK = { (byte) 0xe5 };

    private final List<String> requests = new CopyOnWriteArrayList<>();

    private interface Use {
        void of(MBusConnection connection) throws IOException;
    }

    private void against(Use use, byte[]... answers) throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            Thread converter = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    InputStream in = socket.getInputStream();
                    for (byte[] answer : answers) {
                        // every request in these tests is a short frame of five bytes
                        byte[] request = in.readNBytes(5);
                        if (request.length < 5) {
                            return;
                        }
                        requests.add(HexUtils.bytesToHex(request));
                        socket.getOutputStream().write(answer);
                    }
                    in.read();
                } catch (IOException e) {
                    // the client is gone
                }
            });
            converter.start();
            try (MBusConnection connection = MBusConnection
                    .newTcpBuilder(server.getInetAddress().getHostAddress(), server.getLocalPort())
                    .setTimeout(5000)
                    .build()) {
                use.of(connection);
            }
            converter.join(5000);
        }
    }

    private static byte[] afterIdle(int idle, byte[] frame) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(new byte[idle], 0, idle);
        out.write(frame, 0, frame.length);
        return out.toByteArray();
    }

    @Test
    void skipsLineIdleBeforeAMessage() throws Exception {
        byte[] frame = Frames.wired("0c13 45230100");
        against(connection -> {
            assertEquals(1, connection.read(1).getDataRecords().size());
            assertEquals(1, connection.read(1).getDataRecords().size());
        }, afterIdle(25, frame), afterIdle(512, frame));
    }

    @Test
    void givesUpOnALineThatIsOnlyNoise() throws Exception {
        against(connection -> assertThrows(IOException.class, () -> connection.read(1)), new byte[513]);
    }

    @Test
    void refusesADamagedAnswer() throws Exception {
        byte[] frame = Frames.wired("0c13 45230100");
        frame[frame.length - 4] ^= 0x01;
        against(connection -> assertThrows(IOException.class, () -> connection.read(1)), frame);
    }

    @Test
    void aBroadcastLinkResetResetsTheFrameCountBitOfEveryMeter() throws Exception {
        byte[] frame = Frames.wired("0c13 45230100");
        against(connection -> {
            connection.read(1);
            connection.linkReset(0xfe);
            connection.read(1);
        }, frame, ACK, frame);

        // 7B both times: without the reset the second read would send 5B
        assertEquals(List.of("107B017C16", "1040FE3E16", "107B017C16"), requests);
    }

    @Test
    void readsAtTheBroadcastAddress() throws Exception {
        against(connection -> assertEquals(1, connection.read(0xfe).getDataRecords().size()),
                Frames.wired("0c13 45230100"));
        assertEquals(List.of("107BFE7916"), requests);
    }
}
