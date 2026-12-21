/**
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
package dev.pidue.jmbus;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.util.Arrays;
import java.util.Collections;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.Test;

import dev.pidue.jmbus.wireless.WMBusMessage;

class WirelessMessageTest {

    private static final byte[] KEY = Frames.hex("000102030405060708090a0b0c0d0e0f");
    private static final String VOLUME = "0c13 45230100"; // 12.345 m3

    private static VariableDataStructure decode(byte[] afterLinkLayer, byte[] key) throws Exception {
        SecondaryAddress address = SecondaryAddress.newFromWMBusHeader(Frames.hex(Frames.RADIO_ADDRESS), 0);
        Map<SecondaryAddress, byte[]> keys = key == null ? Collections.emptyMap()
                : Collections.singletonMap(address, key);
        VariableDataStructure data = WMBusMessage.decode(Frames.wireless(afterLinkLayer), null, keys)
                .getVariableDataResponse();
        data.decode();
        return data;
    }

    private static void assertVolume(VariableDataStructure data) {
        assertEquals(1, data.getDataRecords().size());
        assertEquals(new BigDecimal("12.345"), data.getDataRecords().get(0).getScaledDecimalValue());
    }

    private static byte[] aes(String mode, byte[] key, byte[] iv, byte[] plain) throws Exception {
        Cipher cipher = Cipher.getInstance(mode);
        SecretKeySpec spec = new SecretKeySpec(key, "AES");
        if (iv == null) {
            cipher.init(Cipher.ENCRYPT_MODE, spec);
        }
        else {
            cipher.init(Cipher.ENCRYPT_MODE, spec, new IvParameterSpec(iv));
        }
        return cipher.doFinal(plain);
    }

    /** AES-CMAC of one full block, RFC 4493, written here so that the library's own is not its judge. */
    private static byte[] cmacOfOneBlock(byte[] key, byte[] block) throws Exception {
        byte[] l = aes("AES/ECB/NoPadding", key, null, new byte[16]);
        byte[] input = new byte[16];
        for (int i = 0; i < 16; i++) {
            int next = i < 15 ? (l[i + 1] & 0x80) >> 7 : 0;
            input[i] = (byte) ((l[i] << 1) | next);
        }
        if ((l[0] & 0x80) != 0) {
            input[15] ^= (byte) 0x87;
        }
        for (int i = 0; i < 16; i++) {
            input[i] ^= block[i];
        }
        return aes("AES/ECB/NoPadding", key, null, input);
    }

    @Test
    void theTestsOwnCmacIsRfc4493() throws Exception {
        assertArrayEquals(Frames.hex("070a16b46b4d4144f79bdd9dd04a287c"),
                cmacOfOneBlock(Frames.hex("2b7e151628aed2a6abf7158809cf4f3c"),
                        Frames.hex("6bc1bee22e409f96e93d7e117393172a")));
    }

    @Test
    void readsRecordsBehindAnExtendedLinkLayer() throws Exception {
        VariableDataStructure data = decode(Frames.hex("8c 20 91 78", VOLUME), null);
        assertVolume(data);
        assertEquals(0x91, data.getAccessNumber());
        assertEquals(0x8c, data.getCiField());
    }

    @Test
    void readsAShortHeaderBehindAnExtendedLinkLayer() throws Exception {
        assertVolume(decode(Frames.hex("8c 20 91 7a 92 00 0000", VOLUME), null));
    }

    @Test
    void namesATransportLayerItCannotRead() {
        DecodingException refused = assertThrows(DecodingException.class,
                () -> decode(Frames.hex("8c 20 91 8a", VOLUME), null));
        assertTrue(refused.getMessage().contains("0x8A"), refused.getMessage());
    }

    @Test
    void decryptsSecurityMode5() throws Exception {
        byte[] iv = Frames.hex(Frames.RADIO_ADDRESS, "9292929292929292");
        byte[] encrypted = aes("AES/CBC/NoPadding", KEY, iv, padded());
        byte[] message = Frames.hex("7a 92 00 1005", HexUtils.bytesToHex(encrypted));

        assertVolume(decode(message, KEY));
        assertThrows(DecodingException.class, () -> decode(message, new byte[16]));
        assertThrows(DecodingException.class, () -> decode(message, null));
    }

    @Test
    void decryptsSecurityMode7() throws Exception {
        String counter = "11223344";
        byte[] messageKey = cmacOfOneBlock(KEY, Frames.hex("00", counter, "78563412", "07070707070707"));
        byte[] encrypted = aes("AES/CBC/NoPadding", messageKey, new byte[16], padded());
        // extended link layer, then the AFL with its message counter, then a short header with its extension
        byte[] message = Frames.hex("8c 20 91", "90 0f 002c 25", counter, "a1a2a3a4a5a6a7a8", "7a 92 10 1007 10",
                HexUtils.bytesToHex(encrypted));

        VariableDataStructure data = decode(message, KEY);
        assertVolume(data);
        assertArrayEquals(padded(), data.getVdr());
        // the status byte of the header after the AFL
        assertEquals(0x10, data.getStatus());
        assertThrows(DecodingException.class, () -> decode(message, new byte[16]));
        assertThrows(DecodingException.class, () -> decode(message, null));

        // a CI field is at its place, and not at the first byte that has its value
        byte[] lastOfTheMac = message.clone();
        lastOfTheMac[19] = 0x7a;
        assertVolume(decode(lastOfTheMac, KEY));
    }

    @Test
    void manufacturerDataIsWhole() throws Exception {
        assertArrayEquals(Frames.hex("a1a2a3a4"),
                decode(Frames.hex("78", VOLUME, "0f a1a2a3a4"), null).getManufacturerData());
        assertArrayEquals(Frames.hex("b504001a"),
                decode(Frames.hex("78", VOLUME, "0d7f b504001a"), null).getManufacturerData());
    }

    /** One AES block: two filler bytes, a volume, and filler bytes to the end. */
    private static byte[] padded() {
        byte[] block = new byte[16];
        Arrays.fill(block, (byte) 0x2f);
        byte[] volume = Frames.hex(VOLUME);
        System.arraycopy(volume, 0, block, 2, volume.length);
        return block;
    }
}
