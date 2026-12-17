package io.polente.mesh.proto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Arrays;
import org.junit.jupiter.api.Test;

class PacketCodecRejectionTest {

    private static byte[] validWire() {
        return PacketCodec.encode(new DataPacket(
                0x0102030405060708L, 9L, 42, StreamFlags.PAYLOAD, new byte[24]));
    }

    @Test
    void rejectsDatagramLargerThanMaximum() {
        byte[] oversized = new byte[Protocol.MAX_DATAGRAM_SIZE + 1];
        oversized[0] = (byte) Protocol.VERSION;
        oversized[1] = (byte) PacketType.KEEPALIVE.code();
        oversized[2] = (byte) Protocol.FLAG_ENCRYPTED;
        assertThrows(ProtocolException.class, () -> PacketCodec.decode(oversized));
    }

    @Test
    void rejectsWrongVersion() {
        byte[] wire = validWire();
        wire[0] = 2;
        assertThrows(ProtocolException.class, () -> PacketCodec.decode(wire));
    }

    @Test
    void rejectsUnknownAndReservedTypeCodes() {
        for (int typeCode : new int[] {0x00, 0x01, 0x02, 0x07, 0x10, 0xFF}) {
            byte[] wire = validWire();
            wire[1] = (byte) typeCode;
            assertThrows(ProtocolException.class, () -> PacketCodec.decode(wire),
                    "type code 0x" + Integer.toHexString(typeCode));
        }
    }

    @Test
    void rejectsMissingEncryptedFlagAndUnknownFlagBits() {
        for (int flags : new int[] {0x00, 0x02, 0x03, 0x80}) {
            byte[] wire = validWire();
            wire[2] = (byte) flags;
            assertThrows(ProtocolException.class, () -> PacketCodec.decode(wire),
                    "flags 0x" + Integer.toHexString(flags));
        }
    }

    @Test
    void rejectsNonZeroReservedByte() {
        byte[] wire = validWire();
        wire[3] = 1;
        assertThrows(ProtocolException.class, () -> PacketCodec.decode(wire));
    }

    @Test
    void rejectsZeroSessionId() {
        byte[] wire = validWire();
        Arrays.fill(wire, 4, 12, (byte) 0);
        assertThrows(ProtocolException.class, () -> PacketCodec.decode(wire));
    }

    @Test
    void rejectsNonPositiveCounter() {
        byte[] wire = validWire();
        Arrays.fill(wire, 12, 20, (byte) 0); // counter = 0
        assertThrows(ProtocolException.class, () -> PacketCodec.decode(wire));
        wire[12] = (byte) 0xFF;              // counter = 0xFF00000000000000, i.e. negative as signed long
        assertThrows(ProtocolException.class, () -> PacketCodec.decode(wire));
    }

    @Test
    void rejectsEveryPrefixShorterThanHeaderPlusTag() {
        byte[] wire = validWire();
        int minimum = PacketType.DATA.headerSize() + Protocol.AEAD_TAG_SIZE;
        for (int length = 0; length < minimum; length++) {
            byte[] prefix = Arrays.copyOf(wire, length);
            int expectedLength = length;
            assertThrows(ProtocolException.class, () -> PacketCodec.decode(prefix),
                    "prefix length " + expectedLength);
        }
    }

    @Test
    void ciphertextShorterThanOriginalStillDecodesForTheAeadLayerToReject() {
        // Framing cannot detect a cut ciphertext: any length >= tag size is structurally valid.
        // Only the Poly1305 tag check (session cipher, later milestone) rejects it.
        byte[] wire = validWire();
        int minimum = PacketType.DATA.headerSize() + Protocol.AEAD_TAG_SIZE;
        for (int length = minimum; length < wire.length; length++) {
            Packet decoded = PacketCodec.decode(Arrays.copyOf(wire, length));
            assertEquals(PacketType.DATA, decoded.type());
        }
    }

    @Test
    void rejectsCiphertextWithoutRoomForTheTag() {
        // 25-byte DATA header + 15 bytes is 40 bytes: above the global minimum, below DATA's minimum.
        byte[] wire = new byte[PacketType.DATA.headerSize() + Protocol.AEAD_TAG_SIZE - 1];
        wire[0] = (byte) Protocol.VERSION;
        wire[1] = (byte) PacketType.DATA.code();
        wire[2] = (byte) Protocol.FLAG_ENCRYPTED;
        wire[8] = 1;  // sessionId
        wire[19] = 1; // counter
        wire[24] = (byte) StreamFlags.PAYLOAD;
        assertThrows(ProtocolException.class, () -> PacketCodec.decode(wire));
    }
}
