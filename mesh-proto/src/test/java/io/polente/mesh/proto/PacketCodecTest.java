package io.polente.mesh.proto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.Test;

class PacketCodecTest {

    private static final HexFormat HEX = HexFormat.of();
    private static final long SESSION = 0x0102030405060708L;

    private static byte[] filled(int length, int value) {
        byte[] out = new byte[length];
        Arrays.fill(out, (byte) value);
        return out;
    }

    private static List<Packet> samplePackets() {
        return List.of(
                new KeepAlive(SESSION, 1L, filled(16, 0x11)),
                new Probe(SESSION, 2L, 0xDEADBEEF, filled(20, 0x22)),
                new DataPacket(SESSION, 3L, 7, StreamFlags.OPEN | StreamFlags.PAYLOAD, filled(40, 0x33)),
                new RelayForward(SESSION, 4L, 0x0A0B0C0D0E0F1011L, 0xFFL, filled(30, 0x44)));
    }

    @Test
    void everyPacketTypeRoundTrips() {
        for (Packet packet : samplePackets()) {
            byte[] wire = PacketCodec.encode(packet);
            Packet decoded = PacketCodec.decode(wire);
            assertEquals(packet, decoded);
            assertEquals(packet.type(), decoded.type());
            assertEquals(packet.sessionId(), decoded.sessionId());
            assertEquals(packet.counter(), decoded.counter());
            assertArrayEquals(packet.ciphertext(), decoded.ciphertext());
        }
    }

    @Test
    void headerSizesAreLockedToTheSpec() {
        assertEquals(20, PacketType.KEEPALIVE.headerSize());
        assertEquals(24, PacketType.PROBE.headerSize());
        assertEquals(25, PacketType.DATA.headerSize());
        assertEquals(36, PacketType.RELAY_FORWARD.headerSize());
        assertEquals(1180, PacketType.KEEPALIVE.maxCiphertextSize());
        assertEquals(1176, PacketType.PROBE.maxCiphertextSize());
        assertEquals(1175, PacketType.DATA.maxCiphertextSize());
        assertEquals(1164, PacketType.RELAY_FORWARD.maxCiphertextSize());
    }

    @Test
    void dataPacketLayoutIsExact() {
        DataPacket packet = new DataPacket(
                0x0102030405060708L, 0x1122334455667788L, 42,
                StreamFlags.PAYLOAD | StreamFlags.FIN, filled(16, 0xAA));
        String expected = "01050100"       // version=1, type=DATA(0x05), flags=ENCRYPTED, reserved=0
                + "0102030405060708"       // sessionId
                + "1122334455667788"       // counter
                + "0000002a"               // streamId = 42
                + "06"                     // muxFlags = PAYLOAD | FIN
                + "aa".repeat(16);         // ciphertext || tag placeholder
        assertEquals(expected, HEX.formatHex(PacketCodec.encode(packet)));
    }

    @Test
    void relayForwardLayoutIsExact() {
        RelayForward packet = new RelayForward(
                1L, 2L, 0x0A0B0C0D0E0F1011L, 0xFFL, filled(16, 0xBB));
        String expected = "01060100"       // version=1, type=RELAY_FORWARD(0x06), flags=ENCRYPTED, reserved=0
                + "0000000000000001"       // sessionId
                + "0000000000000002"       // counter
                + "0a0b0c0d0e0f1011"       // destinationNodeId
                + "00000000000000ff"       // tokenId
                + "bb".repeat(16);
        assertEquals(expected, HEX.formatHex(PacketCodec.encode(packet)));
    }

    @Test
    void aadIsExactlyTheEncodedHeaderPrefix() {
        for (Packet packet : samplePackets()) {
            byte[] wire = PacketCodec.encode(packet);
            assertArrayEquals(Arrays.copyOf(wire, packet.type().headerSize()), PacketCodec.aad(packet));
        }
    }

    @Test
    void probeIdRoundTripsThroughUnsignedEncoding() {
        Probe packet = new Probe(1L, 1L, -1, filled(16, 0x01)); // 0xFFFFFFFF unsigned
        assertEquals(-1, ((Probe) PacketCodec.decode(PacketCodec.encode(packet))).probeId());
    }

    @Test
    void acceptsDatagramOfExactlyTheMaximumSize() {
        int max = PacketType.DATA.maxCiphertextSize();
        DataPacket packet = new DataPacket(SESSION, 1L, 1, StreamFlags.PAYLOAD, filled(max, 0x77));
        byte[] wire = PacketCodec.encode(packet);
        assertEquals(Protocol.MAX_DATAGRAM_SIZE, wire.length);
        assertEquals(packet, PacketCodec.decode(wire));
    }
}
