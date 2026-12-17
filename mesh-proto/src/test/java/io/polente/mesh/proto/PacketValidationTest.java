package io.polente.mesh.proto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class PacketValidationTest {

    private static byte[] tag() {
        byte[] out = new byte[Protocol.AEAD_TAG_SIZE];
        Arrays.fill(out, (byte) 0x42);
        return out;
    }

    @Test
    void constructorCopiesCiphertextDefensively() {
        byte[] ciphertext = tag();
        DataPacket packet = new DataPacket(1L, 1L, 1, StreamFlags.PAYLOAD, ciphertext);
        ciphertext[0] = 0x7F;
        assertEquals(0x42, packet.ciphertext()[0]);
    }

    @Test
    void allPacketTypesRejectZeroSessionIdAndZeroCounter() {
        assertThrows(IllegalArgumentException.class, () -> new KeepAlive(0L, 1L, tag()));
        assertThrows(IllegalArgumentException.class, () -> new KeepAlive(1L, 0L, tag()));
        assertThrows(IllegalArgumentException.class, () -> new Probe(0L, 1L, 1, tag()));
        assertThrows(IllegalArgumentException.class, () -> new Probe(1L, 0L, 1, tag()));
        assertThrows(IllegalArgumentException.class, () -> new DataPacket(0L, 1L, 1, StreamFlags.PAYLOAD, tag()));
        assertThrows(IllegalArgumentException.class, () -> new DataPacket(1L, 0L, 1, StreamFlags.PAYLOAD, tag()));
        assertThrows(IllegalArgumentException.class,
                () -> new RelayForward(0L, 1L, 9L, 9L, tag()));
        assertThrows(IllegalArgumentException.class,
                () -> new RelayForward(1L, 0L, 9L, 9L, tag()));
    }

    @Test
    void allPacketTypesRejectShortAndOversizedCiphertext() {
        byte[] tooShort = new byte[Protocol.AEAD_TAG_SIZE - 1];
        byte[] keepAliveTooBig = new byte[PacketType.KEEPALIVE.maxCiphertextSize() + 1];
        assertThrows(IllegalArgumentException.class, () -> new KeepAlive(1L, 1L, tooShort));
        assertThrows(IllegalArgumentException.class, () -> new Probe(1L, 1L, 1, tooShort));
        assertThrows(IllegalArgumentException.class, () -> new DataPacket(1L, 1L, 1, StreamFlags.PAYLOAD, tooShort));
        assertThrows(IllegalArgumentException.class, () -> new RelayForward(1L, 1L, 9L, 9L, tooShort));
        assertThrows(IllegalArgumentException.class, () -> new KeepAlive(1L, 1L, keepAliveTooBig));
    }

    @Test
    void nullCiphertextIsRejectedWithNullPointerException() {
        assertThrows(NullPointerException.class, () -> new KeepAlive(1L, 1L, null));
        assertThrows(NullPointerException.class, () -> new DataPacket(1L, 1L, 1, StreamFlags.PAYLOAD, null));
    }

    @Test
    void dataPacketRejectsZeroStreamId() {
        assertThrows(IllegalArgumentException.class,
                () -> new DataPacket(1L, 1L, 0, StreamFlags.PAYLOAD, tag()));
        assertThrows(IllegalArgumentException.class,
                () -> new DataPacket(1L, 1L, -5, StreamFlags.PAYLOAD, tag()));
    }

    @Test
    void relayForwardRejectsZeroDestinationAndToken() {
        assertThrows(IllegalArgumentException.class, () -> new RelayForward(1L, 1L, 0L, 9L, tag()));
        assertThrows(IllegalArgumentException.class, () -> new RelayForward(1L, 1L, 9L, 0L, tag()));
    }

    @ParameterizedTest
    @ValueSource(ints = {
            StreamFlags.OPEN,
            StreamFlags.OPEN | StreamFlags.PAYLOAD,
            StreamFlags.PAYLOAD,
            StreamFlags.FIN,
            StreamFlags.PAYLOAD | StreamFlags.FIN,
            StreamFlags.RST
    })
    void acceptsLegalMuxFlagCombinations(int flags) {
        assertDoesNotThrow(() -> StreamFlags.validate(flags));
        assertDoesNotThrow(() -> new DataPacket(1L, 1L, 1, flags, tag()));
    }

    @ParameterizedTest
    @ValueSource(ints = {
            0x00,
            0x10,
            0x80,
            0xFF,
            StreamFlags.RST | StreamFlags.PAYLOAD,
            StreamFlags.RST | StreamFlags.OPEN,
            StreamFlags.RST | StreamFlags.FIN,
            StreamFlags.OPEN | StreamFlags.FIN,
            StreamFlags.OPEN | StreamFlags.PAYLOAD | StreamFlags.FIN
    })
    void rejectsIllegalMuxFlagCombinations(int flags) {
        assertThrows(ProtocolException.class, () -> StreamFlags.validate(flags));
        assertThrows(ProtocolException.class, () -> new DataPacket(1L, 1L, 1, flags, tag()));
    }

    @Test
    void equalsAndHashCodeCoverCiphertextContent() {
        DataPacket a = new DataPacket(1L, 1L, 1, StreamFlags.PAYLOAD, tag());
        DataPacket b = new DataPacket(1L, 1L, 1, StreamFlags.PAYLOAD, tag());
        byte[] other = tag();
        other[15] = 0x43;
        DataPacket c = new DataPacket(1L, 1L, 1, StreamFlags.PAYLOAD, other);
        assertEquals(a, b);
        assertEquals(a.hashCode(), b.hashCode());
        assertEquals(a, a);
        if (a.equals(c)) {
            throw new AssertionError("packets with different ciphertext must not be equal");
        }
        assertArrayEquals(tag(), a.ciphertext());
    }

    @Test
    void packetTypesMapToUniqueCodes() {
        java.util.Set<Integer> codes = new java.util.HashSet<>();
        for (PacketType type : PacketType.values()) {
            if (!codes.add(type.code())) {
                throw new AssertionError("duplicate packet type code " + type.code());
            }
            assertEquals(type, PacketType.fromCode(type.code()));
        }
    }
}
