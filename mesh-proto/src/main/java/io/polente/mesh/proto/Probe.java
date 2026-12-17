package io.polente.mesh.proto;

import java.util.Arrays;

/**
 * {@code PROBE}: path validation / RTT probe, 24-byte header ({@code u32 probeId}).
 */
public record Probe(long sessionId, long counter, int probeId, byte[] ciphertext) implements Packet {

    public Probe {
        Protocol.requireSessionHeader(sessionId, counter);
        Protocol.requireCiphertext(PacketType.PROBE, ciphertext);
        ciphertext = ciphertext.clone();
    }

    @Override
    public PacketType type() {
        return PacketType.PROBE;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof Probe other
                && sessionId == other.sessionId
                && counter == other.counter
                && probeId == other.probeId
                && Arrays.equals(ciphertext, other.ciphertext);
    }

    @Override
    public int hashCode() {
        int result = Long.hashCode(sessionId);
        result = 31 * result + Long.hashCode(counter);
        result = 31 * result + Integer.hashCode(probeId);
        return 31 * result + Arrays.hashCode(ciphertext);
    }

    @Override
    public String toString() {
        return "Probe[sessionId=0x%016x, counter=%d, probeId=%d, ciphertext=%dB]"
                .formatted(sessionId, counter, Integer.toUnsignedString(probeId), ciphertext.length);
    }
}
