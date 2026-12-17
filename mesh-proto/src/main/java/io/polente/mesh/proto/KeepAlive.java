package io.polente.mesh.proto;

import java.util.Arrays;

/**
 * {@code KEEPALIVE}: liveness plus NAT binding refresh, 20-byte header, no type-specific fields.
 */
public record KeepAlive(long sessionId, long counter, byte[] ciphertext) implements Packet {

    public KeepAlive {
        Protocol.requireSessionHeader(sessionId, counter);
        Protocol.requireCiphertext(PacketType.KEEPALIVE, ciphertext);
        ciphertext = ciphertext.clone();
    }

    @Override
    public PacketType type() {
        return PacketType.KEEPALIVE;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof KeepAlive other
                && sessionId == other.sessionId
                && counter == other.counter
                && Arrays.equals(ciphertext, other.ciphertext);
    }

    @Override
    public int hashCode() {
        int result = Long.hashCode(sessionId);
        result = 31 * result + Long.hashCode(counter);
        return 31 * result + Arrays.hashCode(ciphertext);
    }

    @Override
    public String toString() {
        return "KeepAlive[sessionId=0x%016x, counter=%d, ciphertext=%dB]"
                .formatted(sessionId, counter, ciphertext.length);
    }
}
