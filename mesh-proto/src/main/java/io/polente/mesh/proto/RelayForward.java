package io.polente.mesh.proto;

import java.util.Arrays;

/**
 * {@code RELAY_FORWARD}: a frame a peer hands to the relay, addressed to another node.
 *
 * <p>36-byte header: the 20-byte base header plus {@code u64 destinationNodeId} and
 * {@code u64 tokenId}. The relay reads exactly those two fields to authorize and route
 * the frame; the ciphertext stays opaque to it. The end-to-end session keys never leave
 * the two peers, so a relay compromise cannot read or forge stream data.
 */
public record RelayForward(long sessionId, long counter, long destinationNodeId, long tokenId, byte[] ciphertext)
        implements Packet {

    public RelayForward {
        Protocol.requireSessionHeader(sessionId, counter);
        if (destinationNodeId == 0) {
            throw new IllegalArgumentException("destinationNodeId must be non-zero");
        }
        if (tokenId == 0) {
            throw new IllegalArgumentException("tokenId must be non-zero");
        }
        Protocol.requireCiphertext(PacketType.RELAY_FORWARD, ciphertext);
        ciphertext = ciphertext.clone();
    }

    @Override
    public PacketType type() {
        return PacketType.RELAY_FORWARD;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof RelayForward other
                && sessionId == other.sessionId
                && counter == other.counter
                && destinationNodeId == other.destinationNodeId
                && tokenId == other.tokenId
                && Arrays.equals(ciphertext, other.ciphertext);
    }

    @Override
    public int hashCode() {
        int result = Long.hashCode(sessionId);
        result = 31 * result + Long.hashCode(counter);
        result = 31 * result + Long.hashCode(destinationNodeId);
        result = 31 * result + Long.hashCode(tokenId);
        return 31 * result + Arrays.hashCode(ciphertext);
    }

    @Override
    public String toString() {
        return "RelayForward[sessionId=0x%016x, counter=%d, destinationNodeId=0x%016x, tokenId=0x%016x, ciphertext=%dB]"
                .formatted(sessionId, counter, destinationNodeId, tokenId, ciphertext.length);
    }
}
