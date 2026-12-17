package io.polente.mesh.proto;

import java.util.Arrays;

/**
 * {@code DATA}: one multiplexed stream frame.
 *
 * <p>Header is 25 bytes: the 20-byte base header plus {@code u32 streamId} and
 * {@code u8 muxFlags}. Both live in the associated data, so the receiver can route
 * and validate them before decryption without them being forgeable.
 *
 * @param sessionId owning session
 * @param counter   per-direction monotonic counter
 * @param streamId  stream identifier, &gt;= 1
 * @param muxFlags  see {@link StreamFlags}
 * @param ciphertext AEAD ciphertext of the stream bytes
 */
public record DataPacket(long sessionId, long counter, int streamId, int muxFlags, byte[] ciphertext)
        implements Packet {

    public DataPacket {
        Protocol.requireSessionHeader(sessionId, counter);
        if (streamId < 1) {
            throw new IllegalArgumentException("streamId must be >= 1, got " + streamId);
        }
        StreamFlags.validate(muxFlags);
        Protocol.requireCiphertext(PacketType.DATA, ciphertext);
        ciphertext = ciphertext.clone();
    }

    @Override
    public PacketType type() {
        return PacketType.DATA;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof DataPacket other
                && sessionId == other.sessionId
                && counter == other.counter
                && streamId == other.streamId
                && muxFlags == other.muxFlags
                && Arrays.equals(ciphertext, other.ciphertext);
    }

    @Override
    public int hashCode() {
        int result = Long.hashCode(sessionId);
        result = 31 * result + Long.hashCode(counter);
        result = 31 * result + Integer.hashCode(streamId);
        result = 31 * result + Integer.hashCode(muxFlags);
        return 31 * result + Arrays.hashCode(ciphertext);
    }

    @Override
    public String toString() {
        return "DataPacket[sessionId=0x%016x, counter=%d, streamId=%d, muxFlags=0x%02x, ciphertext=%dB]"
                .formatted(sessionId, counter, streamId, muxFlags, ciphertext.length);
    }
}
