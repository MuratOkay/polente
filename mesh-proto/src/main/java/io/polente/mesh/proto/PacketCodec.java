package io.polente.mesh.proto;

import java.nio.ByteBuffer;
import java.util.Objects;

/**
 * Versioned binary frame codec for tunnel-plane packets.
 *
 * <p>Encoding is {@code header || ciphertext}, where {@code header} is exactly the
 * associated data passed to the AEAD on encrypt and verify (see {@link #aad(Packet)}),
 * so any header change invalidates the tag. Decoding is strict: unknown versions,
 * reserved bits, unknown type codes, zero ids and truncated frames are rejected with
 * {@link ProtocolException} before any cipher or session state is touched.
 *
 * <p>Thread safety: stateless, safe to share.
 */
public final class PacketCodec {

    private PacketCodec() {
        throw new AssertionError("no instances");
    }

    /**
     * Encodes a packet to its wire form ({@code header || ciphertext}).
     *
     * @return a fresh array of at most {@link Protocol#MAX_DATAGRAM_SIZE} bytes
     */
    public static byte[] encode(Packet packet) {
        Objects.requireNonNull(packet, "packet");
        int headerSize = packet.type().headerSize();
        byte[] out = new byte[headerSize + packet.ciphertext().length];
        ByteBuffer buffer = ByteBuffer.wrap(out); // big-endian by default
        putHeader(buffer, packet);
        buffer.put(packet.ciphertext());
        return out;
    }

    /**
     * Rebuilds the unencrypted header of a packet: the AEAD associated data.
     *
     * <p>Invariant: for every packet {@code p}, {@code aad(p)} equals
     * {@code encode(p)[0 .. type.headerSize())}.
     */
    public static byte[] aad(Packet packet) {
        Objects.requireNonNull(packet, "packet");
        byte[] out = new byte[packet.type().headerSize()];
        putHeader(ByteBuffer.wrap(out), packet);
        return out;
    }

    /**
     * Decodes a datagram into a packet, validating every structural rule of the wire format.
     *
     * @throws ProtocolException if the datagram is malformed, too short, too large, or of an
     *                           unsupported version or type
     */
    public static Packet decode(byte[] datagram) {
        Objects.requireNonNull(datagram, "datagram");
        if (datagram.length > Protocol.MAX_DATAGRAM_SIZE) {
            throw new ProtocolException("datagram of " + datagram.length + " bytes exceeds the "
                    + Protocol.MAX_DATAGRAM_SIZE + "-byte limit");
        }
        int minimumSize = Protocol.BASE_HEADER_SIZE + Protocol.AEAD_TAG_SIZE;
        if (datagram.length < minimumSize) {
            throw new ProtocolException("datagram of " + datagram.length + " bytes is shorter than the minimum "
                    + minimumSize);
        }

        ByteBuffer buffer = ByteBuffer.wrap(datagram);
        int version = Byte.toUnsignedInt(buffer.get());
        if (version != Protocol.VERSION) {
            throw new ProtocolException("unsupported protocol version " + version);
        }
        int typeCode = Byte.toUnsignedInt(buffer.get());
        int flags = Byte.toUnsignedInt(buffer.get());
        int reserved = Byte.toUnsignedInt(buffer.get());
        if ((flags & ~Protocol.FLAG_ENCRYPTED) != 0) {
            throw new ProtocolException("unknown envelope flag bits in 0x%02x".formatted(flags));
        }
        if ((flags & Protocol.FLAG_ENCRYPTED) == 0) {
            throw new ProtocolException("packet type 0x%02x must carry the ENCRYPTED flag".formatted(typeCode));
        }
        if (reserved != 0) {
            throw new ProtocolException("reserved envelope byte must be zero, got 0x%02x".formatted(reserved));
        }

        PacketType type = PacketType.fromCode(typeCode);
        long sessionId = buffer.getLong();
        long counter = buffer.getLong();
        if (sessionId == 0) {
            throw new ProtocolException("session id must be non-zero");
        }
        if (counter < 1) {
            throw new ProtocolException("counter must be >= 1, got " + counter);
        }
        if (buffer.remaining() < type.extraHeaderSize() + Protocol.AEAD_TAG_SIZE) {
            throw new ProtocolException("datagram truncated for packet type " + type
                    + ": " + datagram.length + " bytes");
        }

        return switch (type) {
            case KEEPALIVE -> new KeepAlive(sessionId, counter, remainingBytes(buffer));
            case PROBE -> new Probe(sessionId, counter, buffer.getInt(), remainingBytes(buffer));
            case DATA -> new DataPacket(sessionId, counter, buffer.getInt(),
                    Byte.toUnsignedInt(buffer.get()), remainingBytes(buffer));
            case RELAY_FORWARD -> new RelayForward(sessionId, counter, buffer.getLong(), buffer.getLong(),
                    remainingBytes(buffer));
        };
    }

    /** Header size in bytes for a concrete packet. */
    public static int headerSize(Packet packet) {
        return packet.type().headerSize();
    }

    private static void putHeader(ByteBuffer buffer, Packet packet) {
        buffer.put((byte) Protocol.VERSION);
        buffer.put((byte) packet.type().code());
        buffer.put((byte) Protocol.FLAG_ENCRYPTED);
        buffer.put((byte) 0); // reserved
        buffer.putLong(packet.sessionId());
        buffer.putLong(packet.counter());
        // Exhaustive over the sealed hierarchy: adding a packet type forces this switch to be updated.
        switch (packet) {
            case KeepAlive _ -> {
                // no type-specific header
            }
            case Probe p -> buffer.putInt(p.probeId());
            case DataPacket d -> {
                buffer.putInt(d.streamId());
                buffer.put((byte) d.muxFlags());
            }
            case RelayForward r -> {
                buffer.putLong(r.destinationNodeId());
                buffer.putLong(r.tokenId());
            }
        }
    }

    private static byte[] remainingBytes(ByteBuffer buffer) {
        byte[] out = new byte[buffer.remaining()];
        buffer.get(out);
        return out;
    }
}
