package io.polente.mesh.proto;

/**
 * Bit set carried in the {@code u8 muxFlags} field of every {@code DATA} packet.
 *
 * <p>The flags sit in the unencrypted header, so they are covered by AEAD associated data:
 * a network attacker cannot flip OPEN into RST without breaking authentication. Legal
 * combinations are:
 * <ul>
 *   <li>{@code OPEN} — create stream; empty payload allowed</li>
 *   <li>{@code OPEN|PAYLOAD} — create stream and carry the first bytes</li>
 *   <li>{@code PAYLOAD} — carry bytes on an existing stream</li>
 *   <li>{@code FIN} — half-close an existing stream (no payload)</li>
 *   <li>{@code PAYLOAD|FIN} — last bytes plus half-close</li>
 *   <li>{@code RST} — abort, must appear alone</li>
 * </ul>
 * {@code OPEN} may not be combined with {@code FIN}: a peer must first observe the stream
 * (and its flow-control credit) before it can be closed.
 */
public final class StreamFlags {

    /** Open a new stream. */
    public static final int OPEN = 0x01;
    /** Payload bytes present. */
    public static final int PAYLOAD = 0x02;
    /** Half-close (FIN) the sender's direction. */
    public static final int FIN = 0x04;
    /** Reset/abort the stream. */
    public static final int RST = 0x08;

    private static final int ALL = OPEN | PAYLOAD | FIN | RST;

    private StreamFlags() {
        throw new AssertionError("no instances");
    }

    /** Validates a mux flag byte, throwing {@link ProtocolException} for any illegal combination. */
    public static void validate(int flags) {
        if ((flags & ~ALL) != 0) {
            throw new ProtocolException("unknown mux flag bits in 0x%02x".formatted(flags));
        }
        if (flags == 0) {
            throw new ProtocolException("empty mux flag set");
        }
        boolean open = (flags & OPEN) != 0;
        boolean fin = (flags & FIN) != 0;
        boolean rst = (flags & RST) != 0;
        if (rst && flags != RST) {
            throw new ProtocolException("RST must be the only mux flag, got 0x%02x".formatted(flags));
        }
        if (open && fin) {
            throw new ProtocolException("OPEN cannot be combined with FIN, got 0x%02x".formatted(flags));
        }
    }
}
