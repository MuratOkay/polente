package io.polente.mesh.proto;

/**
 * Tunnel-plane packet types carried inside the common envelope.
 *
 * <p>Code points {@code 0x01} ({@code HANDSHAKE_INIT}) and {@code 0x02} ({@code HANDSHAKE_RESP})
 * are reserved for handshake frames, whose layout is defined together with the handshake
 * cryptography (they are not AEAD-protected with a session key, so they are not decoded here).
 * Codes {@code 0x10}-{@code 0x1F} are reserved for the control plane (coordinator signaling).
 */
public enum PacketType {

    /** Session liveness and NAT binding refresh. No type-specific header. */
    KEEPALIVE(0x03, 0),

    /** Path probe: {@code u32 probeId}. */
    PROBE(0x04, 4),

    /** Multiplexed stream data: {@code u32 streamId}, {@code u8 muxFlags}. */
    DATA(0x05, 5),

    /** Relay-bound frame: {@code u64 destinationNodeId}, {@code u64 tokenId}. */
    RELAY_FORWARD(0x06, 16);

    private final int code;
    private final int extraHeaderSize;

    PacketType(int code, int extraHeaderSize) {
        this.code = code;
        this.extraHeaderSize = extraHeaderSize;
    }

    /** Wire code point of this type. */
    public int code() {
        return code;
    }

    /** Bytes of type-specific header that follow the 20-byte base header and precede the ciphertext. */
    public int extraHeaderSize() {
        return extraHeaderSize;
    }

    /** Total unencrypted header size; these bytes are exactly the AEAD associated data. */
    public int headerSize() {
        return Protocol.BASE_HEADER_SIZE + extraHeaderSize;
    }

    /** Largest ciphertext (payload || tag) that fits the datagram budget for this type. */
    public int maxCiphertextSize() {
        return Protocol.MAX_DATAGRAM_SIZE - headerSize();
    }

    /** Resolves a wire code point. */
    public static PacketType fromCode(int code) {
        for (PacketType type : values()) {
            if (type.code == code) {
                return type;
            }
        }
        throw new ProtocolException("unknown or reserved packet type code 0x%02x".formatted(code));
    }
}
