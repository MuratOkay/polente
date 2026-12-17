package io.polente.mesh.proto;

/**
 * One encrypted tunnel-plane frame, as it appears on the wire.
 *
 * <p>A packet is pure structure: the unencrypted header is modelled by the record
 * components (and is exactly the AEAD associated data, see {@link PacketCodec#aad(Packet)}),
 * while {@link #ciphertext()} is an opaque blob produced by the session cipher
 * (plaintext payload followed by the 16-byte Poly1305 tag). The codec never inspects it.
 */
public sealed interface Packet permits KeepAlive, Probe, DataPacket, RelayForward {

    /** Packet type, matching envelope byte 1. */
    PacketType type();

    /** Session this frame belongs to; non-zero. */
    long sessionId();

    /** Per-direction monotonic counter, starting at 1. */
    long counter();

    /**
     * AEAD ciphertext (payload || tag). Never null and never mutated by the codec;
     * the returned array is the packet's backing array and must not be modified by callers.
     */
    byte[] ciphertext();
}
