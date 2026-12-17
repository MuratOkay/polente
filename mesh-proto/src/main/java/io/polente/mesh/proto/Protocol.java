package io.polente.mesh.proto;

import java.util.Objects;

/**
 * Wire-format invariants shared by every module.
 *
 * <p>All multi-byte integers on the wire are encoded big-endian (network byte order).
 * The hard datagram budget is {@link #MAX_DATAGRAM_SIZE} bytes: it fits inside the
 * IPv6 minimum MTU of 1280 bytes minus 60 bytes of IPv6 + UDP headers, and inside any
 * sane IPv4 path (576-byte minimum reassembly, 1500-byte Ethernet), so a mesh packet
 * is never IP-fragmented.
 */
public final class Protocol {

    /** Version byte carried in every envelope. Bumped only on incompatible wire changes. */
    public static final int VERSION = 1;

    /** Hard maximum on the UDP payload of a single mesh packet. */
    public static final int MAX_DATAGRAM_SIZE = 1200;

    /** version(1) + type(1) + flags(1) + reserved(1). */
    public static final int ENVELOPE_SIZE = 4;

    /** sessionId(8) + counter(8), present in every encrypted frame. */
    public static final int SESSION_HEADER_SIZE = 16;

    /** Envelope + session header = prefix shared by all encrypted frames. */
    public static final int BASE_HEADER_SIZE = ENVELOPE_SIZE + SESSION_HEADER_SIZE;

    /** Envelope flag bit: payload is an AEAD ciphertext (ciphertext || tag). */
    public static final int FLAG_ENCRYPTED = 0x01;

    /** ChaCha20-Poly1305 authentication tag length in bytes. */
    public static final int AEAD_TAG_SIZE = 16;

    /** Symmetric key length: 256-bit ChaCha20 key. */
    public static final int AEAD_KEY_SIZE = 32;

    /** Nonce length: 96-bit IETF ChaCha20-Poly1305 nonce. */
    public static final int AEAD_NONCE_SIZE = 12;

    /** Raw X25519 key length in bytes. */
    public static final int X25519_KEY_SIZE = 32;

    private Protocol() {
        throw new AssertionError("no instances");
    }

    /** Validates the header fields shared by all encrypted frames. */
    static void requireSessionHeader(long sessionId, long counter) {
        if (sessionId == 0) {
            throw new IllegalArgumentException("sessionId must be non-zero");
        }
        if (counter < 1) {
            throw new IllegalArgumentException("counter must be >= 1, got " + counter);
        }
    }

    /** Validates a ciphertext blob against the per-type datagram budget. */
    static void requireCiphertext(PacketType type, byte[] ciphertext) {
        Objects.requireNonNull(ciphertext, "ciphertext");
        if (ciphertext.length < AEAD_TAG_SIZE) {
            throw new IllegalArgumentException(
                    "ciphertext of " + ciphertext.length + " bytes cannot hold the " + AEAD_TAG_SIZE + "-byte AEAD tag");
        }
        if (ciphertext.length > type.maxCiphertextSize()) {
            throw new IllegalArgumentException("ciphertext of " + ciphertext.length + " bytes exceeds the "
                    + type.maxCiphertextSize() + "-byte budget of " + type);
        }
    }
}
