package io.polente.mesh.proto;

/**
 * Thrown when a received datagram or a frame violates the wire format.
 *
 * <p>Unchecked on purpose: packets arrive from the network, and every receive loop
 * handles this exception at one boundary (drop the datagram, count it, continue).
 */
public class ProtocolException extends RuntimeException {

    public ProtocolException(String message) {
        super(message);
    }
}
