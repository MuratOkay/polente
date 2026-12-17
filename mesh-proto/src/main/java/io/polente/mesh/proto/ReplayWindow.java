package io.polente.mesh.proto;

/**
 * 64-bit sliding bitmap replay window (RFC 6479 style) for one session, one direction.
 *
 * <p>The window tracks the 64 counters ending at the highest counter accepted so far.
 * Checking is separated from committing on purpose: a receiver must call
 * {@link #check(long)} <em>before</em> decrypting, and only call {@link #commit(long)}
 * <em>after</em> the AEAD tag verified. Otherwise an attacker could inject forged
 * packets carrying huge counters and slide the window past legitimate in-flight
 * packets (a cheap denial of service).
 *
 * <p>Not thread-safe: a session has exactly one receive owner. If a session's receive
 * path is ever shared, guard both calls with the same lock so that check and commit
 * stay atomic with respect to each other.
 */
public final class ReplayWindow {

    /** Number of counters covered by the bitmap. */
    public static final int WINDOW_SIZE = 64;

    /** Result of {@link #check(long)}. */
    public enum Decision {
        /** Counter is fresh; decryption may proceed and the counter may be committed on success. */
        ACCEPT,
        /** Counter was already accepted; drop the packet. */
        DUPLICATE,
        /** Counter is 64 or more behind the highest accepted counter; drop the packet. */
        TOO_OLD
    }

    private long highest;
    /** Bit i is set iff counter {@code highest - i} has been accepted; bit 0 is the highest counter. */
    private long seen;

    /**
     * Classifies a counter without mutating state.
     *
     * @param counter wire counter, &gt;= 1
     * @return ACCEPT, DUPLICATE or TOO_OLD
     * @throws IllegalArgumentException if {@code counter < 1}
     */
    public Decision check(long counter) {
        requirePositive(counter);
        if (counter > highest) {
            return Decision.ACCEPT;
        }
        long offset = highest - counter;
        if (offset >= WINDOW_SIZE) {
            return Decision.TOO_OLD;
        }
        return (seen & (1L << offset)) != 0 ? Decision.DUPLICATE : Decision.ACCEPT;
    }

    /**
     * Records a counter that was previously classified as ACCEPT and whose packet authenticated.
     *
     * @throws IllegalStateException if the counter would be a duplicate or is too old
     */
    public void commit(long counter) {
        Decision decision = check(counter);
        if (decision != Decision.ACCEPT) {
            throw new IllegalStateException("cannot commit counter " + counter + ": " + decision);
        }
        if (counter > highest) {
            long shift = counter - highest;
            seen = shift >= WINDOW_SIZE ? 0L : (seen << shift);
            highest = counter;
            seen |= 1L;
        } else {
            seen |= 1L << (highest - counter);
        }
    }

    /** Highest committed counter, or 0 if nothing was committed yet. */
    public long highestAccepted() {
        return highest;
    }

    private static void requirePositive(long counter) {
        if (counter < 1) {
            throw new IllegalArgumentException("counter must be >= 1, got " + counter);
        }
    }
}
