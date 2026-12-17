package io.polente.mesh.proto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Random;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;

class ReplayWindowTest {

    private static final ReplayWindow.Decision ACCEPT = ReplayWindow.Decision.ACCEPT;
    private static final ReplayWindow.Decision DUPLICATE = ReplayWindow.Decision.DUPLICATE;
    private static final ReplayWindow.Decision TOO_OLD = ReplayWindow.Decision.TOO_OLD;

    @Test
    void acceptsCountersInOrder() {
        ReplayWindow window = new ReplayWindow();
        for (long counter = 1; counter <= 500; counter++) {
            assertEquals(ACCEPT, window.check(counter));
            window.commit(counter);
            assertEquals(counter, window.highestAccepted());
        }
    }

    @Test
    void rejectsDuplicatesBeforeAndAfterCommit() {
        ReplayWindow window = new ReplayWindow();
        window.commit(10);
        assertEquals(DUPLICATE, window.check(10));
        assertThrows(IllegalStateException.class, () -> window.commit(10));
    }

    @Test
    void acceptsOutOfOrderWithinWindowAndRejectsAtBoundary() {
        ReplayWindow window = new ReplayWindow();
        window.commit(100);
        assertEquals(ACCEPT, window.check(99));
        window.commit(99);
        assertEquals(DUPLICATE, window.check(99));
        assertEquals(ACCEPT, window.check(37));  // offset 63: oldest tracked slot
        window.commit(37);
        assertEquals(TOO_OLD, window.check(36)); // offset 64: just outside
        assertThrows(IllegalStateException.class, () -> window.commit(36));
    }

    @Test
    void checkDoesNotMutateState() {
        ReplayWindow window = new ReplayWindow();
        assertEquals(ACCEPT, window.check(5));
        assertEquals(ACCEPT, window.check(5));
        assertEquals(0L, window.highestAccepted());
        window.commit(5);
        assertEquals(5L, window.highestAccepted());
        assertEquals(DUPLICATE, window.check(5));
    }

    @Test
    void largeForwardJumpClearsHistory() {
        ReplayWindow window = new ReplayWindow();
        window.commit(1);
        window.commit(5);
        window.commit(1000);
        assertEquals(1000L, window.highestAccepted());
        assertEquals(TOO_OLD, window.check(936));
        assertEquals(ACCEPT, window.check(937));
        assertEquals(TOO_OLD, window.check(5));
        window.commit(937);
        assertEquals(1000L, window.highestAccepted());
    }

    @Test
    void jumpOfExactlyWindowSizeDropsAllHistory() {
        ReplayWindow window = new ReplayWindow();
        window.commit(1);
        window.commit(65);
        assertEquals(TOO_OLD, window.check(1));
        assertEquals(ACCEPT, window.check(2));
    }

    @Test
    void rejectsNonPositiveCounters() {
        ReplayWindow window = new ReplayWindow();
        assertThrows(IllegalArgumentException.class, () -> window.check(0));
        assertThrows(IllegalArgumentException.class, () -> window.check(-1));
        assertThrows(IllegalArgumentException.class, () -> window.commit(0));
        assertThrows(IllegalArgumentException.class, () -> window.commit(-1));
    }

    @Test
    void matchesReferenceModelOnDeterministicRandomTraffic() {
        Random random = new Random(0x5EEDL);
        ReplayWindow window = new ReplayWindow();
        TreeSet<Long> accepted = new TreeSet<>();
        long highest = 0;

        for (int step = 0; step < 100_000; step++) {
            long counter = switch (random.nextInt(4)) {
                case 0 -> Math.max(1, highest + 1 + random.nextInt(3));            // forward
                case 1 -> Math.max(1, highest - random.nextInt(70));               // around the edge
                case 2 -> Math.max(1, highest - random.nextInt(5));                // recent
                default -> 1 + random.nextInt(Math.max(1, (int) Math.min(highest + 5, 10_000))); // anywhere
            };

            ReplayWindow.Decision expected;
            if (counter > highest) {
                expected = ACCEPT;
            } else if (highest - counter >= ReplayWindow.WINDOW_SIZE) {
                expected = TOO_OLD;
            } else if (accepted.contains(counter)) {
                expected = DUPLICATE;
            } else {
                expected = ACCEPT;
            }

            ReplayWindow.Decision actual = window.check(counter);
            assertEquals(expected, actual, "counter=" + counter + " at step " + step);

            if (actual == ACCEPT) {
                window.commit(counter);
                accepted.add(counter);
                highest = Math.max(highest, counter);
                final long floor = highest - ReplayWindow.WINDOW_SIZE;
                accepted.removeIf(c -> c <= floor);
            }
            assertEquals(highest, window.highestAccepted(), "step " + step);
        }
    }
}
