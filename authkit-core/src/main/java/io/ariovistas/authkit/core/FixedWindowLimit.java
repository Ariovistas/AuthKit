package io.ariovistas.authkit.core;

import java.time.Duration;
import java.time.Instant;

/**
 * A fixed-window counter (plan C016): at most {@code limit} events per {@code window}. Pure
 * arithmetic, so it can be tested with an injected clock; the issuer stores the counters in its
 * database so they hold across restarts.
 */
public record FixedWindowLimit(int limit, Duration window) {

    public FixedWindowLimit {
        if (limit < 1) {
            throw new IllegalArgumentException("limit must be at least 1");
        }
        if (window == null || window.isNegative() || window.isZero()) {
            throw new IllegalArgumentException("window must be positive");
        }
    }

    /** Stored state for one key. */
    public record Bucket(Instant windowStart, int count) {
    }

    /** Outcome: whether the event is allowed, the new state, and how long until it would be. */
    public record Decision(boolean allowed, Bucket next, Duration retryAfter) {
    }

    public Instant windowStartFor(Instant now) {
        long size = window.toMillis();
        return Instant.ofEpochMilli(Math.floorDiv(now.toEpochMilli(), size) * size);
    }

    /** Records one event at {@code now} against {@code current} (null when there is none). */
    public Decision hit(Bucket current, Instant now) {
        Instant start = windowStartFor(now);
        int count = current != null && current.windowStart().equals(start) ? current.count() : 0;
        if (count >= limit) {
            return new Decision(false, new Bucket(start, count), Duration.between(now, start.plus(window)));
        }
        return new Decision(true, new Bucket(start, count + 1), Duration.ZERO);
    }

    /** Whether one more event would be allowed, without recording it. */
    public boolean wouldAllow(Bucket current, Instant now) {
        Instant start = windowStartFor(now);
        int count = current != null && current.windowStart().equals(start) ? current.count() : 0;
        return count < limit;
    }
}
