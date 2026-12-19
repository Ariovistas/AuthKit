package io.ariovistas.authkit.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.ariovistas.authkit.core.FixedWindowLimit.Bucket;
import io.ariovistas.authkit.core.FixedWindowLimit.Decision;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.Test;

/** Plan T16.1 / T16.3: limits hold inside a window and release when it ends. */
class FixedWindowLimitTest {

    final FixedWindowLimit fivePerFiveMinutes = new FixedWindowLimit(5, Duration.ofMinutes(5));
    final Instant t0 = Instant.parse("2026-12-01T10:00:00Z");

    @Test
    void allowsUpToTheLimitThenRefuses() {
        Bucket bucket = null;
        for (int i = 1; i <= 5; i++) {
            Decision d = fivePerFiveMinutes.hit(bucket, t0.plusSeconds(i));
            assertThat(d.allowed()).isTrue();
            bucket = d.next();
            assertThat(bucket.count()).isEqualTo(i);
        }
        Decision refused = fivePerFiveMinutes.hit(bucket, t0.plusSeconds(10));
        assertThat(refused.allowed()).isFalse();
        assertThat(refused.retryAfter()).isEqualTo(Duration.ofSeconds(290));
        assertThat(fivePerFiveMinutes.wouldAllow(bucket, t0.plusSeconds(20))).isFalse();
    }

    @Test
    void aNewWindowReleasesTheKey() {
        Bucket full = new Bucket(t0, 5);
        assertThat(fivePerFiveMinutes.hit(full, t0.plus(Duration.ofMinutes(5))).allowed()).isTrue();
        assertThat(fivePerFiveMinutes.wouldAllow(full, t0.plus(Duration.ofMinutes(6)))).isTrue();
    }

    @Test
    void windowsAreAlignedSoEveryNodeAgrees() {
        assertThat(fivePerFiveMinutes.windowStartFor(Instant.parse("2026-12-01T10:07:59Z")))
                .isEqualTo(Instant.parse("2026-12-01T10:05:00Z"));
    }

    @Test
    void rejectsNonsenseLimits() {
        assertThatThrownBy(() -> new FixedWindowLimit(0, Duration.ofMinutes(1))).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new FixedWindowLimit(1, Duration.ZERO)).isInstanceOf(IllegalArgumentException.class);
    }
}
