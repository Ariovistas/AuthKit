package io.ariovistas.authkit.issuer.ratelimit;

import io.ariovistas.authkit.core.FixedWindowLimit;
import io.ariovistas.authkit.core.TokenDigester;
import io.ariovistas.authkit.issuer.audit.AuditLog;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.Optional;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Fixed-window counters kept in the database (plan C016), so every issuer node sees the same
 * counts. Keys are keyed digests of the login or address: the table never holds either in clear.
 * Each hit commits in its own transaction, so a rolled-back sign-in still counts.
 */
@Component
public class RateLimiter {

    /** What a counter is for. The prefix keeps a login and an address with the same text apart. */
    public enum Scope {
        LOGIN_ACCOUNT("la"), LOGIN_SOURCE("ls"), SECOND_FACTOR("sf"), TOKEN_CLIENT("tc");

        private final String prefix;

        Scope(String prefix) {
            this.prefix = prefix;
        }
    }

    private final JdbcClient jdbc;
    private final TokenDigester digester;
    private final TransactionTemplate tx;
    private final Clock clock;
    private final AuditLog audit;

    public RateLimiter(JdbcClient jdbc, TokenDigester digester, PlatformTransactionManager transactionManager,
            Clock clock, AuditLog audit) {
        this.jdbc = jdbc;
        this.digester = digester;
        this.tx = new TransactionTemplate(transactionManager);
        this.tx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.clock = clock;
        this.audit = audit;
    }

    /** Counts one hit. Returns the decision; a refused hit is also written to the audit trail. */
    public FixedWindowLimit.Decision hit(Scope scope, String subject, FixedWindowLimit limit) {
        String key = key(scope, subject);
        FixedWindowLimit.Decision decision = tx.execute(status -> {
            Instant now = clock.instant();
            Optional<FixedWindowLimit.Bucket> current = lock(key);
            FixedWindowLimit.Decision d = limit.hit(current.orElse(null), now);
            if (current.isEmpty()) {
                try {
                    jdbc.sql("INSERT INTO rate_bucket (bucket_key, window_start, hit_count) VALUES (:k, :w, :c)")
                            .param("k", key).param("w", Timestamp.from(d.next().windowStart()))
                            .param("c", d.next().count()).update();
                } catch (DuplicateKeyException race) {
                    // Another node created the row first; count against it.
                    FixedWindowLimit.Decision retry = limit.hit(lock(key).orElseThrow(), now);
                    store(key, retry.next());
                    return retry;
                }
            } else {
                store(key, d.next());
            }
            return d;
        });
        if (!decision.allowed()) {
            audit.record("ratelimit.refused", "system", "scope=" + scope.name().toLowerCase(), "DENIED",
                    "retry_after_s=" + decision.retryAfter().toSeconds());
        }
        return decision;
    }

    /** Whether the next hit would be allowed, without counting it. */
    public boolean wouldAllow(Scope scope, String subject, FixedWindowLimit limit) {
        Optional<FixedWindowLimit.Bucket> current = jdbc.sql(
                        "SELECT window_start, hit_count FROM rate_bucket WHERE bucket_key = :k")
                .param("k", key(scope, subject)).query(RateLimiter::bucket).optional();
        return limit.wouldAllow(current.orElse(null), clock.instant());
    }

    /** Clears a counter (a successful sign-in resets the failed-attempt count for that account). */
    public void reset(Scope scope, String subject) {
        tx.executeWithoutResult(status -> jdbc.sql("DELETE FROM rate_bucket WHERE bucket_key = :k")
                .param("k", key(scope, subject)).update());
    }

    /** Removes counters whose window ended long ago (called by the housekeeping job). */
    public int purgeOlderThan(Instant cutoff) {
        return jdbc.sql("DELETE FROM rate_bucket WHERE window_start < :cutoff")
                .param("cutoff", Timestamp.from(cutoff)).update();
    }

    private Optional<FixedWindowLimit.Bucket> lock(String key) {
        return jdbc.sql("SELECT window_start, hit_count FROM rate_bucket WHERE bucket_key = :k FOR UPDATE")
                .param("k", key).query(RateLimiter::bucket).optional();
    }

    private void store(String key, FixedWindowLimit.Bucket bucket) {
        jdbc.sql("UPDATE rate_bucket SET window_start = :w, hit_count = :c WHERE bucket_key = :k")
                .param("w", Timestamp.from(bucket.windowStart())).param("c", bucket.count()).param("k", key).update();
    }

    private String key(Scope scope, String subject) {
        String normalized = subject == null ? "" : subject.strip().toLowerCase(java.util.Locale.ROOT);
        return scope.prefix + ":" + digester.digest(scope.prefix + "/" + normalized);
    }

    private static FixedWindowLimit.Bucket bucket(java.sql.ResultSet rs, int n) throws java.sql.SQLException {
        return new FixedWindowLimit.Bucket(rs.getTimestamp("window_start").toInstant(), rs.getInt("hit_count"));
    }
}
