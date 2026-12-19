package io.ariovistas.authkit.issuer.audit;

import io.ariovistas.authkit.issuer.config.AuthKitProperties;
import io.ariovistas.authkit.issuer.ratelimit.RateLimiter;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Daily retention job (plan C017). On PostgreSQL the audit table refuses UPDATE and DELETE
 * (an append-only trigger); this job is the one path allowed to delete, by setting
 * {@code authkit.audit_retention} for its own transaction only.
 */
@Component
public class Housekeeping {

    private static final Logger log = LoggerFactory.getLogger(Housekeeping.class);

    private final JdbcClient jdbc;
    private final RateLimiter limiter;
    private final AuditLog audit;
    private final Clock clock;
    private final AuthKitProperties properties;
    private final boolean postgres;

    public Housekeeping(JdbcClient jdbc, RateLimiter limiter, AuditLog audit, Clock clock,
            AuthKitProperties properties, DataSource dataSource) throws SQLException {
        this.jdbc = jdbc;
        this.limiter = limiter;
        this.audit = audit;
        this.clock = clock;
        this.properties = properties;
        try (Connection c = dataSource.getConnection()) {
            this.postgres = c.getMetaData().getDatabaseProductName().toLowerCase().contains("postgres");
        }
    }

    @Scheduled(cron = "${authkit.housekeeping-cron:0 17 3 * * *}")
    public void daily() {
        int removed = purgeAudit();
        int buckets = limiter.purgeOlderThan(clock.instant().minus(Duration.ofDays(1)));
        log.info("Housekeeping: removed {} audit events past retention and {} old rate-limit counters",
                removed, buckets);
    }

    /** Deletes audit events older than the retention period. Returns how many. */
    @Transactional
    public int purgeAudit() {
        Instant cutoff = clock.instant().minus(properties.auditRetention());
        if (postgres) {
            jdbc.sql("SET LOCAL authkit.audit_retention = 'on'").update();
        }
        int removed = jdbc.sql("DELETE FROM audit_event WHERE event_at < :cutoff")
                .param("cutoff", Timestamp.from(cutoff)).update();
        if (removed > 0) {
            audit.record("audit.retention_purged", "system", "audit_event", "SUCCESS", "removed=" + removed);
        }
        return removed;
    }
}
