package io.ariovistas.authkit.issuer.audit;

import io.micrometer.core.instrument.MeterRegistry;
import io.ariovistas.authkit.issuer.web.RequestIdFilter;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.slf4j.MDC;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/**
 * Redacted security audit trail. Callers pass logins, client ids and reasons, never token values,
 * codes, passwords or session ids. Writes join the caller's transaction, so a rolled-back change
 * leaves no "success" record behind. Each event also counts toward the
 * {@code authkit_security_events_total} metric and carries the request id.
 */
@Component
public class AuditLog {

    public record Event(long id, Instant at, String type, String actor, String target, String outcome,
            String detail, String requestId) {
    }

    /** One page of events, newest first, and the cursor for the next page (null at the end). */
    public record Page(List<Event> events, Long nextBefore) {
    }

    private final JdbcClient jdbc;
    private final Clock clock;
    private final ObjectProvider<MeterRegistry> meters;

    public AuditLog(JdbcClient jdbc, Clock clock, ObjectProvider<MeterRegistry> meters) {
        this.jdbc = jdbc;
        this.clock = clock;
        this.meters = meters;
    }

    public void record(String type, String actor, String target, String outcome, String detail) {
        jdbc.sql("""
                INSERT INTO audit_event (event_at, event_type, actor, target, outcome, detail, request_id)
                VALUES (:at, :type, :actor, :target, :outcome, :detail, :rid)""")
                .param("at", Timestamp.from(clock.instant()))
                .param("type", type)
                .param("actor", actor == null ? "system" : truncate(actor, 100))
                .param("target", truncate(target, 200))
                .param("outcome", outcome)
                .param("detail", truncate(detail, 500))
                .param("rid", truncate(MDC.get(RequestIdFilter.MDC_KEY), 40))
                .update();
        MeterRegistry registry = meters.getIfAvailable();
        if (registry != null) {
            registry.counter("authkit.security.events", "type", type, "outcome", outcome).increment();
        }
    }

    public List<Event> recent(int limit) {
        return page(null, limit, null, null).events();
    }

    /** Cursor paging: events with id below {@code before}, optionally of one type prefix and outcome. */
    public Page page(Long before, int limit, String typePrefix, String outcome) {
        int size = Math.min(Math.max(limit, 1), 200);
        StringBuilder sql = new StringBuilder("""
                SELECT id, event_at, event_type, actor, target, outcome, detail, request_id
                FROM audit_event WHERE 1 = 1""");
        Map<String, Object> params = new TreeMap<>();
        if (before != null) {
            sql.append(" AND id < :before");
            params.put("before", before);
        }
        if (typePrefix != null && !typePrefix.isBlank()) {
            sql.append(" AND event_type LIKE :type");
            params.put("type", typePrefix.strip().replace("%", "").replace("_", "\\_") + "%");
        }
        if (outcome != null && !outcome.isBlank()) {
            sql.append(" AND outcome = :outcome");
            params.put("outcome", outcome.strip().toUpperCase(java.util.Locale.ROOT));
        }
        sql.append(" ORDER BY id DESC LIMIT :limit");
        params.put("limit", size + 1);
        JdbcClient.StatementSpec spec = jdbc.sql(sql.toString());
        for (Map.Entry<String, Object> p : params.entrySet()) {
            spec = spec.param(p.getKey(), p.getValue());
        }
        List<Event> rows = new ArrayList<>(spec.query(AuditLog::map).list());
        Long next = null;
        if (rows.size() > size) {
            rows = new ArrayList<>(rows.subList(0, size));
            next = rows.get(rows.size() - 1).id();
        }
        return new Page(rows, next);
    }

    /** Events per hour for the last {@code hours} hours, split by outcome (for the console chart). */
    public Map<Instant, Map<String, Long>> hourly(int hours) {
        Instant now = clock.instant();
        Instant start = now.truncatedTo(java.time.temporal.ChronoUnit.HOURS).minusSeconds(3600L * (hours - 1));
        Map<Instant, Map<String, Long>> buckets = new TreeMap<>();
        for (int i = 0; i < hours; i++) {
            buckets.put(start.plusSeconds(3600L * i), new TreeMap<>());
        }
        jdbc.sql("SELECT event_at, outcome FROM audit_event WHERE event_at >= :start")
                .param("start", Timestamp.from(start))
                .query((rs, n) -> Map.entry(rs.getTimestamp("event_at").toInstant(), rs.getString("outcome")))
                .list()
                .forEach(e -> {
                    Instant hour = e.getKey().truncatedTo(java.time.temporal.ChronoUnit.HOURS);
                    Map<String, Long> b = buckets.get(hour);
                    if (b != null) {
                        b.merge(e.getValue(), 1L, Long::sum);
                    }
                });
        return buckets;
    }

    private static Event map(java.sql.ResultSet rs, int n) throws java.sql.SQLException {
        return new Event(rs.getLong("id"), rs.getTimestamp("event_at").toInstant(), rs.getString("event_type"),
                rs.getString("actor"), rs.getString("target"), rs.getString("outcome"), rs.getString("detail"),
                rs.getString("request_id"));
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }
}
