package io.ariovistas.authkit.issuer.token;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class FamilyRepository {

    /** A refresh token generation: CURRENT (usable once) or SPENT (already exchanged). */
    public record Generation(String tokenDigest, String authorizationId, int generation, String status) {
    }

    /** A family joined with its account and client, for the account and admin pages. */
    public record GrantView(String authorizationId, String login, String clientId, int generation,
            String status, String revokedReason, Instant createdAt, Instant revokedAt) {
    }

    private static final String COLUMNS = "authorization_id, account_id, client_id, account_epoch, "
            + "current_generation, status, revoked_reason, revoked_by, revoked_at, created_at, absolute_expires_at";

    private final JdbcClient jdbc;

    public FamilyRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public Optional<TokenFamily> find(String authorizationId) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM token_family WHERE authorization_id = :id")
                .param("id", authorizationId).query(FamilyRepository::map).optional();
    }

    public Optional<TokenFamily> lock(String authorizationId) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM token_family WHERE authorization_id = :id FOR UPDATE")
                .param("id", authorizationId).query(FamilyRepository::map).optional();
    }

    public List<TokenFamily> lockActiveForAccount(String accountId) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM token_family WHERE account_id = :account AND status = 'ACTIVE'"
                        + " ORDER BY authorization_id FOR UPDATE")
                .param("account", accountId).query(FamilyRepository::map).list();
    }

    public void insert(String authorizationId, String accountId, String clientId, int epoch, Instant now,
            Instant absoluteExpiry) {
        jdbc.sql("""
                INSERT INTO token_family (authorization_id, account_id, client_id, account_epoch,
                    current_generation, status, created_at, absolute_expires_at)
                VALUES (:id, :account, :client, :epoch, 0, 'ACTIVE', :now, :abs)""")
                .param("id", authorizationId).param("account", accountId).param("client", clientId)
                .param("epoch", epoch).param("now", Timestamp.from(now)).param("abs", Timestamp.from(absoluteExpiry))
                .update();
    }

    public boolean markRevoked(String authorizationId, String reason, String actor, Instant now) {
        return jdbc.sql("""
                UPDATE token_family SET status = 'REVOKED', revoked_reason = :reason, revoked_by = :actor,
                    revoked_at = :now WHERE authorization_id = :id AND status = 'ACTIVE'""")
                .param("reason", reason).param("actor", actor).param("now", Timestamp.from(now))
                .param("id", authorizationId).update() == 1;
    }

    public Optional<Generation> findGeneration(String tokenDigest) {
        return jdbc.sql("SELECT token_digest, authorization_id, generation, status FROM refresh_token_generation "
                        + "WHERE token_digest = :d")
                .param("d", tokenDigest).query(FamilyRepository::mapGeneration).optional();
    }

    public Optional<Generation> currentGeneration(String authorizationId) {
        return jdbc.sql("SELECT token_digest, authorization_id, generation, status FROM refresh_token_generation "
                        + "WHERE authorization_id = :id AND status = 'CURRENT'")
                .param("id", authorizationId).query(FamilyRepository::mapGeneration).optional();
    }

    /** Marks the given generation spent only if it is still current: the atomic step of rotation. */
    public boolean spend(String tokenDigest, Instant now) {
        return jdbc.sql("UPDATE refresh_token_generation SET status = 'SPENT', spent_at = :now "
                        + "WHERE token_digest = :d AND status = 'CURRENT'")
                .param("now", Timestamp.from(now)).param("d", tokenDigest).update() == 1;
    }

    public void insertGeneration(String tokenDigest, String authorizationId, int generation, Instant now) {
        jdbc.sql("""
                INSERT INTO refresh_token_generation (token_digest, authorization_id, generation, status, issued_at)
                VALUES (:d, :id, :gen, 'CURRENT', :now)""")
                .param("d", tokenDigest).param("id", authorizationId).param("gen", generation)
                .param("now", Timestamp.from(now)).update();
        jdbc.sql("UPDATE token_family SET current_generation = :gen WHERE authorization_id = :id")
                .param("gen", generation).param("id", authorizationId).update();
    }

    public void deleteFamily(String authorizationId) {
        jdbc.sql("DELETE FROM refresh_token_generation WHERE authorization_id = :id").param("id", authorizationId).update();
        jdbc.sql("DELETE FROM token_family WHERE authorization_id = :id").param("id", authorizationId).update();
    }

    /** Grants that reached the token endpoint (generation >= 1 or an access token was issued). */
    public List<GrantView> grantsForLogin(String login, int limit) {
        return jdbc.sql("""
                SELECT f.authorization_id, a.login, f.client_id, f.current_generation, f.status, f.revoked_reason,
                       f.created_at, f.revoked_at
                FROM token_family f JOIN account a ON a.id = f.account_id
                WHERE a.login = :login ORDER BY f.created_at DESC LIMIT :limit""")
                .param("login", login).param("limit", limit).query(FamilyRepository::mapView).list();
    }

    public List<GrantView> recentGrants(int limit) {
        return jdbc.sql("""
                SELECT f.authorization_id, a.login, f.client_id, f.current_generation, f.status, f.revoked_reason,
                       f.created_at, f.revoked_at
                FROM token_family f JOIN account a ON a.id = f.account_id
                ORDER BY f.created_at DESC LIMIT :limit""")
                .param("limit", limit).query(FamilyRepository::mapView).list();
    }

    /** Active grants of one client, for revoking them when its secret is rotated or it is disabled. */
    public List<String> activeIdsForClient(String clientId) {
        return jdbc.sql("SELECT authorization_id FROM token_family WHERE client_id = :client AND status = 'ACTIVE'"
                        + " ORDER BY authorization_id")
                .param("client", clientId).query(String.class).list();
    }

    /** Active grants of one person with one client. */
    public List<String> activeIdsForLoginAndClient(String login, String clientId) {
        return jdbc.sql("""
                SELECT f.authorization_id FROM token_family f JOIN account a ON a.id = f.account_id
                WHERE a.login = :login AND f.client_id = :client AND f.status = 'ACTIVE'""")
                .param("login", login).param("client", clientId).query(String.class).list();
    }

    public java.util.Map<String, Long> activeCountsByClient() {
        java.util.Map<String, Long> counts = new java.util.TreeMap<>();
        jdbc.sql("SELECT client_id, COUNT(*) AS n FROM token_family WHERE status = 'ACTIVE' GROUP BY client_id")
                .query((rs, n) -> java.util.Map.entry(rs.getString("client_id"), rs.getLong("n")))
                .list().forEach(e -> counts.put(e.getKey(), e.getValue()));
        return counts;
    }

    public long countActive() {
        return jdbc.sql("SELECT COUNT(*) FROM token_family WHERE status = 'ACTIVE'").query(Long.class).single();
    }

    private static TokenFamily map(ResultSet rs, int row) throws SQLException {
        Timestamp revokedAt = rs.getTimestamp("revoked_at");
        return new TokenFamily(rs.getString("authorization_id"), rs.getString("account_id"),
                rs.getString("client_id"), rs.getInt("account_epoch"), rs.getInt("current_generation"),
                rs.getString("status"), rs.getString("revoked_reason"), rs.getString("revoked_by"),
                revokedAt == null ? null : revokedAt.toInstant(), rs.getTimestamp("created_at").toInstant(),
                rs.getTimestamp("absolute_expires_at").toInstant());
    }

    private static Generation mapGeneration(ResultSet rs, int row) throws SQLException {
        return new Generation(rs.getString("token_digest"), rs.getString("authorization_id"),
                rs.getInt("generation"), rs.getString("status"));
    }

    private static GrantView mapView(ResultSet rs, int row) throws SQLException {
        Timestamp revokedAt = rs.getTimestamp("revoked_at");
        return new GrantView(rs.getString("authorization_id"), rs.getString("login"), rs.getString("client_id"),
                rs.getInt("current_generation"), rs.getString("status"), rs.getString("revoked_reason"),
                rs.getTimestamp("created_at").toInstant(), revokedAt == null ? null : revokedAt.toInstant());
    }
}
