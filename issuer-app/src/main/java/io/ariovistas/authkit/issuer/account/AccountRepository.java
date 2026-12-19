package io.ariovistas.authkit.issuer.account;

import io.ariovistas.authkit.core.AccountStatus;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class AccountRepository {

    private static final String COLUMNS =
            "id, login, display_name, email, status, roles, password_hash, security_epoch, created_at, updated_at";
    private static final String SELECT = "SELECT " + COLUMNS + ", last_login_at FROM account";

    private final JdbcClient jdbc;

    public AccountRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public Optional<Account> findByLogin(String login) {
        return jdbc.sql(SELECT + " WHERE login = :login")
                .param("login", login).query(AccountRepository::map).optional();
    }

    public Optional<Account> findById(String id) {
        return jdbc.sql(SELECT + " WHERE id = :id")
                .param("id", id).query(AccountRepository::map).optional();
    }

    /** Locks the account row. Lock order everywhere: account, then token family. */
    public Optional<Account> lockByLogin(String login) {
        return jdbc.sql(SELECT + " WHERE login = :login FOR UPDATE")
                .param("login", login).query(AccountRepository::map).optional();
    }

    public Optional<Account> lockById(String id) {
        return jdbc.sql(SELECT + " WHERE id = :id FOR UPDATE")
                .param("id", id).query(AccountRepository::map).optional();
    }

    public List<Account> findAll() {
        return jdbc.sql(SELECT + " ORDER BY login").query(AccountRepository::map).list();
    }

    public boolean anyActiveAdmin() {
        return jdbc.sql("SELECT COUNT(*) FROM account WHERE status <> 'DISABLED' AND roles LIKE '%ADMIN%'")
                .query(Long.class).single() > 0;
    }

    public long countActiveAdmins() {
        return jdbc.sql("SELECT COUNT(*) FROM account WHERE status = 'ACTIVE' AND roles LIKE '%ADMIN%'")
                .query(Long.class).single();
    }

    public Map<String, Long> countByStatus() {
        Map<String, Long> counts = new TreeMap<>();
        jdbc.sql("SELECT status, COUNT(*) AS n FROM account GROUP BY status")
                .query((rs, n) -> Map.entry(rs.getString("status"), rs.getLong("n")))
                .list().forEach(e -> counts.put(e.getKey(), e.getValue()));
        return counts;
    }

    public void insert(Account a) {
        jdbc.sql("INSERT INTO account (" + COLUMNS + ") VALUES (:id, :login, :displayName, :email, :status, "
                        + ":roles, :passwordHash, :epoch, :createdAt, :updatedAt)")
                .param("id", a.id())
                .param("login", a.login())
                .param("displayName", a.displayName())
                .param("email", a.email())
                .param("status", a.status().name())
                .param("roles", Account.formatRoles(a.roles()))
                .param("passwordHash", a.passwordHash())
                .param("epoch", a.securityEpoch())
                .param("createdAt", Timestamp.from(a.createdAt()))
                .param("updatedAt", Timestamp.from(a.updatedAt()))
                .update();
    }

    public void updateStatus(String id, AccountStatus status, int epoch, Instant now) {
        jdbc.sql("UPDATE account SET status = :status, security_epoch = :epoch, updated_at = :now WHERE id = :id")
                .param("status", status.name()).param("epoch", epoch)
                .param("now", Timestamp.from(now)).param("id", id).update();
    }

    public void activateWithPassword(String id, String passwordHash, int epoch, Instant now) {
        jdbc.sql("""
                UPDATE account SET status = 'ACTIVE', password_hash = :hash, security_epoch = :epoch,
                       password_changed_at = :now, updated_at = :now WHERE id = :id""")
                .param("hash", passwordHash).param("epoch", epoch)
                .param("now", Timestamp.from(now)).param("id", id).update();
    }

    /** Increases the security epoch: every session and grant from before stops working. Returns the new epoch. */
    public int bumpEpoch(Account locked, Instant now) {
        int next = locked.securityEpoch() + 1;
        jdbc.sql("UPDATE account SET security_epoch = :epoch, updated_at = :now WHERE id = :id")
                .param("epoch", next).param("now", Timestamp.from(now)).param("id", locked.id()).update();
        return next;
    }

    public void updatePassword(String id, String passwordHash, int epoch, Instant now) {
        jdbc.sql("""
                UPDATE account SET password_hash = :hash, security_epoch = :epoch, password_changed_at = :now,
                       updated_at = :now WHERE id = :id""")
                .param("hash", passwordHash).param("epoch", epoch).param("now", Timestamp.from(now))
                .param("id", id).update();
    }

    public void updateRoles(String id, Set<String> roles, int epoch, Instant now) {
        jdbc.sql("UPDATE account SET roles = :roles, security_epoch = :epoch, updated_at = :now WHERE id = :id")
                .param("roles", Account.formatRoles(roles)).param("epoch", epoch)
                .param("now", Timestamp.from(now)).param("id", id).update();
    }

    public void recordLogin(String login, Instant now) {
        jdbc.sql("UPDATE account SET last_login_at = :now WHERE login = :login")
                .param("now", Timestamp.from(now)).param("login", login).update();
    }

    static Account map(ResultSet rs, int row) throws SQLException {
        return new Account(rs.getString("id"), rs.getString("login"), rs.getString("display_name"),
                rs.getString("email"), AccountStatus.valueOf(rs.getString("status")),
                Account.parseRoles(rs.getString("roles")), rs.getString("password_hash"),
                rs.getInt("security_epoch"), rs.getTimestamp("created_at").toInstant(),
                rs.getTimestamp("updated_at").toInstant(), instant(rs.getTimestamp("last_login_at")));
    }

    private static Instant instant(Timestamp ts) {
        return ts == null ? null : ts.toInstant();
    }
}
