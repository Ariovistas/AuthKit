package io.ariovistas.authkit.issuer.mfa;

import io.ariovistas.authkit.core.Base32;
import io.ariovistas.authkit.core.SeedCipher;
import io.ariovistas.authkit.core.Totp;
import io.ariovistas.authkit.issuer.account.Account;
import io.ariovistas.authkit.issuer.audit.AuditLog;
import io.ariovistas.authkit.issuer.config.AuthKitProperties;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Authenticator-app second factor (plan C006). One credential per account. Seeds are AES-GCM
 * ciphertext bound to the account id; a code is accepted once (the matched time step is stored
 * under a row lock, so two parallel requests with the same code cannot both pass).
 */
@Service
public class TotpService {

    /** The secret shown once while setting up: the base32 text and the otpauth URI for the QR code. */
    public record Enrollment(String secret, String uri) {
    }

    public record Status(boolean active, boolean pending, Instant confirmedAt, int recoveryCodesLeft) {
    }

    private record Row(String status, String seedCiphertext, long lastStep, Instant confirmedAt) {
    }

    private final JdbcClient jdbc;
    private final SeedCipher cipher;
    private final RecoveryCodeService recoveryCodes;
    private final AuditLog audit;
    private final Clock clock;
    private final AuthKitProperties properties;

    public TotpService(JdbcClient jdbc, SeedCipher cipher, RecoveryCodeService recoveryCodes, AuditLog audit,
            Clock clock, AuthKitProperties properties) {
        this.jdbc = jdbc;
        this.cipher = cipher;
        this.recoveryCodes = recoveryCodes;
        this.audit = audit;
        this.clock = clock;
        this.properties = properties;
    }

    public Status status(Account account) {
        Optional<Row> row = find(account.id(), false);
        return new Status(row.map(r -> "ACTIVE".equals(r.status())).orElse(false),
                row.map(r -> "PENDING".equals(r.status())).orElse(false),
                row.map(Row::confirmedAt).orElse(null), recoveryCodes.remaining(account.id()));
    }

    public boolean hasActive(String accountId) {
        return find(accountId, false).map(r -> "ACTIVE".equals(r.status())).orElse(false);
    }

    /** Starts (or restarts) setup with a fresh seed. An active credential is replaced only once the new one is confirmed. */
    @Transactional
    public Enrollment begin(Account account) {
        byte[] seed = Totp.newSeed();
        String sealed = cipher.encrypt(seed, account.id());
        Instant now = clock.instant();
        Optional<Row> existing = find(account.id(), true);
        if (existing.isPresent() && "ACTIVE".equals(existing.get().status())) {
            // Keep the active one working; the pending seed lives in the session until confirmed.
            return new Enrollment(Base32.encode(seed), Totp.provisioningUri(properties.mfa().issuerLabel(),
                    account.login(), seed)) ;
        }
        jdbc.sql("DELETE FROM totp_credential WHERE account_id = :id").param("id", account.id()).update();
        jdbc.sql("""
                INSERT INTO totp_credential (account_id, status, seed_ciphertext, last_step, created_at)
                VALUES (:id, 'PENDING', :seed, 0, :now)""")
                .param("id", account.id()).param("seed", sealed).param("now", Timestamp.from(now)).update();
        audit.record("mfa.totp_setup_started", account.login(), "account=" + account.login(), "SUCCESS", null);
        return new Enrollment(Base32.encode(seed), Totp.provisioningUri(properties.mfa().issuerLabel(),
                account.login(), seed));
    }

    /**
     * Confirms setup with a code from the app. {@code secret} is the base32 seed shown during setup
     * (held in the server-side session, never sent back by the browser). Returns fresh recovery codes.
     */
    @Transactional
    public Optional<List<String>> confirm(Account account, String secret, String code) {
        byte[] seed = Base32.decode(secret);
        OptionalLong step = Totp.verify(seed, code, clock.instant(), 0);
        if (step.isEmpty()) {
            audit.record("mfa.totp_setup_failed", account.login(), "account=" + account.login(), "DENIED", null);
            return Optional.empty();
        }
        Instant now = clock.instant();
        jdbc.sql("DELETE FROM totp_credential WHERE account_id = :id").param("id", account.id()).update();
        jdbc.sql("""
                INSERT INTO totp_credential (account_id, status, seed_ciphertext, last_step, created_at, confirmed_at)
                VALUES (:id, 'ACTIVE', :seed, :step, :now, :now)""")
                .param("id", account.id()).param("seed", cipher.encrypt(seed, account.id()))
                .param("step", step.getAsLong()).param("now", Timestamp.from(now)).update();
        List<String> codes = recoveryCodes.issue(account);
        audit.record("mfa.totp_enrolled", account.login(), "account=" + account.login(), "SUCCESS",
                "recovery_codes=" + codes.size());
        return Optional.of(codes);
    }

    /** Checks a sign-in code. The matched step is stored, so the same code cannot be used twice. */
    @Transactional
    public boolean verify(Account account, String code) {
        Optional<Row> row = find(account.id(), true);
        if (row.isEmpty() || !"ACTIVE".equals(row.get().status())) {
            return false;
        }
        byte[] seed = cipher.decrypt(row.get().seedCiphertext(), account.id());
        OptionalLong step = Totp.verify(seed, code, clock.instant(), row.get().lastStep());
        if (step.isEmpty()) {
            return false;
        }
        String resealed = cipher.needsReencryption(row.get().seedCiphertext())
                ? cipher.encrypt(seed, account.id()) : row.get().seedCiphertext();
        jdbc.sql("UPDATE totp_credential SET last_step = :step, seed_ciphertext = :seed WHERE account_id = :id")
                .param("step", step.getAsLong()).param("seed", resealed).param("id", account.id()).update();
        return true;
    }

    /** Removes the authenticator and every recovery code (factor reset or the person's own choice). */
    @Transactional
    public void remove(Account account, String actor) {
        int removed = jdbc.sql("DELETE FROM totp_credential WHERE account_id = :id").param("id", account.id()).update();
        recoveryCodes.removeAll(account.id());
        if (removed > 0) {
            audit.record("mfa.totp_removed", actor, "account=" + account.login(), "SUCCESS", null);
        }
    }

    /** Demo and tests only: installs a known seed as the active credential. */
    @Transactional
    public void installFixtureSeed(Account account, String base32Secret) {
        byte[] seed = Base32.decode(base32Secret);
        jdbc.sql("DELETE FROM totp_credential WHERE account_id = :id").param("id", account.id()).update();
        Instant now = clock.instant();
        jdbc.sql("""
                INSERT INTO totp_credential (account_id, status, seed_ciphertext, last_step, created_at, confirmed_at)
                VALUES (:id, 'ACTIVE', :seed, 0, :now, :now)""")
                .param("id", account.id()).param("seed", cipher.encrypt(seed, account.id()))
                .param("now", Timestamp.from(now)).update();
    }

    /** How many stored seeds are sealed under a key that is no longer active (for the keyring page). */
    public long sealedUnderOlderKeys() {
        return jdbc.sql("SELECT seed_ciphertext FROM totp_credential").query(String.class).list().stream()
                .filter(cipher::needsReencryption).count();
    }

    private Optional<Row> find(String accountId, boolean lock) {
        return jdbc.sql("SELECT status, seed_ciphertext, last_step, confirmed_at FROM totp_credential "
                        + "WHERE account_id = :id" + (lock ? " FOR UPDATE" : ""))
                .param("id", accountId)
                .query((rs, n) -> new Row(rs.getString("status"), rs.getString("seed_ciphertext"),
                        rs.getLong("last_step"), rs.getTimestamp("confirmed_at") == null ? null
                                : rs.getTimestamp("confirmed_at").toInstant()))
                .optional();
    }
}
