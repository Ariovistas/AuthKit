package io.ariovistas.authkit.issuer.mfa;

import io.ariovistas.authkit.core.RecoveryCodes;
import io.ariovistas.authkit.core.TokenDigester;
import io.ariovistas.authkit.issuer.account.Account;
import io.ariovistas.authkit.issuer.audit.AuditLog;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Single-use recovery codes (plan C007). Shown once, stored as keyed digests. A new batch replaces
 * the old one. Using one opens a restricted session that can only set up a new authenticator.
 */
@Service
public class RecoveryCodeService {

    private final JdbcClient jdbc;
    private final TokenDigester digester;
    private final AuditLog audit;
    private final Clock clock;

    public RecoveryCodeService(JdbcClient jdbc, TokenDigester digester, AuditLog audit, Clock clock) {
        this.jdbc = jdbc;
        this.digester = digester;
        this.audit = audit;
        this.clock = clock;
    }

    /** Issues a new batch and returns the plain codes, which are never stored or shown again. */
    @Transactional
    public List<String> issue(Account account) {
        removeAll(account.id());
        String batch = UUID.randomUUID().toString();
        Instant now = clock.instant();
        List<String> codes = RecoveryCodes.generate();
        for (String code : codes) {
            jdbc.sql("""
                    INSERT INTO recovery_code (code_digest, account_id, batch_id, created_at)
                    VALUES (:digest, :account, :batch, :now)""")
                    .param("digest", digester.digest(RecoveryCodes.normalize(code)))
                    .param("account", account.id()).param("batch", batch)
                    .param("now", Timestamp.from(now)).update();
        }
        audit.record("mfa.recovery_codes_issued", account.login(), "account=" + account.login(), "SUCCESS",
                "count=" + codes.size());
        return codes;
    }

    /** Uses a code once. A conditional update makes two parallel uses of one code impossible. */
    @Transactional
    public boolean consume(Account account, String input) {
        String normalized = RecoveryCodes.normalize(input);
        if (normalized == null) {
            return false;
        }
        int used = jdbc.sql("""
                UPDATE recovery_code SET used_at = :now
                WHERE code_digest = :digest AND account_id = :account AND used_at IS NULL""")
                .param("now", Timestamp.from(clock.instant()))
                .param("digest", digester.digest(normalized)).param("account", account.id()).update();
        return used == 1;
    }

    public int remaining(String accountId) {
        return jdbc.sql("SELECT COUNT(*) FROM recovery_code WHERE account_id = :id AND used_at IS NULL")
                .param("id", accountId).query(Integer.class).single();
    }

    @Transactional
    public void removeAll(String accountId) {
        jdbc.sql("DELETE FROM recovery_code WHERE account_id = :id").param("id", accountId).update();
    }
}
