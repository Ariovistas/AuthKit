package io.ariovistas.authkit.issuer.approvals;

import io.ariovistas.authkit.core.ApprovalRules;
import io.ariovistas.authkit.core.ApprovalRules.Action;
import io.ariovistas.authkit.core.ApprovalRules.State;
import io.ariovistas.authkit.core.RevocationReason;
import io.ariovistas.authkit.core.Role;
import io.ariovistas.authkit.issuer.account.Account;
import io.ariovistas.authkit.issuer.account.AccountRepository;
import io.ariovistas.authkit.issuer.account.AccountService;
import io.ariovistas.authkit.issuer.audit.AuditLog;
import io.ariovistas.authkit.issuer.config.AuthKitProperties;
import io.ariovistas.authkit.issuer.mfa.TotpService;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Two-person rule (plan C015). One administrator asks, a different one approves; the change runs
 * in the approving transaction, against the account version the request was made for.
 */
@Service
public class ApprovalService {

    public record ApprovalView(String id, Action action, String target, String requester, String reason,
            State state, String approver, Instant createdAt, Instant decidedAt, Instant expiresAt) {
    }

    public static class ApprovalException extends RuntimeException {
        public ApprovalException(String message) {
            super(message);
        }
    }

    private final JdbcClient jdbc;
    private final AccountRepository accounts;
    private final AccountService accountService;
    private final TotpService totp;
    private final AuditLog audit;
    private final Clock clock;
    private final AuthKitProperties properties;

    public ApprovalService(JdbcClient jdbc, AccountRepository accounts, AccountService accountService,
            TotpService totp, AuditLog audit, Clock clock, AuthKitProperties properties) {
        this.jdbc = jdbc;
        this.accounts = accounts;
        this.accountService = accountService;
        this.totp = totp;
        this.audit = audit;
        this.clock = clock;
        this.properties = properties;
    }

    @Transactional
    public String request(Action action, String targetLogin, String reason, String requester) {
        Account target = accounts.findByLogin(targetLogin == null ? "" : targetLogin.strip())
                .orElseThrow(() -> new ApprovalException("No such account."));
        String why = reason == null ? "" : reason.strip();
        if (why.length() < 5 || why.length() > 300) {
            throw new ApprovalException("Say why in 5 to 300 characters; the approver sees it.");
        }
        if (target.login().equals(requester)) {
            throw new ApprovalException("You cannot ask for a change to your own account.");
        }
        if (action == Action.GRANT_ADMIN && target.isAdmin()) {
            throw new ApprovalException(target.login() + " is already an administrator.");
        }
        boolean open = jdbc.sql("""
                SELECT COUNT(*) FROM approval_request WHERE action = :action AND target_login = :target
                  AND state = 'PENDING' AND expires_at > :now""")
                .param("action", action.name()).param("target", target.login())
                .param("now", Timestamp.from(clock.instant())).query(Long.class).single() > 0;
        if (open) {
            throw new ApprovalException("There is already an open request for that.");
        }
        String id = UUID.randomUUID().toString();
        Instant now = clock.instant();
        jdbc.sql("""
                INSERT INTO approval_request (id, action, target_login, target_version, requester, reason, state,
                    created_at, expires_at)
                VALUES (:id, :action, :target, :version, :requester, :reason, 'PENDING', :now, :expires)""")
                .param("id", id).param("action", action.name()).param("target", target.login())
                .param("version", target.securityEpoch()).param("requester", requester).param("reason", why)
                .param("now", Timestamp.from(now)).param("expires", Timestamp.from(now.plus(properties.approvalTtl())))
                .update();
        audit.record("approval.requested", requester, "account=" + target.login(), "SUCCESS",
                "action=" + action + " id=" + id);
        return id;
    }

    /** Approves (and carries out) or rejects a request. */
    @Transactional
    public State decide(String id, String approver, boolean approve) {
        ApprovalView view = lock(id).orElseThrow(() -> new ApprovalException("No such request."));
        Account target = accounts.lockByLogin(view.target())
                .orElseThrow(() -> new ApprovalException("The account no longer exists."));
        Instant now = clock.instant();
        ApprovalRules.Request request = new ApprovalRules.Request(view.action(), view.target(),
                targetVersion(id), view.requester(), view.state(), view.approver(), view.expiresAt());
        Optional<String> refusal = ApprovalRules.cannotApprove(request, approver, target.securityEpoch(), now);
        if (refusal.isPresent()) {
            audit.record("approval.refused", approver, "account=" + view.target(), "DENIED",
                    "action=" + view.action() + " id=" + id);
            throw new ApprovalException(refusal.get());
        }
        if (!approve) {
            setState(id, State.REJECTED, approver, now);
            audit.record("approval.rejected", approver, "account=" + view.target(), "SUCCESS",
                    "action=" + view.action() + " id=" + id);
            return State.REJECTED;
        }
        setState(id, State.APPROVED, approver, now);
        ApprovalRules.Request approved = new ApprovalRules.Request(view.action(), view.target(),
                request.targetVersion(), view.requester(), State.APPROVED, approver, view.expiresAt());
        ApprovalRules.cannotExecute(approved, target.securityEpoch(), now).ifPresent(why -> {
            throw new ApprovalException(why);
        });
        execute(view.action(), target, approver);
        setState(id, State.EXECUTED, approver, now);
        audit.record("approval.executed", approver, "account=" + view.target(), "SUCCESS",
                "action=" + view.action() + " requested_by=" + view.requester() + " id=" + id);
        return State.EXECUTED;
    }

    private void execute(Action action, Account target, String approver) {
        switch (action) {
            case GRANT_ADMIN -> accountService.addRole(target.login(), Role.ADMIN, approver);
            case RESET_FACTORS -> {
                totp.remove(target, approver);
                accounts.bumpEpoch(target, clock.instant());
                int revoked = accountService.revokeAll(target, RevocationReason.FACTORS_RESET, approver);
                audit.record("mfa.factors_reset", approver, "account=" + target.login(), "SUCCESS",
                        "grants_revoked=" + revoked);
            }
            default -> throw new ApprovalException("Unknown action.");
        }
    }

    public List<ApprovalView> recent(int limit) {
        expireOld();
        return jdbc.sql("""
                SELECT id, action, target_login, requester, reason, state, approver, created_at, decided_at, expires_at
                FROM approval_request ORDER BY CASE state WHEN 'PENDING' THEN 0 ELSE 1 END, created_at DESC
                LIMIT :limit""")
                .param("limit", limit).query(ApprovalService::map).list();
    }

    public long pendingCount() {
        return jdbc.sql("SELECT COUNT(*) FROM approval_request WHERE state = 'PENDING' AND expires_at > :now")
                .param("now", Timestamp.from(clock.instant())).query(Long.class).single();
    }

    private void expireOld() {
        jdbc.sql("UPDATE approval_request SET state = 'EXPIRED' WHERE state IN ('PENDING', 'APPROVED') AND expires_at <= :now")
                .param("now", Timestamp.from(clock.instant())).update();
    }

    private Optional<ApprovalView> lock(String id) {
        return jdbc.sql("""
                SELECT id, action, target_login, requester, reason, state, approver, created_at, decided_at, expires_at
                FROM approval_request WHERE id = :id FOR UPDATE""")
                .param("id", id).query(ApprovalService::map).optional();
    }

    private int targetVersion(String id) {
        return jdbc.sql("SELECT target_version FROM approval_request WHERE id = :id").param("id", id)
                .query(Integer.class).single();
    }

    private void setState(String id, State state, String approver, Instant now) {
        jdbc.sql("UPDATE approval_request SET state = :state, approver = :approver, decided_at = :now WHERE id = :id")
                .param("state", state.name()).param("approver", approver).param("now", Timestamp.from(now))
                .param("id", id).update();
    }

    private static ApprovalView map(java.sql.ResultSet rs, int n) throws java.sql.SQLException {
        Timestamp decided = rs.getTimestamp("decided_at");
        return new ApprovalView(rs.getString("id"), Action.valueOf(rs.getString("action")),
                rs.getString("target_login"), rs.getString("requester"), rs.getString("reason"),
                State.valueOf(rs.getString("state")), rs.getString("approver"),
                rs.getTimestamp("created_at").toInstant(), decided == null ? null : decided.toInstant(),
                rs.getTimestamp("expires_at").toInstant());
    }
}
