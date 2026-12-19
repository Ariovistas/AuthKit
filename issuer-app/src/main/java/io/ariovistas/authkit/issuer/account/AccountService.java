package io.ariovistas.authkit.issuer.account;

import io.ariovistas.authkit.core.AccountStatus;
import io.ariovistas.authkit.core.LoginNames;
import io.ariovistas.authkit.core.PasswordPolicy;
import io.ariovistas.authkit.core.RevocationReason;
import io.ariovistas.authkit.core.Role;
import io.ariovistas.authkit.core.SecureTokens;
import io.ariovistas.authkit.core.TokenDigester;
import io.ariovistas.authkit.issuer.audit.AuditLog;
import io.ariovistas.authkit.issuer.config.AuthKitProperties;
import io.ariovistas.authkit.issuer.token.FamilyRepository;
import io.ariovistas.authkit.issuer.token.GrantRevoker;
import io.ariovistas.authkit.issuer.token.TokenFamily;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Account lifecycle (plan C002): invitation-only onboarding, activation with a password that meets
 * the policy, and disable / reactivate. Disabling bumps the security epoch and revokes every grant
 * the account holds in the same transaction, so tokens, refresh tokens and browser sessions all stop.
 */
@Service
public class AccountService {

    /** What an administrator gets back once: the invitation link token (shown, never stored raw). */
    public record Invitation(String login, String token, Instant expiresAt) {
    }

    /** Thrown with a message that is safe to show on the page. */
    public static class AccountException extends RuntimeException {
        public AccountException(String message) {
            super(message);
        }
    }

    private final AccountRepository accounts;
    private final FamilyRepository families;
    private final GrantRevoker revoker;
    private final PasswordEncoder passwordEncoder;
    private final PasswordPolicy passwordPolicy = PasswordPolicy.withBundledBlocklist();
    private final TokenDigester digester;
    private final JdbcClient jdbc;
    private final AuditLog audit;
    private final Clock clock;
    private final AuthKitProperties properties;

    public AccountService(AccountRepository accounts, FamilyRepository families, GrantRevoker revoker,
            PasswordEncoder passwordEncoder, TokenDigester digester, JdbcClient jdbc, AuditLog audit, Clock clock,
            AuthKitProperties properties) {
        this.accounts = accounts;
        this.families = families;
        this.revoker = revoker;
        this.passwordEncoder = passwordEncoder;
        this.digester = digester;
        this.jdbc = jdbc;
        this.audit = audit;
        this.clock = clock;
        this.properties = properties;
    }

    /** Creates an INVITED account and a one-time invitation link. */
    @Transactional
    public Invitation invite(String rawLogin, String displayName, boolean admin, String actor) {
        return invite(rawLogin, displayName, admin ? Role.ADMIN : Role.USER, actor);
    }

    /** Creates an INVITED account with one role (USER, ADMIN or AUDITOR) and a one-time invitation link. */
    @Transactional
    public Invitation invite(String rawLogin, String displayName, Role role, String actor) {
        String login;
        try {
            login = LoginNames.normalize(rawLogin);
        } catch (IllegalArgumentException e) {
            throw new AccountException(e.getMessage());
        }
        if (accounts.findByLogin(login).isPresent()) {
            throw new AccountException("An account with that login already exists.");
        }
        String name = displayName == null || displayName.isBlank() ? login : displayName.strip();
        if (name.length() > 200) {
            throw new AccountException("Display name is too long.");
        }
        Instant now = clock.instant();
        Account account = new Account(UUID.randomUUID().toString(), login, name, null, AccountStatus.INVITED,
                roleSet(role), null, 1, now, now, null);
        accounts.insert(account);
        String token = SecureTokens.generate();
        Instant expires = now.plus(properties.invitationTtl());
        jdbc.sql("""
                INSERT INTO invitation (id, account_id, token_digest, created_by, created_at, expires_at)
                VALUES (:id, :account, :digest, :by, :now, :expires)""")
                .param("id", UUID.randomUUID().toString()).param("account", account.id())
                .param("digest", digester.digest(token)).param("by", actor)
                .param("now", Timestamp.from(now)).param("expires", Timestamp.from(expires)).update();
        audit.record("account.invited", actor, "account=" + login, "SUCCESS", "role=" + role.name());
        return new Invitation(login, token, expires);
    }

    /** Looks up a pending invitation for the invitation page (login name only). */
    public Optional<String> pendingInvitationLogin(String token) {
        if (token == null || token.isBlank()) {
            return Optional.empty();
        }
        return jdbc.sql("""
                SELECT a.login FROM invitation i JOIN account a ON a.id = i.account_id
                WHERE i.token_digest = :digest AND i.consumed_at IS NULL AND i.expires_at > :now
                  AND a.status = 'INVITED'""")
                .param("digest", digester.digest(token)).param("now", Timestamp.from(clock.instant()))
                .query(String.class).optional();
    }

    /** Accepts an invitation: checks the password policy, hashes with Argon2id, activates. */
    @Transactional
    public String acceptInvitation(String token, String password, String confirmation) {
        record Pending(String invitationId, String accountId, String login) {
        }
        Pending pending = jdbc.sql("""
                SELECT i.id AS invitation_id, a.id AS account_id, a.login FROM invitation i
                JOIN account a ON a.id = i.account_id
                WHERE i.token_digest = :digest AND i.consumed_at IS NULL AND i.expires_at > :now
                FOR UPDATE""")
                .param("digest", digester.digest(token)).param("now", Timestamp.from(clock.instant()))
                .query((rs, n) -> new Pending(rs.getString("invitation_id"), rs.getString("account_id"),
                        rs.getString("login")))
                .optional()
                .orElseThrow(() -> new AccountException("This invitation link is not valid or has expired."));
        Account account = accounts.lockById(pending.accountId()).orElseThrow();
        if (account.status() != AccountStatus.INVITED) {
            throw new AccountException("This invitation link is not valid or has expired.");
        }
        if (password == null || !password.equals(confirmation)) {
            throw new AccountException("The two passwords do not match.");
        }
        List<String> problems = passwordPolicy.check(account.login(), password);
        if (!problems.isEmpty()) {
            throw new AccountException(String.join(" ", problems));
        }
        Instant now = clock.instant();
        accounts.activateWithPassword(account.id(), passwordEncoder.encode(password), account.securityEpoch(), now);
        jdbc.sql("UPDATE invitation SET consumed_at = :now WHERE id = :id")
                .param("now", Timestamp.from(now)).param("id", pending.invitationId()).update();
        audit.record("account.activated", account.login(), "account=" + account.login(), "SUCCESS", "via=invitation");
        return account.login();
    }

    /**
     * Disables an account. One transaction: lock the account, move to DISABLED, bump the security
     * epoch, revoke every active grant (family) it holds, write the audit record.
     */
    @Transactional
    public int disable(String login, String actor) {
        Account account = accounts.lockByLogin(login)
                .orElseThrow(() -> new AccountException("No such account."));
        if (account.status() == AccountStatus.DISABLED) {
            return 0;
        }
        if (account.login().equals(actor)) {
            throw new AccountException("You cannot disable your own account.");
        }
        if (account.isAdmin() && account.status() == AccountStatus.ACTIVE && accounts.countActiveAdmins() <= 1) {
            throw new AccountException("The last active administrator cannot be disabled.");
        }
        account.status().requireTransition(AccountStatus.DISABLED);
        accounts.updateStatus(account.id(), AccountStatus.DISABLED, account.securityEpoch() + 1, clock.instant());
        int revoked = 0;
        for (TokenFamily family : families.lockActiveForAccount(account.id())) {
            if (revoker.revokeLocked(family, account.login(), RevocationReason.ACCOUNT_DISABLED, actor)) {
                revoked++;
            }
        }
        audit.record("account.disabled", actor, "account=" + account.login(), "SUCCESS",
                "grants_revoked=" + revoked + " new_epoch=" + (account.securityEpoch() + 1));
        return revoked;
    }

    /** Reactivates a disabled account with a new epoch; nothing issued before comes back. */
    @Transactional
    public void reactivate(String login, String actor) {
        Account account = accounts.lockByLogin(login)
                .orElseThrow(() -> new AccountException("No such account."));
        if (account.status() != AccountStatus.DISABLED) {
            throw new AccountException("Only disabled accounts can be reactivated.");
        }
        if (account.passwordHash() == null) {
            throw new AccountException("This account never finished its invitation; invite it again.");
        }
        accounts.updateStatus(account.id(), AccountStatus.ACTIVE, account.securityEpoch() + 1, clock.instant());
        audit.record("account.reactivated", actor, "account=" + account.login(), "SUCCESS",
                "new_epoch=" + (account.securityEpoch() + 1));
    }

    /** Used only by the demo seeder and tests: creates an ACTIVE account with a password. */
    @Transactional
    public void createActiveFixture(String login, String displayName, String password, boolean admin) {
        createActiveFixture(login, displayName, password, admin ? Role.ADMIN : Role.USER);
    }

    /** Used only by the demo seeder and tests: creates an ACTIVE account with a password and a role. */
    @Transactional
    public void createActiveFixture(String login, String displayName, String password, Role role) {
        if (accounts.findByLogin(login).isPresent()) {
            return;
        }
        List<String> problems = passwordPolicy.check(login, password);
        if (!problems.isEmpty()) {
            throw new IllegalArgumentException("Fixture password for " + login + " fails the policy: " + problems);
        }
        Instant now = clock.instant();
        accounts.insert(new Account(UUID.randomUUID().toString(), login, displayName, null, AccountStatus.ACTIVE,
                roleSet(role), passwordEncoder.encode(password), 1, now, now, null));
        audit.record("account.fixture_created", "demo-seeder", "account=" + login, "SUCCESS", null);
    }

    /**
     * Changes the signed-in person's password. Checks the current one, applies the policy, bumps the
     * security epoch (every other session ends) and revokes the account's grants.
     */
    @Transactional
    public int changePassword(String login, String current, String password, String confirmation) {
        Account account = accounts.lockByLogin(login).orElseThrow(() -> new AccountException("No such account."));
        if (account.passwordHash() == null || current == null
                || !passwordEncoder.matches(current, account.passwordHash())) {
            audit.record("password.change_failed", login, "account=" + login, "DENIED", "reason=current_password");
            throw new AccountException("Your current password is not right.");
        }
        if (password == null || !password.equals(confirmation)) {
            throw new AccountException("The two new passwords do not match.");
        }
        if (password.equals(current)) {
            throw new AccountException("Choose a password you have not used here.");
        }
        List<String> problems = passwordPolicy.check(login, password);
        if (!problems.isEmpty()) {
            throw new AccountException(String.join(" ", problems));
        }
        int epoch = account.securityEpoch() + 1;
        accounts.updatePassword(account.id(), passwordEncoder.encode(password), epoch, clock.instant());
        int revoked = revokeAll(account, RevocationReason.PASSWORD_CHANGED, login);
        audit.record("password.changed", login, "account=" + login, "SUCCESS",
                "grants_revoked=" + revoked + " new_epoch=" + epoch);
        return epoch;
    }

    /** Adds a role (used by two-person approvals). Bumps the epoch so the new role needs a fresh sign-in. */
    @Transactional
    public void addRole(String login, Role role, String actor) {
        Account account = accounts.lockByLogin(login).orElseThrow(() -> new AccountException("No such account."));
        if (account.roles().contains(role.name())) {
            throw new AccountException(login + " already has the " + role.name() + " role.");
        }
        java.util.Set<String> roles = new java.util.TreeSet<>(account.roles());
        roles.add(role.name());
        accounts.updateRoles(account.id(), roles, account.securityEpoch() + 1, clock.instant());
        audit.record("account.role_added", actor, "account=" + login, "SUCCESS", "role=" + role.name());
    }

    /** Revokes every active grant of a locked account. Returns how many were revoked. */
    public int revokeAll(Account lockedAccount, RevocationReason reason, String actor) {
        int revoked = 0;
        for (TokenFamily family : families.lockActiveForAccount(lockedAccount.id())) {
            if (revoker.revokeLocked(family, lockedAccount.login(), reason, actor)) {
                revoked++;
            }
        }
        return revoked;
    }

    public PasswordPolicy passwordPolicy() {
        return passwordPolicy;
    }

    static Set<String> roleSet(Role role) {
        return role == Role.USER ? Set.of("USER") : Set.of("USER", role.name());
    }
}
