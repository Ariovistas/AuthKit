package io.ariovistas.authkit.issuer.token;

import io.ariovistas.authkit.core.RevocationReason;
import io.ariovistas.authkit.issuer.account.Account;
import io.ariovistas.authkit.issuer.account.AccountRepository;
import io.ariovistas.authkit.issuer.audit.AuditLog;
import java.time.Clock;
import java.util.Optional;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Ends a grant: the family row becomes REVOKED and every token in the authorization is marked
 * invalidated, in the caller's transaction, together with the audit record.
 */
@Component
public class GrantRevoker {

    private final FamilyRepository families;
    private final AccountRepository accounts;
    private final DigestTokenStore store;
    private final AuditLog audit;
    private final Clock clock;

    public GrantRevoker(FamilyRepository families, AccountRepository accounts, DigestTokenStore store,
            AuditLog audit, Clock clock) {
        this.families = families;
        this.accounts = accounts;
        this.store = store;
        this.audit = audit;
        this.clock = clock;
    }

    /**
     * Revokes a family the caller has already locked (account row first, then family row).
     * Returns false if it was already revoked.
     */
    public boolean revokeLocked(TokenFamily family, String login, RevocationReason reason, String actor) {
        if (!families.markRevoked(family.authorizationId(), reason.name(), actor, clock.instant())) {
            return false;
        }
        OAuth2Authorization stored = store.findById(family.authorizationId());
        if (stored != null) {
            store.save(DigestTokenStore.invalidateAll(stored));
        }
        audit.record("grant.revoked", actor, "account=" + login + " client=" + family.clientId(),
                "SUCCESS", "reason=" + reason + " generation=" + family.currentGeneration());
        return true;
    }

    /** Revokes one grant on behalf of a person (the account owner or an administrator). */
    @Transactional
    public boolean revoke(String authorizationId, RevocationReason reason, String actor,
            Optional<String> requiredLogin) {
        Optional<TokenFamily> unlocked = families.find(authorizationId);
        if (unlocked.isEmpty()) {
            return false;
        }
        Account account = accounts.lockById(unlocked.get().accountId()).orElseThrow();
        if (requiredLogin.isPresent() && !requiredLogin.get().equals(account.login())) {
            return false; // not your grant: behave as if it did not exist
        }
        TokenFamily family = families.lock(authorizationId).orElseThrow();
        return revokeLocked(family, account.login(), reason, actor);
    }
}
