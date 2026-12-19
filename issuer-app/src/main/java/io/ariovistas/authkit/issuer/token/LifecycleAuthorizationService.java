package io.ariovistas.authkit.issuer.token;

import io.ariovistas.authkit.core.RevocationReason;
import io.ariovistas.authkit.core.TokenDigester;
import io.ariovistas.authkit.issuer.account.Account;
import io.ariovistas.authkit.issuer.account.AccountRepository;
import io.ariovistas.authkit.issuer.audit.AuditLog;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * AuthKit's authorization store, plugged into Spring's authorization server.
 *
 * <p>It adds three things the framework's stock JDBC store does not do (plan C012-C014):
 * <ol>
 *   <li><b>Digest-only persistence.</b> Codes and tokens are stored as HMAC digests. A lookup
 *       digests the presented value and puts the raw value back only in the object handed to the
 *       framework for that request.</li>
 *   <li><b>Refresh token families.</b> Every rotation is a numbered generation. A spent generation
 *       coming back, or two requests racing with the same refresh token, revokes the whole family
 *       and its access tokens, in one transaction. At most one rotation can win.</li>
 *   <li><b>Lifecycle binding.</b> A grant records the account's security epoch. Disabling the
 *       account bumps the epoch and revokes its families, so no token, code or refresh token
 *       issued before that point works again, even after reactivation.</li>
 * </ol>
 * Lock order is always account row, then family row, then token rows.
 */
public class LifecycleAuthorizationService implements OAuth2AuthorizationService {

    /** Attribute carrying the digest of the refresh token a request presented. Never persisted. */
    static final String PRESENTED_REFRESH = "authkit.presented_refresh_digest";

    private static final Logger log = LoggerFactory.getLogger(LifecycleAuthorizationService.class);
    private static final OAuth2TokenType STATE = new OAuth2TokenType(OAuth2ParameterNames.STATE);

    private final DigestTokenStore store;
    private final FamilyRepository families;
    private final AccountRepository accounts;
    private final RegisteredClientRepository clients;
    private final GrantRevoker revoker;
    private final AuditLog audit;
    private final TokenDigester digester;
    private final TransactionTemplate tx;
    private final Clock clock;
    private final Duration familyAbsoluteLifetime;

    public LifecycleAuthorizationService(DigestTokenStore store, FamilyRepository families,
            AccountRepository accounts, RegisteredClientRepository clients, GrantRevoker revoker, AuditLog audit,
            TokenDigester digester, TransactionTemplate tx, Clock clock, Duration familyAbsoluteLifetime) {
        this.store = store;
        this.families = families;
        this.accounts = accounts;
        this.clients = clients;
        this.revoker = revoker;
        this.audit = audit;
        this.digester = digester;
        this.tx = tx;
        this.clock = clock;
        this.familyAbsoluteLifetime = familyAbsoluteLifetime;
    }

    private enum Outcome { SAVED, REJECTED }

    // ------------------------------------------------------------------ save

    @Override
    public void save(OAuth2Authorization authorization) {
        String presentedRefresh = authorization.getAttribute(PRESENTED_REFRESH);
        OAuth2Authorization clean = OAuth2Authorization.from(authorization)
                .attributes(attributes -> attributes.remove(PRESENTED_REFRESH))
                .build();
        OAuth2Authorization digested = digestTokens(clean);
        Outcome outcome = tx.execute(status -> saveInTransaction(digested, presentedRefresh));
        if (outcome == Outcome.REJECTED) {
            // The transaction above has committed any revocation before we refuse the request.
            throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT,
                    "The grant is no longer valid.", null));
        }
    }

    private Outcome saveInTransaction(OAuth2Authorization digested, String presentedRefresh) {
        Instant now = clock.instant();
        Optional<Account> maybeAccount = accounts.lockByLogin(digested.getPrincipalName());
        if (maybeAccount.isEmpty()) {
            // Not a user authorization (for example a pushed authorization request). Nothing to track.
            store.save(digested);
            return Outcome.SAVED;
        }
        Account account = maybeAccount.get();
        OAuth2Authorization stored = store.findById(digested.getId());
        boolean issuingAccess = issuesNewActiveToken(stored == null ? null : stored.getAccessToken(),
                digested.getAccessToken());
        boolean issuingCode = issuesNewActiveToken(stored == null ? null : stored.getToken(OAuth2AuthorizationCode.class),
                digested.getToken(OAuth2AuthorizationCode.class));
        boolean issuing = issuingAccess || issuingCode || presentedRefresh != null;

        Optional<TokenFamily> maybeFamily = families.lock(digested.getId());
        TokenFamily family;
        if (maybeFamily.isEmpty()) {
            if (!account.status().canAuthenticate()) {
                audit.record("grant.rejected", account.login(), "client=" + clientId(digested), "DENIED",
                        "reason=account_not_active");
                return Outcome.REJECTED;
            }
            families.insert(digested.getId(), account.id(), clientId(digested), account.securityEpoch(), now,
                    now.plus(familyAbsoluteLifetime));
            family = families.lock(digested.getId()).orElseThrow();
        } else {
            family = maybeFamily.get();
        }

        if (issuing) {
            if (!family.isActive()) {
                audit.record("grant.rejected", account.login(), "client=" + family.clientId(), "DENIED",
                        "reason=family_revoked");
                return Outcome.REJECTED;
            }
            if (!account.status().canAuthenticate() || account.securityEpoch() != family.accountEpoch()) {
                revoker.revokeLocked(family, account.login(), RevocationReason.ACCOUNT_DISABLED, "system");
                return Outcome.REJECTED;
            }
            if (!now.isBefore(family.absoluteExpiresAt())) {
                audit.record("grant.rejected", account.login(), "client=" + family.clientId(), "DENIED",
                        "reason=family_absolute_expiry");
                return Outcome.REJECTED;
            }
        }

        boolean revokedNow = false;
        OAuth2Authorization.Token<OAuth2RefreshToken> refresh = digested.getRefreshToken();
        if (refresh != null && family.isActive()) {
            String newDigest = refresh.getToken().getTokenValue();
            Optional<FamilyRepository.Generation> current = families.currentGeneration(family.authorizationId());
            if (current.isEmpty()) {
                if (families.findGeneration(newDigest).isEmpty()) {
                    families.insertGeneration(newDigest, family.authorizationId(), family.currentGeneration() + 1, now);
                }
            } else if (!current.get().tokenDigest().equals(newDigest)) {
                // Rotation. Only the request that presented the current generation may advance it.
                if (presentedRefresh == null || !presentedRefresh.equals(current.get().tokenDigest())
                        || !families.spend(current.get().tokenDigest(), now)) {
                    log.warn("Refresh token reuse detected for grant {}; revoking the family", family.authorizationId());
                    revoker.revokeLocked(family, account.login(), RevocationReason.REFRESH_REUSE, "system");
                    return Outcome.REJECTED;
                }
                families.insertGeneration(newDigest, family.authorizationId(), current.get().generation() + 1, now);
                audit.record("token.refreshed", account.login(), "client=" + family.clientId(), "SUCCESS",
                        "generation=" + (current.get().generation() + 1));
            }
            if (refresh.isInvalidated()) {
                // Revocation endpoint (or code replay) invalidated the refresh token: the family ends.
                RevocationReason reason = codeInvalidated(digested) && !codeInvalidated(stored)
                        ? RevocationReason.CODE_REUSE : RevocationReason.TOKEN_REVOKED;
                revokedNow = revoker.revokeLocked(family, account.login(), reason, "client:" + family.clientId());
            }
        }

        if (issuingAccess && stored != null && stored.getAccessToken() == null) {
            audit.record("token.issued", account.login(), "client=" + family.clientId(), "SUCCESS",
                    "grant=authorization_code");
        }
        // When this save ended the family, make sure nothing in it stays active.
        store.save(revokedNow ? DigestTokenStore.invalidateAll(digested) : digested);
        return Outcome.SAVED;
    }

    private static boolean issuesNewActiveToken(OAuth2Authorization.Token<? extends OAuth2Token> before,
            OAuth2Authorization.Token<? extends OAuth2Token> after) {
        if (after == null || after.isInvalidated()) {
            return false;
        }
        return before == null || !before.getToken().getTokenValue().equals(after.getToken().getTokenValue());
    }

    private static boolean codeInvalidated(OAuth2Authorization authorization) {
        if (authorization == null) {
            return false;
        }
        OAuth2Authorization.Token<OAuth2AuthorizationCode> code = authorization.getToken(OAuth2AuthorizationCode.class);
        return code != null && code.isInvalidated();
    }

    private String clientId(OAuth2Authorization authorization) {
        RegisteredClient client = clients.findById(authorization.getRegisteredClientId());
        return client == null ? authorization.getRegisteredClientId() : client.getClientId();
    }

    // ------------------------------------------------------------------ lookups

    @Override
    public void remove(OAuth2Authorization authorization) {
        tx.executeWithoutResult(status -> {
            families.deleteFamily(authorization.getId());
            store.remove(authorization);
        });
    }

    @Override
    public OAuth2Authorization findById(String id) {
        // Callers get digests here, not raw values; the framework only uses this for consent and PAR.
        return store.findById(id);
    }

    @Override
    public OAuth2Authorization findByToken(String token, OAuth2TokenType tokenType) {
        if (tokenType != null && STATE.getValue().equals(tokenType.getValue())) {
            return store.findByState(token);
        }
        String digest = digester.digest(token);

        if (OAuth2TokenType.REFRESH_TOKEN.equals(tokenType)) {
            Optional<FamilyRepository.Generation> generation = families.findGeneration(digest);
            if (generation.isPresent() && "SPENT".equals(generation.get().status())) {
                revokeForReuse(generation.get().authorizationId());
                return null;
            }
        }

        OAuth2Authorization found = store.findByDigest(digest, tokenType);
        if (found == null) {
            return null;
        }
        if (tokenType != null && OidcParameterNames.ID_TOKEN.equals(tokenType.getValue())) {
            // Only used as id_token_hint at sign-out, which must keep working after revocation.
            return rehydrate(found, digest, token);
        }
        Optional<TokenFamily> family = families.find(found.getId());
        if (family.isPresent()) {
            TokenFamily f = family.get();
            if (!f.isActive() || !clock.instant().isBefore(f.absoluteExpiresAt())) {
                return null;
            }
            Optional<Account> account = accounts.findById(f.accountId());
            if (account.isEmpty() || !account.get().status().canAuthenticate()
                    || account.get().securityEpoch() != f.accountEpoch()) {
                return null;
            }
        }
        return rehydrate(found, digest, token);
    }

    private void revokeForReuse(String authorizationId) {
        tx.executeWithoutResult(status -> {
            Optional<TokenFamily> unlocked = families.find(authorizationId);
            if (unlocked.isEmpty() || !unlocked.get().isActive()) {
                return;
            }
            Account account = accounts.lockById(unlocked.get().accountId()).orElseThrow();
            TokenFamily family = families.lock(authorizationId).orElseThrow();
            if (revoker.revokeLocked(family, account.login(), RevocationReason.REFRESH_REUSE, "system")) {
                log.warn("Spent refresh token presented for grant {}; family revoked", authorizationId);
            }
        });
    }

    // ------------------------------------------------------------------ digest <-> raw

    private OAuth2Authorization digestTokens(OAuth2Authorization authorization) {
        OAuth2Authorization.Builder builder = OAuth2Authorization.from(authorization);
        for (OAuth2Authorization.Token<?> token : tokens(authorization)) {
            String value = token.getToken().getTokenValue();
            if (!TokenDigester.isDigest(value)) {
                builder.token(withValue(token.getToken(), digester.digest(value)), metadata -> { });
            }
        }
        return builder.build();
    }

    private static OAuth2Authorization rehydrate(OAuth2Authorization authorization, String digest, String raw) {
        OAuth2Authorization.Builder builder = OAuth2Authorization.from(authorization);
        boolean refreshMatched = false;
        for (OAuth2Authorization.Token<?> token : tokens(authorization)) {
            if (token.getToken().getTokenValue().equals(digest)) {
                builder.token(withValue(token.getToken(), raw), metadata -> { });
                refreshMatched |= token.getToken() instanceof OAuth2RefreshToken;
            }
        }
        if (refreshMatched) {
            builder.attribute(PRESENTED_REFRESH, digest);
        }
        return builder.build();
    }

    private static java.util.List<OAuth2Authorization.Token<?>> tokens(OAuth2Authorization authorization) {
        java.util.List<OAuth2Authorization.Token<?>> list = new java.util.ArrayList<>();
        addIfPresent(list, authorization.getToken(OAuth2AuthorizationCode.class));
        addIfPresent(list, authorization.getAccessToken());
        addIfPresent(list, authorization.getRefreshToken());
        addIfPresent(list, authorization.getToken(OidcIdToken.class));
        return list;
    }

    private static void addIfPresent(java.util.List<OAuth2Authorization.Token<?>> list,
            OAuth2Authorization.Token<?> token) {
        if (token != null) {
            list.add(token);
        }
    }

    @SuppressWarnings("unchecked")
    private static <T extends OAuth2Token> T withValue(T token, String value) {
        if (token instanceof OAuth2AuthorizationCode code) {
            return (T) new OAuth2AuthorizationCode(value, code.getIssuedAt(), code.getExpiresAt());
        }
        if (token instanceof OAuth2AccessToken access) {
            return (T) new OAuth2AccessToken(access.getTokenType(), value, access.getIssuedAt(),
                    access.getExpiresAt(), access.getScopes());
        }
        if (token instanceof OAuth2RefreshToken refresh) {
            return (T) new OAuth2RefreshToken(value, refresh.getIssuedAt(), refresh.getExpiresAt());
        }
        if (token instanceof OidcIdToken id) {
            return (T) new OidcIdToken(value, id.getIssuedAt(), id.getExpiresAt(), id.getClaims());
        }
        throw new IllegalArgumentException("Unsupported token type " + token.getClass().getName());
    }
}
