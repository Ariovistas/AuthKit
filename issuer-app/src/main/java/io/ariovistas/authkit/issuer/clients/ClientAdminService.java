package io.ariovistas.authkit.issuer.clients;

import io.ariovistas.authkit.core.RedirectUris;
import io.ariovistas.authkit.core.RevocationReason;
import io.ariovistas.authkit.core.SecureTokens;
import io.ariovistas.authkit.issuer.audit.AuditLog;
import io.ariovistas.authkit.issuer.config.AuthKitProperties;
import io.ariovistas.authkit.issuer.token.FamilyRepository;
import io.ariovistas.authkit.issuer.token.GrantRevoker;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * The application registry (plan C009). Configuration-managed apps are created from
 * {@code authkit.clients}; administrators can register more apps from the console. A secret is
 * shown once. Rotating it or disabling the app ends every grant the app holds, and a disabled app
 * can neither start a sign-in nor authenticate at the token endpoint.
 */
@Service
public class ClientAdminService {

    /** An app as the console shows it. */
    public record ClientView(String clientId, String name, String kind, String status, String managedBy,
            boolean requiresConsent, Set<String> redirectUris, Set<String> scopes, int secretVersion,
            long activeGrants, Instant createdAt) {

        public boolean isActive() {
            return "ACTIVE".equals(status);
        }
    }

    /** The one time a secret is visible. */
    public record IssuedSecret(String clientId, String secret) {
    }

    public static class ClientException extends RuntimeException {
        public ClientException(String message) {
            super(message);
        }
    }

    private static final Pattern NAME = Pattern.compile("[\\p{L}\\p{N} ._'()-]{3,80}");

    private final RegisteredClientRepository repository;
    private final ClientFactory factory;
    private final PasswordEncoder passwordEncoder;
    private final FamilyRepository families;
    private final GrantRevoker revoker;
    private final JdbcClient jdbc;
    private final AuditLog audit;
    private final Clock clock;
    private final AuthKitProperties properties;

    public ClientAdminService(RegisteredClientRepository repository, ClientFactory factory,
            PasswordEncoder passwordEncoder, FamilyRepository families, GrantRevoker revoker, JdbcClient jdbc,
            AuditLog audit, Clock clock, AuthKitProperties properties) {
        this.repository = repository;
        this.factory = factory;
        this.passwordEncoder = passwordEncoder;
        this.families = families;
        this.revoker = revoker;
        this.jdbc = jdbc;
        this.audit = audit;
        this.clock = clock;
        this.properties = properties;
    }

    /** Scopes an administrator can give a console-registered app. */
    public Set<String> assignableScopes() {
        Set<String> scopes = new LinkedHashSet<>(List.of("openid", "profile"));
        scopes.addAll(properties.scopeAudiences().keySet());
        return scopes;
    }

    public List<ClientView> list() {
        Map<String, Long> active = families.activeCountsByClient();
        List<ClientView> views = new ArrayList<>();
        jdbc.sql("""
                SELECT client_id, kind, status, managed_by, requires_consent, secret_version, created_at
                FROM client_policy ORDER BY managed_by DESC, client_id""")
                .query((rs, n) -> new Object[] {rs.getString("client_id"), rs.getString("kind"),
                        rs.getString("status"), rs.getString("managed_by"), rs.getBoolean("requires_consent"),
                        rs.getInt("secret_version"), rs.getTimestamp("created_at").toInstant()})
                .list()
                .forEach(row -> {
                    RegisteredClient client = repository.findByClientId((String) row[0]);
                    if (client != null) {
                        views.add(new ClientView(client.getClientId(), client.getClientName(), (String) row[1],
                                (String) row[2], (String) row[3], (Boolean) row[4], client.getRedirectUris(),
                                client.getScopes(), (Integer) row[5], active.getOrDefault(client.getClientId(), 0L),
                                (Instant) row[6]));
                    }
                });
        return views;
    }

    public Optional<String> status(String clientId) {
        return jdbc.sql("SELECT status FROM client_policy WHERE client_id = :id").param("id", clientId)
                .query(String.class).optional();
    }

    public boolean requiresConsent(String clientId) {
        return jdbc.sql("SELECT requires_consent FROM client_policy WHERE client_id = :id").param("id", clientId)
                .query(Boolean.class).optional().orElse(false);
    }

    /** Called at startup for each configured client. An administrator's "disabled" survives restarts. */
    @Transactional
    public void syncFromConfig(AuthKitProperties.Client c) {
        Instant now = clock.instant();
        Optional<String> status = status(c.clientId());
        RegisteredClient registered = factory.fromConfig(c);
        if (status.isPresent() && "DISABLED".equals(status.get())) {
            registered = RegisteredClient.from(registered).clientSecretExpiresAt(now).build();
        }
        repository.save(registered);
        if (status.isEmpty()) {
            jdbc.sql("""
                    INSERT INTO client_policy (client_id, kind, status, managed_by, requires_consent, secret_version,
                        created_by, created_at, updated_at)
                    VALUES (:id, :kind, 'ACTIVE', 'config', :consent, 1, 'config', :now, :now)""")
                    .param("id", c.clientId()).param("kind", c.isResourceServer() ? "resource-server" : "web")
                    .param("consent", c.requireConsent()).param("now", Timestamp.from(now)).update();
        } else {
            jdbc.sql("UPDATE client_policy SET requires_consent = :consent, updated_at = :now WHERE client_id = :id")
                    .param("consent", c.requireConsent()).param("now", Timestamp.from(now))
                    .param("id", c.clientId()).update();
        }
    }

    /** Registers a confidential web app from the console. Returns its secret, shown once. */
    @Transactional
    public IssuedSecret register(String name, String redirectUri, List<String> scopes, boolean requireConsent,
            String actor) {
        String cleanName = name == null ? "" : name.strip();
        if (!NAME.matcher(cleanName).matches()) {
            throw new ClientException("Give the app a name of 3 to 80 letters, digits or spaces.");
        }
        String uri = redirectUri == null ? "" : redirectUri.strip();
        Optional<String> problem = RedirectUris.problem(uri);
        if (problem.isPresent()) {
            throw new ClientException(problem.get());
        }
        Set<String> chosen = new LinkedHashSet<>(scopes == null ? List.of() : scopes);
        if (!chosen.contains("openid")) {
            throw new ClientException("Every app needs the openid scope.");
        }
        if (!assignableScopes().containsAll(chosen)) {
            throw new ClientException("Only these scopes can be given: " + String.join(", ", assignableScopes()));
        }
        String clientId = "app-" + SecureTokens.generate(6).toLowerCase(java.util.Locale.ROOT)
                .replaceAll("[^a-z0-9]", "x");
        String secret = "aks_" + SecureTokens.generate(32);
        Instant now = clock.instant();
        repository.save(factory.webClient(clientId, cleanName, passwordEncoder.encode(secret), List.of(uri),
                List.of(), new ArrayList<>(chosen), requireConsent));
        jdbc.sql("""
                INSERT INTO client_policy (client_id, kind, status, managed_by, requires_consent, secret_version,
                    created_by, created_at, updated_at)
                VALUES (:id, 'web', 'ACTIVE', 'console', :consent, 1, :by, :now, :now)""")
                .param("id", clientId).param("consent", requireConsent).param("by", actor)
                .param("now", Timestamp.from(now)).update();
        audit.record("client.registered", actor, "client=" + clientId, "SUCCESS",
                "scopes=" + String.join(" ", chosen) + " consent=" + requireConsent);
        return new IssuedSecret(clientId, secret);
    }

    /** New secret, shown once. The old one stops working and the app's grants end. */
    @Transactional
    public IssuedSecret rotateSecret(String clientId, String actor) {
        RegisteredClient client = require(clientId);
        String secret = "aks_" + SecureTokens.generate(32);
        repository.save(RegisteredClient.from(client).clientSecret(passwordEncoder.encode(secret)).build());
        jdbc.sql("UPDATE client_policy SET secret_version = secret_version + 1, updated_at = :now WHERE client_id = :id")
                .param("now", Timestamp.from(clock.instant())).param("id", clientId).update();
        int revoked = revokeGrants(clientId, RevocationReason.CLIENT_SECRET_ROTATED, actor);
        audit.record("client.secret_rotated", actor, "client=" + clientId, "SUCCESS", "grants_revoked=" + revoked);
        return new IssuedSecret(clientId, secret);
    }

    /** Stops the app: no new sign-ins, its secret stops working, its grants end. */
    @Transactional
    public int disable(String clientId, String actor) {
        RegisteredClient client = require(clientId);
        Instant now = clock.instant();
        repository.save(RegisteredClient.from(client).clientSecretExpiresAt(now).build());
        jdbc.sql("UPDATE client_policy SET status = 'DISABLED', updated_at = :now WHERE client_id = :id")
                .param("now", Timestamp.from(now)).param("id", clientId).update();
        int revoked = revokeGrants(clientId, RevocationReason.CLIENT_DISABLED, actor);
        audit.record("client.disabled", actor, "client=" + clientId, "SUCCESS", "grants_revoked=" + revoked);
        return revoked;
    }

    @Transactional
    public void enable(String clientId, String actor) {
        RegisteredClient client = require(clientId);
        repository.save(RegisteredClient.from(client).clientSecretExpiresAt(null).build());
        jdbc.sql("UPDATE client_policy SET status = 'ACTIVE', updated_at = :now WHERE client_id = :id")
                .param("now", Timestamp.from(clock.instant())).param("id", clientId).update();
        audit.record("client.enabled", actor, "client=" + clientId, "SUCCESS", null);
    }

    private int revokeGrants(String clientId, RevocationReason reason, String actor) {
        int revoked = 0;
        for (String id : families.activeIdsForClient(clientId)) {
            if (revoker.revoke(id, reason, actor, Optional.empty())) {
                revoked++;
            }
        }
        return revoked;
    }

    private RegisteredClient require(String clientId) {
        RegisteredClient client = repository.findByClientId(clientId);
        if (client == null || status(clientId).isEmpty()) {
            throw new ClientException("No such app.");
        }
        return client;
    }
}
