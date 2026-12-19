package io.ariovistas.authkit.issuer.config;

import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Everything AuthKit needs to know about its deployment. Validated at startup by
 * {@link StartupChecks}: a missing issuer or key stops the app instead of running insecurely.
 */
@ConfigurationProperties("authkit")
public record AuthKitProperties(
        /** The issuer URL. Configured, never inferred from the Host header. */
        URI issuer,
        /** Base64 key (32+ bytes) for HMAC digests of tokens. Keep it out of source control. */
        String tokenDigestKey,
        /** Keyring for values AuthKit must read back (TOTP seeds, signing keys): key id -> base64 32-byte AES key. */
        Map<String, String> encryptionKeys,
        /** Which keyring entry encrypts new values. Defaults to the only key when there is one. */
        String activeEncryptionKey,
        @DefaultValue("5m") Duration accessTokenTtl,
        @DefaultValue("7d") Duration refreshTokenTtl,
        @DefaultValue("30d") Duration familyAbsoluteLifetime,
        @DefaultValue("5m") Duration authorizationCodeTtl,
        @DefaultValue("72h") Duration invitationTtl,
        /** Sensitive actions (admin changes, factor and password changes) need a sign-in this recent. */
        @DefaultValue("5m") Duration stepUpWindow,
        /** A browser session ends after this, however active it is. Idle timeout is server.servlet.session.timeout. */
        @DefaultValue("8h") Duration sessionAbsoluteLifetime,
        /** Retired signing keys stay in the JWKS this long, so ID tokens they signed still verify. */
        @DefaultValue("48h") Duration signingKeyOverlap,
        /** How long a two-person approval request stays open. */
        @DefaultValue("24h") Duration approvalTtl,
        /** Audit events older than this are removed by the daily retention job. */
        @DefaultValue("90d") Duration auditRetention,
        @DefaultValue Mfa mfa,
        @DefaultValue Limits limits,
        /** Which audience an access token gets for a scope, e.g. notes.read -> authkit-demo-api. */
        Map<String, String> scopeAudiences,
        /** Human descriptions of scopes for the consent screen. */
        Map<String, String> scopeDescriptions,
        /** OAuth clients registered at startup (created or updated from config). */
        List<Client> clients,
        /** If set and no administrator exists, an invitation for this login is printed at startup. */
        String bootstrapAdmin) {

    public AuthKitProperties {
        encryptionKeys = encryptionKeys == null ? Map.of() : Map.copyOf(encryptionKeys);
        scopeAudiences = scopeAudiences == null ? Map.of() : Map.copyOf(scopeAudiences);
        scopeDescriptions = scopeDescriptions == null ? Map.of() : Map.copyOf(scopeDescriptions);
        clients = clients == null ? List.of() : List.copyOf(clients);
    }

    /** Second-factor policy (plan C003/C006). */
    public record Mfa(
            /** Administrators and auditors must have an authenticator app; without one they are sent to set it up. */
            @DefaultValue("true") boolean requiredForAdmins,
            /** Label shown in authenticator apps. */
            @DefaultValue("AuthKit") String issuerLabel) {
    }

    /** Abuse controls (plan C016). Fixed windows, counted in the database. */
    public record Limits(
            @DefaultValue("5") int loginPerAccount,
            @DefaultValue("5m") Duration loginPerAccountWindow,
            @DefaultValue("30") int loginPerSource,
            @DefaultValue("1m") Duration loginPerSourceWindow,
            @DefaultValue("5") int secondFactorPerAccount,
            @DefaultValue("5m") Duration secondFactorPerAccountWindow,
            @DefaultValue("300") int tokenPerClient,
            @DefaultValue("1m") Duration tokenPerClientWindow) {
    }

    /**
     * A client. {@code kind} is {@code web} (confidential server-side web app using code + PKCE)
     * or {@code resource-server} (may only call the introspection endpoint, for one audience).
     */
    public record Client(
            String clientId,
            String clientName,
            String secret,
            @DefaultValue("web") String kind,
            List<String> redirectUris,
            List<String> postLogoutRedirectUris,
            List<String> scopes,
            String introspectionAudience,
            /** Show a consent screen before the first grant and whenever more scopes are asked for. */
            @DefaultValue("false") boolean requireConsent) {

        public Client {
            redirectUris = redirectUris == null ? List.of() : List.copyOf(redirectUris);
            postLogoutRedirectUris = postLogoutRedirectUris == null ? List.of() : List.copyOf(postLogoutRedirectUris);
            scopes = scopes == null ? List.of() : List.copyOf(scopes);
        }

        public boolean isResourceServer() {
            return "resource-server".equalsIgnoreCase(kind);
        }
    }
}
