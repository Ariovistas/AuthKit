package io.ariovistas.authkit.issuer.clients;

import io.ariovistas.authkit.issuer.config.AuthKitProperties;
import io.ariovistas.authkit.issuer.token.AudienceRestrictedIntrospectionProvider;
import java.util.List;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Component;

/**
 * Builds registered clients with AuthKit's narrow profile: confidential clients only,
 * authorization code + S256 PKCE, exact redirect URIs, opaque access tokens, rotating refresh
 * tokens. Resource servers may only introspect, for one audience.
 */
@Component
public class ClientFactory {

    /** A grant type no endpoint serves: resource servers must not get tokens of their own. */
    public static final AuthorizationGrantType INTROSPECTION_ONLY =
            new AuthorizationGrantType("urn:authkit:introspection-only");

    private final PasswordEncoder passwordEncoder;
    private final AuthKitProperties properties;

    public ClientFactory(PasswordEncoder passwordEncoder, AuthKitProperties properties) {
        this.passwordEncoder = passwordEncoder;
        this.properties = properties;
    }

    public RegisteredClient fromConfig(AuthKitProperties.Client c) {
        String name = c.clientName() == null ? c.clientId() : c.clientName();
        if (c.isResourceServer()) {
            return RegisteredClient.withId(c.clientId())
                    .clientId(c.clientId())
                    .clientName(name)
                    .clientSecret(passwordEncoder.encode(c.secret()))
                    .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                    .authorizationGrantType(INTROSPECTION_ONLY)
                    .clientSettings(ClientSettings.builder()
                            .setting(AudienceRestrictedIntrospectionProvider.AUDIENCE_SETTING, c.introspectionAudience())
                            .build())
                    .build();
        }
        return webClient(c.clientId(), name, passwordEncoder.encode(c.secret()), c.redirectUris(),
                c.postLogoutRedirectUris(), c.scopes(), c.requireConsent());
    }

    public RegisteredClient webClient(String clientId, String name, String encodedSecret, List<String> redirectUris,
            List<String> postLogoutRedirectUris, List<String> scopes, boolean requireConsent) {
        return RegisteredClient.withId(clientId)
                .clientId(clientId)
                .clientName(name)
                .clientSecret(encodedSecret)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .redirectUris(uris -> uris.addAll(redirectUris))
                .postLogoutRedirectUris(uris -> uris.addAll(postLogoutRedirectUris))
                .scopes(s -> s.addAll(scopes))
                .clientSettings(ClientSettings.builder()
                        .requireProofKey(true)
                        .requireAuthorizationConsent(requireConsent)
                        .build())
                .tokenSettings(TokenSettings.builder()
                        .accessTokenFormat(OAuth2TokenFormat.REFERENCE)
                        .accessTokenTimeToLive(properties.accessTokenTtl())
                        .authorizationCodeTimeToLive(properties.authorizationCodeTtl())
                        .refreshTokenTimeToLive(properties.refreshTokenTtl())
                        .reuseRefreshTokens(false)
                        .idTokenSignatureAlgorithm(SignatureAlgorithm.RS256)
                        .build())
                .build();
    }
}
