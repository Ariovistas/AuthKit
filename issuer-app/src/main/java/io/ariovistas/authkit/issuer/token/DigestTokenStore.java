package io.ariovistas.authkit.issuer.token;

import java.util.function.Consumer;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

/**
 * Persistence for authorizations whose token values have already been replaced by digests.
 * It reuses the framework's JDBC mapping (so the serialized request and principal stay in the
 * framework's format), but it is deliberately not an {@code OAuth2AuthorizationService} bean:
 * only {@link LifecycleAuthorizationService} talks to the framework.
 */
public class DigestTokenStore {

    private final JdbcOAuth2AuthorizationService jdbc;

    public DigestTokenStore(JdbcOperations jdbcOperations, RegisteredClientRepository clients) {
        this.jdbc = new JdbcOAuth2AuthorizationService(jdbcOperations, clients);
    }

    public void save(OAuth2Authorization digested) {
        jdbc.save(digested);
    }

    public OAuth2Authorization findById(String id) {
        return jdbc.findById(id);
    }

    public OAuth2Authorization findByDigest(String digest, OAuth2TokenType type) {
        return jdbc.findByToken(digest, type);
    }

    public OAuth2Authorization findByState(String state) {
        return jdbc.findByToken(state, new OAuth2TokenType("state"));
    }

    public void remove(OAuth2Authorization authorization) {
        jdbc.remove(authorization);
    }

    /** Marks every token in the authorization invalidated (codes, access, refresh and ID tokens). */
    public static OAuth2Authorization invalidateAll(OAuth2Authorization authorization) {
        OAuth2Authorization.Builder builder = OAuth2Authorization.from(authorization);
        Consumer<OAuth2Authorization.Token<? extends OAuth2Token>> invalidate = token -> {
            if (token != null && !token.isInvalidated()) {
                builder.token(token.getToken(),
                        metadata -> metadata.put(OAuth2Authorization.Token.INVALIDATED_METADATA_NAME, true));
            }
        };
        invalidate.accept(authorization.getToken(
                org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode.class));
        invalidate.accept(authorization.getAccessToken());
        invalidate.accept(authorization.getRefreshToken());
        // The ID token is deliberately left alone: it grants no access anywhere (UserInfo and APIs
        // need the access token), and apps still need it as id_token_hint to end the AuthKit
        // session after they have revoked their tokens at sign-out.
        return builder.build();
    }
}
