package io.ariovistas.authkit.issuer.token;

import java.time.Instant;
import java.util.Map;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.introspection.OAuth2IntrospectionException;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;

/**
 * Bridge for the issuer's own UserInfo endpoint. The authorization server wires UserInfo to the
 * JWT bearer-token path, but AuthKit's access tokens are opaque. This "decoder" verifies nothing
 * cryptographically: it looks the opaque value up in the token store (via
 * {@link LocalOpaqueTokenIntrospector}) and only then exposes its stored claims in a {@link Jwt}
 * holder. A token that is unknown, expired, revoked or from a revoked family is rejected.
 */
public class OpaqueAccessTokenDecoder implements JwtDecoder {

    private final OpaqueTokenIntrospector introspector;

    public OpaqueAccessTokenDecoder(OpaqueTokenIntrospector introspector) {
        this.introspector = introspector;
    }

    @Override
    public Jwt decode(String token) {
        OAuth2AuthenticatedPrincipal principal;
        try {
            principal = introspector.introspect(token);
        } catch (OAuth2IntrospectionException ex) {
            throw new BadJwtException("The access token is not active", ex);
        }
        Map<String, Object> claims = principal.getAttributes();
        Jwt.Builder builder = Jwt.withTokenValue(token)
                .header("typ", "opaque-reference")
                .claims(c -> c.putAll(claims));
        if (claims.get("iat") instanceof Instant iat) {
            builder.issuedAt(iat);
        }
        if (claims.get("exp") instanceof Instant exp) {
            builder.expiresAt(exp);
        }
        return builder.build();
    }
}
