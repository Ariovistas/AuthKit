package io.ariovistas.authkit.issuer.token;

import java.util.List;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenIntrospection;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenIntrospectionAuthenticationToken;

/**
 * Limits what the introspection endpoint discloses (plan C012): a client learns that a token is
 * active only if it is a registered resource server and the token's audience names it. Everyone
 * else gets {@code {"active": false}}, exactly like an unknown token.
 */
public class AudienceRestrictedIntrospectionProvider implements AuthenticationProvider {

    /** Client setting holding the audience a resource server may introspect. */
    public static final String AUDIENCE_SETTING = "settings.client.authkit.introspection-audience";

    private final AuthenticationProvider delegate;

    public AudienceRestrictedIntrospectionProvider(AuthenticationProvider delegate) {
        this.delegate = delegate;
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        Authentication result = delegate.authenticate(authentication);
        if (!(result instanceof OAuth2TokenIntrospectionAuthenticationToken introspection)
                || !introspection.getTokenClaims().isActive()) {
            return result;
        }
        OAuth2ClientAuthenticationToken client = (OAuth2ClientAuthenticationToken) introspection.getPrincipal();
        String allowedAudience = client.getRegisteredClient() == null ? null
                : client.getRegisteredClient().getClientSettings().getSetting(AUDIENCE_SETTING);
        List<String> audience = introspection.getTokenClaims().getAudience();
        if (allowedAudience != null && audience != null && audience.contains(allowedAudience)) {
            return result;
        }
        return new OAuth2TokenIntrospectionAuthenticationToken(introspection.getToken(), client,
                OAuth2TokenIntrospection.builder().build());
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return delegate.supports(authentication);
    }
}
