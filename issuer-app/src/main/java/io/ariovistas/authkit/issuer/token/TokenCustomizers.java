package io.ariovistas.authkit.issuer.token;

import io.ariovistas.authkit.issuer.config.AuthKitProperties;
import io.ariovistas.authkit.issuer.keys.SigningKeyService;
import io.ariovistas.authkit.issuer.web.SignIn;
import org.springframework.security.core.GrantedAuthority;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenClaimsContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;

@Configuration(proxyBeanMethods = false)
public class TokenCustomizers {

    /**
     * Opaque access tokens get an explicit audience from their scopes (notes.read -> the notes API),
     * so a resource server can tell a token meant for it from one meant for someone else.
     */
    @Bean
    OAuth2TokenCustomizer<OAuth2TokenClaimsContext> accessTokenAudience(AuthKitProperties properties) {
        return context -> {
            if (!OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
                return;
            }
            List<String> audiences = context.getAuthorizedScopes().stream()
                    .map(scope -> properties.scopeAudiences().get(scope))
                    .filter(a -> a != null && !a.isBlank())
                    .distinct()
                    // A mutable ArrayList: the stored claims go through the framework's Jackson
                    // allowlist, which accepts standard collections but not List.of(...) internals.
                    .collect(Collectors.toCollection(ArrayList::new));
            if (!audiences.isEmpty()) {
                context.getClaims().audience(audiences);
            }
        };
    }

    /**
     * ID tokens say how the person signed in (plan "observable assurance"): amr lists the methods
     * of this session, e.g. ["pwd"] or ["pwd", "otp"]. The header names the active signing key, so
     * exactly one key matches even while the next and retired keys are published.
     */
    @Bean
    OAuth2TokenCustomizer<JwtEncodingContext> idTokenAssurance(SigningKeyService keys) {
        return context -> {
            if (!OidcParameterNames.ID_TOKEN.equals(context.getTokenType().getValue())) {
                return;
            }
            List<String> amr = context.getPrincipal().getAuthorities().stream()
                    .map(GrantedAuthority::getAuthority)
                    .filter(a -> a.startsWith(SignIn.AMR_PREFIX))
                    .map(a -> a.substring(SignIn.AMR_PREFIX.length()))
                    .collect(Collectors.toCollection(ArrayList::new));
            context.getClaims().claim("amr", amr.isEmpty() ? new ArrayList<>(List.of("pwd")) : amr);
            context.getJwsHeader().keyId(keys.activeKid());
        };
    }
}
