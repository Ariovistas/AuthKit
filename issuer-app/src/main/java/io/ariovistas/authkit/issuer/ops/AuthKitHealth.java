package io.ariovistas.authkit.issuer.ops;

import io.ariovistas.authkit.issuer.keys.SigningKeyService;
import org.springframework.boot.health.contributor.AbstractHealthIndicator;
import org.springframework.boot.health.contributor.Health;
import org.springframework.stereotype.Component;

/**
 * Readiness for AuthKit itself (plan C001/C017): the issuer is only ready when it has an active
 * signing key it can read. Details are hidden unless the operator turns them on.
 */
@Component("authkit")
public class AuthKitHealth extends AbstractHealthIndicator {

    private final SigningKeyService keys;

    public AuthKitHealth(SigningKeyService keys) {
        this.keys = keys;
    }

    @Override
    protected void doHealthCheck(Health.Builder builder) {
        String kid = keys.activeKid();
        if (kid == null) {
            builder.down().withDetail("signingKey", "none active");
        } else {
            builder.up().withDetail("signingKey", kid).withDetail("publishedKeys", keys.jwks().size());
        }
    }
}
