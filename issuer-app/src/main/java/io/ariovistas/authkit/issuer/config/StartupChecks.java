package io.ariovistas.authkit.issuer.config;

import io.ariovistas.authkit.core.TokenDigester;
import java.util.HashSet;
import java.util.Set;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.stereotype.Component;

/** Fails fast on unsafe or incomplete configuration (plan C001: insecure defaults fail readiness). */
@Component
public class StartupChecks implements InitializingBean {

    private final AuthKitProperties properties;

    public StartupChecks(AuthKitProperties properties) {
        this.properties = properties;
    }

    @Override
    public void afterPropertiesSet() {
        if (properties.issuer() == null || !properties.issuer().isAbsolute()) {
            throw new IllegalStateException("authkit.issuer must be an absolute URL, e.g. http://localhost:9000");
        }
        String scheme = properties.issuer().getScheme();
        String host = properties.issuer().getHost();
        boolean loopback = "localhost".equals(host) || "127.0.0.1".equals(host);
        if (!"https".equals(scheme) && !loopback) {
            throw new IllegalStateException("authkit.issuer must use https unless it is a loopback address.");
        }
        if (properties.issuer().getQuery() != null || properties.issuer().getFragment() != null) {
            throw new IllegalStateException("authkit.issuer must not have a query or fragment.");
        }
        TokenDigester.fromBase64(properties.tokenDigestKey()); // throws when missing or short
        if (properties.accessTokenTtl().toMinutes() > 60) {
            throw new IllegalStateException("authkit.access-token-ttl above 60 minutes is not supported.");
        }
        Set<String> ids = new HashSet<>();
        for (AuthKitProperties.Client client : properties.clients()) {
            if (client.clientId() == null || client.clientId().isBlank()) {
                throw new IllegalStateException("Every client needs a client-id.");
            }
            if (!ids.add(client.clientId())) {
                throw new IllegalStateException("Duplicate client-id " + client.clientId());
            }
            if (client.secret() == null || client.secret().length() < 24) {
                throw new IllegalStateException("Client " + client.clientId()
                        + " needs a secret of at least 24 characters.");
            }
            if (client.isResourceServer()) {
                if (client.introspectionAudience() == null || client.introspectionAudience().isBlank()) {
                    throw new IllegalStateException("Resource server " + client.clientId()
                            + " needs an introspection-audience.");
                }
            } else {
                if (client.redirectUris().isEmpty()) {
                    throw new IllegalStateException("Client " + client.clientId() + " needs at least one redirect URI.");
                }
                for (String uri : client.redirectUris()) {
                    if (uri.contains("*") || uri.contains("#")) {
                        throw new IllegalStateException("Redirect URIs must be exact (no wildcards or fragments): " + uri);
                    }
                }
            }
        }
    }
}
