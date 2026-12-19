package io.ariovistas.authkit.issuer.keys;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Configuration(proxyBeanMethods = false)
public class KeyConfig {

    /** The JWK source for signing and for the JWKS endpoint, backed by the key table. */
    @Bean
    JWKSource<SecurityContext> jwkSource(SigningKeyService keys) {
        return (selector, context) -> selector.select(new JWKSet(keys.jwks()));
    }

    /** Creates the first key at startup and picks up other nodes' rotations every minute. */
    @Component
    @Order(1)
    static class KeyBootstrap implements ApplicationRunner {
        private final SigningKeyService keys;

        KeyBootstrap(SigningKeyService keys) {
            this.keys = keys;
        }

        @Override
        public void run(ApplicationArguments args) {
            keys.ensureActiveKey();
        }

        @Scheduled(fixedDelayString = "PT60S", initialDelayString = "PT60S")
        void refresh() {
            keys.reload();
        }
    }
}
