package io.ariovistas.authkit.issuer.config;

import io.ariovistas.authkit.core.SeedCipher;
import java.util.Map;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * The encryption keyring for values AuthKit must read back: TOTP seeds and private signing keys.
 * New values use the active key; values sealed under an older key still decrypt while that key is
 * listed, so the keyring can be rotated without a flag day.
 */
@Configuration(proxyBeanMethods = false)
public class CryptoConfig {

    @Bean
    SeedCipher seedCipher(AuthKitProperties properties) {
        Map<String, String> keys = new java.util.TreeMap<>();
        properties.encryptionKeys().forEach((id, key) -> {
            if (key != null && !key.isBlank()) {
                keys.put(id, key);
            }
        });
        if (keys.isEmpty()) {
            throw new IllegalStateException("authkit.encryption-keys must list at least one key: "
                    + "key id -> base64 of 32 random bytes (e.g. `openssl rand -base64 32`).");
        }
        SeedCipher.Builder builder = SeedCipher.builder();
        keys.forEach(builder::add);
        String active = properties.activeEncryptionKey();
        if (active == null || active.isBlank()) {
            if (keys.size() != 1) {
                throw new IllegalStateException("authkit.active-encryption-key must name one of the "
                        + keys.size() + " keyring entries.");
            }
            active = keys.keySet().iterator().next();
        }
        return builder.active(active).build();
    }
}
