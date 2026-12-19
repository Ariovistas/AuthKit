package io.ariovistas.authkit.core;

import java.security.SecureRandom;
import java.util.Base64;

/** Random, URL-safe secrets (invitation links and similar), 256 bits by default. */
public final class SecureTokens {

    private static final SecureRandom RANDOM = new SecureRandom();

    private SecureTokens() {
    }

    public static String generate() {
        return generate(32);
    }

    public static String generate(int bytes) {
        byte[] buffer = new byte[bytes];
        RANDOM.nextBytes(buffer);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(buffer);
    }
}
