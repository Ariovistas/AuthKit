package io.ariovistas.authkit.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Turns bearer secrets (codes, access and refresh tokens, invitation links) into keyed digests,
 * so the database never holds a value that could be replayed.
 *
 * <p>Uses the JDK's HMAC-SHA256. No custom cryptography: the key is a server secret of at least
 * 32 bytes, and a digest is {@code "d1:" + base64url(HMAC(key, value))}. The {@code d1} prefix
 * versions the scheme and lets code tell digests from raw values.
 */
public final class TokenDigester {

    public static final String PREFIX = "d1:";
    private static final String ALGORITHM = "HmacSHA256";

    private final SecretKeySpec key;

    public TokenDigester(byte[] keyBytes) {
        if (keyBytes == null || keyBytes.length < 32) {
            throw new IllegalArgumentException("The token digest key must be at least 32 bytes.");
        }
        this.key = new SecretKeySpec(keyBytes.clone(), ALGORITHM);
    }

    /** Builds a digester from a base64 (standard or url-safe) encoded key. */
    public static TokenDigester fromBase64(String encodedKey) {
        if (encodedKey == null || encodedKey.isBlank()) {
            throw new IllegalArgumentException("The token digest key is not set (authkit.token-digest-key).");
        }
        String normalized = encodedKey.strip().replace('-', '+').replace('_', '/');
        return new TokenDigester(Base64.getDecoder().decode(normalized));
    }

    public String digest(String value) {
        if (value == null || value.isEmpty()) {
            throw new IllegalArgumentException("Cannot digest an empty value.");
        }
        try {
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(key);
            byte[] out = mac.doFinal(value.getBytes(StandardCharsets.UTF_8));
            return PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(out);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 is not available", e);
        }
    }

    public static boolean isDigest(String value) {
        return value != null && value.startsWith(PREFIX);
    }

    /** Constant-time comparison of a raw value against a stored digest. */
    public boolean matches(String rawValue, String storedDigest) {
        if (rawValue == null || storedDigest == null) {
            return false;
        }
        return MessageDigest.isEqual(digest(rawValue).getBytes(StandardCharsets.US_ASCII),
                storedDigest.getBytes(StandardCharsets.US_ASCII));
    }
}
