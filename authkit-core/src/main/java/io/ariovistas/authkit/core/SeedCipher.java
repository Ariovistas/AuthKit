package io.ariovistas.authkit.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Authenticated encryption for secrets AuthKit must be able to read back (TOTP seeds, signing
 * private keys). AES-256-GCM from the JDK with a fresh 96-bit nonce per value and the owner's id
 * as associated data, so a ciphertext copied onto another row does not decrypt.
 *
 * <p>Format: {@code e1:<keyId>:<base64url nonce>:<base64url ciphertext+tag>}. Several keys can be
 * loaded for reading; new values always use the active one (plan C018 key rotation).
 */
public final class SeedCipher {

    public static final String PREFIX = "e1:";
    private static final Pattern KEY_ID = Pattern.compile("[a-z0-9-]{1,32}");
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final String activeKeyId;
    private final Map<String, SecretKey> keys;

    private SeedCipher(String activeKeyId, Map<String, SecretKey> keys) {
        this.activeKeyId = activeKeyId;
        this.keys = keys;
    }

    /** One key. {@code base64Key} must decode to exactly 32 bytes. */
    public static SeedCipher single(String keyId, String base64Key) {
        return builder().add(keyId, base64Key).active(keyId).build();
    }

    public static Builder builder() {
        return new Builder();
    }

    public String activeKeyId() {
        return activeKeyId;
    }

    public String encrypt(byte[] plaintext, String associatedData) {
        byte[] nonce = new byte[NONCE_BYTES];
        RANDOM.nextBytes(nonce);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, keys.get(activeKeyId), new GCMParameterSpec(TAG_BITS, nonce));
            cipher.updateAAD(aad(activeKeyId, associatedData));
            byte[] sealed = cipher.doFinal(plaintext);
            Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
            return PREFIX + activeKeyId + ":" + b64.encodeToString(nonce) + ":" + b64.encodeToString(sealed);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-GCM encryption failed", e);
        }
    }

    public byte[] decrypt(String sealedValue, String associatedData) {
        String[] parts = sealedValue == null ? new String[0] : sealedValue.split(":");
        if (parts.length != 4 || !"e1".equals(parts[0])) {
            throw new IllegalArgumentException("Not an AuthKit ciphertext.");
        }
        SecretKey key = keys.get(parts[1]);
        if (key == null) {
            throw new IllegalArgumentException("Unknown encryption key id " + parts[1] + ".");
        }
        try {
            Base64.Decoder b64 = Base64.getUrlDecoder();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, b64.decode(parts[2])));
            cipher.updateAAD(aad(parts[1], associatedData));
            return cipher.doFinal(b64.decode(parts[3]));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalArgumentException("The value could not be decrypted (wrong key or tampered).", e);
        }
    }

    /** Key id of a stored value, e.g. to find rows that still need re-encryption after rotation. */
    public static String keyIdOf(String sealedValue) {
        String[] parts = sealedValue.split(":");
        return parts.length == 4 ? parts[1] : null;
    }

    public boolean needsReencryption(String sealedValue) {
        return !activeKeyId.equals(keyIdOf(sealedValue));
    }

    private static byte[] aad(String keyId, String associatedData) {
        return ("authkit/e1/" + keyId + "/" + (associatedData == null ? "" : associatedData))
                .getBytes(StandardCharsets.UTF_8);
    }

    public static final class Builder {
        private final Map<String, SecretKey> keys = new LinkedHashMap<>();
        private String active;

        public Builder add(String keyId, String base64Key) {
            if (keyId == null || !KEY_ID.matcher(keyId).matches()) {
                throw new IllegalArgumentException("Key ids are 1-32 characters of a-z, 0-9 and dash.");
            }
            if (base64Key == null || base64Key.isBlank()) {
                throw new IllegalArgumentException("Encryption key " + keyId + " is not set.");
            }
            byte[] raw = Base64.getDecoder().decode(base64Key.strip().replace('-', '+').replace('_', '/'));
            if (raw.length != 32) {
                throw new IllegalArgumentException("Encryption key " + keyId + " must be 32 bytes (AES-256).");
            }
            keys.put(keyId, new SecretKeySpec(raw, "AES"));
            return this;
        }

        public Builder active(String keyId) {
            this.active = keyId;
            return this;
        }

        public SeedCipher build() {
            if (keys.isEmpty()) {
                throw new IllegalArgumentException("At least one encryption key is required.");
            }
            String chosen = active == null ? keys.keySet().iterator().next() : active;
            if (!keys.containsKey(chosen)) {
                throw new IllegalArgumentException("Active key " + chosen + " is not loaded.");
            }
            return new SeedCipher(chosen, Map.copyOf(keys));
        }
    }
}
