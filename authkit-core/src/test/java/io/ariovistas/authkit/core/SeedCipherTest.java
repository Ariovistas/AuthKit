package io.ariovistas.authkit.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;

/** Plan T06.3 / C018: seeds at rest are ciphertext only, bound to their row, and keys can rotate. */
class SeedCipherTest {

    // Synthetic test keys (32 bytes each), never used outside tests.
    static final String KEY_A = Base64.getEncoder().encodeToString("test-only-key-a-0123456789abcdef".getBytes(StandardCharsets.US_ASCII));
    static final String KEY_B = Base64.getEncoder().encodeToString("test-only-key-b-0123456789abcdef".getBytes(StandardCharsets.US_ASCII));

    final SeedCipher cipher = SeedCipher.single("k1", KEY_A);
    final byte[] seed = "a totp seed of 20 by".getBytes(StandardCharsets.US_ASCII);

    @Test
    void roundTripsAndNeverContainsThePlaintext() {
        String sealed = cipher.encrypt(seed, "account-1");
        assertThat(sealed).startsWith("e1:k1:").doesNotContain("totp").doesNotContain(Base32.encode(seed));
        assertThat(cipher.decrypt(sealed, "account-1")).isEqualTo(seed);
    }

    @Test
    void everyEncryptionUsesAFreshNonce() {
        assertThat(cipher.encrypt(seed, "account-1")).isNotEqualTo(cipher.encrypt(seed, "account-1"));
    }

    @Test
    void aCiphertextMovedToAnotherAccountDoesNotDecrypt() {
        String sealed = cipher.encrypt(seed, "account-1");
        assertThatThrownBy(() -> cipher.decrypt(sealed, "account-2")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void tamperingIsDetected() {
        String sealed = cipher.encrypt(seed, "account-1");
        char last = sealed.charAt(sealed.length() - 5);
        String tampered = sealed.substring(0, sealed.length() - 5) + (last == 'A' ? 'B' : 'A') + sealed.substring(sealed.length() - 4);
        assertThatThrownBy(() -> cipher.decrypt(tampered, "account-1")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void theKeyIdCannotBeSwappedOnAValue() {
        SeedCipher both = SeedCipher.builder().add("k1", KEY_A).add("k2", KEY_A).active("k1").build();
        String sealed = both.encrypt(seed, "account-1");
        String relabeled = sealed.replace("e1:k1:", "e1:k2:");
        assertThatThrownBy(() -> both.decrypt(relabeled, "account-1")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rotationReadsOldValuesAndWritesWithTheNewKey() {
        String old = cipher.encrypt(seed, "account-1");
        SeedCipher rotated = SeedCipher.builder().add("k1", KEY_A).add("k2", KEY_B).active("k2").build();
        assertThat(rotated.decrypt(old, "account-1")).isEqualTo(seed);
        assertThat(rotated.needsReencryption(old)).isTrue();
        String fresh = rotated.encrypt(seed, "account-1");
        assertThat(SeedCipher.keyIdOf(fresh)).isEqualTo("k2");
        assertThat(rotated.needsReencryption(fresh)).isFalse();
        assertThatThrownBy(() -> cipher.decrypt(fresh, "account-1"))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("k2");
    }

    @Test
    void rejectsBadKeysAndBadValues() {
        assertThatThrownBy(() -> SeedCipher.single("k1", Base64.getEncoder().encodeToString(new byte[16])))
                .hasMessageContaining("32 bytes");
        assertThatThrownBy(() -> SeedCipher.single("K 1", KEY_A)).hasMessageContaining("Key ids");
        assertThatThrownBy(() -> SeedCipher.single("k1", "")).hasMessageContaining("not set");
        assertThatThrownBy(() -> SeedCipher.builder().add("k1", KEY_A).active("k9").build())
                .hasMessageContaining("not loaded");
        assertThatThrownBy(() -> cipher.decrypt("plain", "a")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> cipher.decrypt("e1:k1:abc", "a")).isInstanceOf(IllegalArgumentException.class);
    }
}
