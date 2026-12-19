package io.ariovistas.authkit.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Base64;
import org.junit.jupiter.api.Test;

class TokenDigesterTest {

    private static final byte[] KEY = "0123456789abcdef0123456789abcdef".getBytes();

    @Test
    void sameValueSameDigestAndPrefixed() {
        TokenDigester digester = new TokenDigester(KEY);
        String digest = digester.digest("secret-token");
        assertThat(digest).startsWith("d1:").isEqualTo(digester.digest("secret-token"));
        assertThat(digest).doesNotContain("secret-token");
        assertThat(TokenDigester.isDigest(digest)).isTrue();
        assertThat(TokenDigester.isDigest("secret-token")).isFalse();
        assertThat(digester.matches("secret-token", digest)).isTrue();
        assertThat(digester.matches("other", digest)).isFalse();
    }

    @Test
    void differentKeysGiveDifferentDigests() {
        byte[] other = "fedcba9876543210fedcba9876543210".getBytes();
        assertThat(new TokenDigester(KEY).digest("t")).isNotEqualTo(new TokenDigester(other).digest("t"));
    }

    @Test
    void rejectsShortKeys() {
        assertThatThrownBy(() -> new TokenDigester(new byte[16])).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> TokenDigester.fromBase64(" ")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void acceptsUrlSafeBase64Keys() {
        String encoded = Base64.getUrlEncoder().encodeToString(KEY);
        assertThat(TokenDigester.fromBase64(encoded).digest("x")).isEqualTo(new TokenDigester(KEY).digest("x"));
    }
}
