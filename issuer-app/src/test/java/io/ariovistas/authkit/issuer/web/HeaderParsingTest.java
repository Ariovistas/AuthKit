package io.ariovistas.authkit.issuer.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

/** Small parsing helpers used by the filters and pages. */
class HeaderParsingTest {

    private static String basic(String user, String pass) {
        return "Basic " + Base64.getEncoder().encodeToString((user + ":" + pass).getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void theClientIdIsReadFromBasicAuthentication() {
        assertThat(TokenThrottleFilter.basicClientId(basic("demo-rp", "secret"))).isEqualTo("demo-rp");
        assertThat(TokenThrottleFilter.basicClientId(basic("app%20one", "s"))).isEqualTo("app one");
        assertThat(TokenThrottleFilter.basicClientId("basic " + Base64.getEncoder()
                .encodeToString("lower:case".getBytes(StandardCharsets.UTF_8)))).isEqualTo("lower");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"Bearer abc", "Basic !!!not-base64!!!", "Digest x"})
    void otherAuthorizationHeadersAreIgnored(String header) {
        assertThat(TokenThrottleFilter.basicClientId(header)).isNull();
    }

    @Test
    void absurdlyLongClientIdsAreIgnored() {
        assertThat(TokenThrottleFilter.basicClientId(basic("x".repeat(101), "s"))).isNull();
        assertThat(TokenThrottleFilter.basicClientId(basic("", "s"))).isNull();
    }

    @Test
    void authenticatorKeysAreShownInGroupsOfFour() {
        assertThat(SecurityController.group("ABCDEFGHIJKLMNOP")).isEqualTo("ABCD EFGH IJKL MNOP");
        assertThat(SecurityController.group("ABCDEF")).isEqualTo("ABCD EF");
        assertThat(SecurityController.group("ABCD")).isEqualTo("ABCD");
    }
}
