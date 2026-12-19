package io.ariovistas.authkit.core;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Plan T09.1: only exact, safe callback URIs can be registered. */
class RedirectUrisTest {

    @ParameterizedTest
    @ValueSource(strings = {
            "https://app.example.test/callback",
            "https://app.example.test:8443/oauth/callback?tenant=7",
            "http://127.0.0.1:8081/login/oauth2/code/authkit",
            "http://localhost:3000/cb",
            "http://[::1]:8080/cb"})
    void accepted(String uri) {
        assertThat(RedirectUris.problem(uri)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "",
            "   ",
            "https://*.example.test/callback",
            "https://app.example.test/callback#frag",
            "https://user:pass@app.example.test/callback",
            "http://app.example.test/callback",
            "myapp://callback",
            "javascript:alert(1)",
            "/relative/callback",
            "https://app.example.test/call back",
            " https://app.example.test/callback",
            "https://app.example.test/caf\u00e9"})
    void rejected(String uri) {
        assertThat(RedirectUris.problem(uri)).isPresent();
    }

    @ParameterizedTest
    @ValueSource(strings = {"localhost", "127.0.0.1", "::1", "[::1]", "LOCALHOST"})
    void loopbackHosts(String host) {
        assertThat(RedirectUris.isLoopback(host)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"localhost.example.test", "127.0.0.2", "10.0.0.1", "example.test"})
    void notLoopback(String host) {
        assertThat(RedirectUris.isLoopback(host)).isFalse();
    }

    @org.junit.jupiter.api.Test
    void overlongUrisAreRejected() {
        assertThat(RedirectUris.problem("https://app.example.test/" + "a".repeat(600))).isPresent();
        assertThat(RedirectUris.problem(null)).isPresent();
    }
}
