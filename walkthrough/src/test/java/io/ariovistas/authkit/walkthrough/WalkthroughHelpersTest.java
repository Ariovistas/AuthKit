package io.ariovistas.authkit.walkthrough;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** The small pieces the walkthrough is built from, checked without a running issuer. */
class WalkthroughHelpersTest {

    @Test
    void pkceChallengeIsTheUnpaddedBase64UrlSha256OfTheVerifier() {
        // Known answer computed independently (Python hashlib + base64.urlsafe_b64encode, padding stripped).
        assertThat(AuthKitClient.s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW-gFWFOEjXk"))
                .isEqualTo("90EpwHQr_xi9uDtjYyz5mq9Z4RekugHRqg5ijpXC3FQ")
                .hasSize(43).doesNotContain("=");
    }

    @Test
    void randomTokensAreUrlSafeAndDoNotRepeat() {
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < 200; i++) {
            String token = AuthKitClient.randomToken();
            assertThat(token).hasSize(43).matches("[A-Za-z0-9_-]+");
            assertThat(seen.add(token)).isTrue();
        }
    }

    @Test
    void csrfTokenIsReadFromTheForm() {
        String html = "<form><input type=\"hidden\" name=\"_csrf\" value=\"abc&#45;123\"/></form>";
        assertThat(Browser.csrfToken(html)).isEqualTo("abc-123");
    }

    @Test
    void aPageWithoutACsrfTokenIsReported() {
        assertThatThrownBy(() -> Browser.csrfToken("<p>no form here</p>"))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void formsAreUrlEncodedInOrder() {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("username", "alice");
        form.put("password", "tangerine kite & co");
        assertThat(Browser.encode(form)).isEqualTo("username=alice&password=tangerine+kite+%26+co");
    }

    @Test
    void queryParametersAreDecoded() {
        Map<String, String> params = Browser.queryParams(
                "http://127.0.0.1:8081/callback?code=a%2Bb&state=s-1&flag&error_description=Access+denied");
        assertThat(params).containsEntry("code", "a+b").containsEntry("state", "s-1")
                .containsEntry("flag", "").containsEntry("error_description", "Access denied");
        assertThat(Browser.queryParams("http://127.0.0.1/")).isEmpty();
    }

    @Test
    void jwtPartsAreDecodedForDisplay() {
        String header = b64("{\"alg\":\"RS256\",\"kid\":\"ak-test\"}");
        String payload = b64("{\"sub\":\"alice\",\"amr\":[\"pwd\",\"otp\"]}");
        String jwt = header + "." + payload + ".signature";
        assertThat(AuthKitClient.jwtHeader(jwt).path("kid").asString()).isEqualTo("ak-test");
        assertThat(AuthKitClient.jwtPayload(jwt).path("amr").size()).isEqualTo(2);
    }

    @Test
    void jsonParsingNeverThrows() {
        assertThat(AuthKitClient.json("").isEmpty()).isTrue();
        assertThat(AuthKitClient.json(null).isEmpty()).isTrue();
        assertThat(AuthKitClient.json("<html>oops</html>").path("raw").asString()).contains("oops");
        assertThat(AuthKitClient.json("{\"active\":true}").path("active").asBoolean()).isTrue();
    }

    @Test
    void personCodesMatchTheRfc6238Example() {
        // RFC 6238 SHA-1 secret "12345678901234567890"; at T=59s the 8-digit code is 94287082.
        Person p = new Person("rfc", "unused", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assertThat(p.codeAt(Instant.ofEpochSecond(59))).isEqualTo("287082");
        assertThat(p.codeAt(Instant.ofEpochSecond(1111111109))).isEqualTo("081804");
    }

    @Test
    void aPersonWithoutAnAuthenticatorHasNoCodes() {
        assertThatThrownBy(() -> Person.of("alice", "pw").codeAt(Instant.now()))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("alice");
    }

    @Test
    void demoSeedsAreValidAndGiveSixDigitCodes() {
        for (Person p : new Person[] {DemoAccounts.ADA, DemoAccounts.GRACE, DemoAccounts.MAX}) {
            assertThat(p.totpSeed()).matches("[A-Z2-7]+");
            assertThat(p.codeAt(Instant.parse("2026-01-01T00:00:00Z"))).matches("\\d{6}");
        }
        assertThat(DemoAccounts.ALICE.totpSeed()).isNull();
    }

    @Test
    void demoSecretsAreObviouslyFake() {
        for (String secret : new String[] {DemoAccounts.RP_SECRET, DemoAccounts.PARTNER_SECRET, DemoAccounts.API_SECRET}) {
            assertThat(secret).contains("change-me");
        }
    }

    private static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void demoCodesExistForTheThreeAuthenticatorAccounts() {
        assertThat(DemoCode.PEOPLE).containsOnlyKeys("ada", "grace", "max");
        assertThat(DemoCode.PEOPLE.get("ada")).isEqualTo(DemoAccounts.ADA);
    }
}
