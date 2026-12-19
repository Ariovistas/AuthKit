package io.ariovistas.authkit.issuer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.ariovistas.authkit.walkthrough.AuthKitClient;
import io.ariovistas.authkit.walkthrough.Browser;
import io.ariovistas.authkit.walkthrough.DemoAccounts;
import io.ariovistas.authkit.walkthrough.Person;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The account pages: password changes, apps with access, and the browser-facing protections. */
class AccountSecurityTest extends IssuerTestBase {

    @Test
    void changingThePasswordEndsEveryOtherSessionAndEveryAppGrant() {
        Person person = invite("changer", "USER");
        Browser here = AuthKitClient.session(ISSUER, person);
        Browser elsewhere = AuthKitClient.session(ISSUER, person);
        AuthKitClient.TokenResponse app = signIn(rp, person);

        String newPassword = "a brand new passphrase for the winter";
        String page = changePassword(here, person.password(), newPassword, newPassword);
        assertThat(page).contains("Password changed");

        assertThat(here.get(ISSUER + "/account").statusCode()).as("this session carries on").isEqualTo(200);
        assertThat(elsewhere.get(ISSUER + "/account").statusCode()).as("other sessions end").isEqualTo(302);
        assertThat(rp.refresh(new Browser(), app.refreshToken()).ok()).as("app grants end").isFalse();
        assertThat(active(app.accessToken())).isFalse();
        assertThatThrownBy(() -> signIn(rp, person)).isInstanceOf(AuthKitClient.SignInFailedException.class);
        assertThat(signIn(rp, Person.of(person.login(), newPassword)).ok()).isTrue();
    }

    @Test
    void aPasswordChangeNeedsTheCurrentPasswordAndAStrongNewOne() {
        Person person = invite("careful", "USER");
        Browser browser = AuthKitClient.session(ISSUER, person);
        assertThat(changePassword(browser, "not my password at all", "another long passphrase here",
                "another long passphrase here")).contains("notice error");
        assertThat(changePassword(browser, person.password(), "short", "short")).contains("at least 15");
        assertThat(changePassword(browser, person.password(), "mismatched passphrase one",
                "mismatched passphrase two")).contains("notice error");
        assertThat(signIn(rp, person).ok()).as("the old password still works").isTrue();
    }

    @Test
    void theAccountPageListsAppsAndForgettingOneEndsItsAccess() {
        Person person = invite("forgetful", "USER");
        Browser browser = new Browser();
        AuthKitClient.AuthorizationResult auth = partner.authorize(browser, person, SCOPE);
        AuthKitClient.TokenResponse tokens = partner.exchangeCode(new Browser(), auth.code(), auth.codeVerifier());
        String account = browser.get(ISSUER + "/account").body();
        assertThat(account).contains("Partner Dashboard");
        browser.postForm(ISSUER + "/account/apps/partner-dashboard/forget", Map.of("_csrf", Browser.csrfToken(account)));
        assertThat(partner.refresh(new Browser(), tokens.refreshToken()).ok()).isFalse();
        assertThat(partner.wouldAskForConsent(browser, SCOPE)).isTrue();
        assertThat(auditEvents("consent.").toString()).contains(person.login());
    }

    @Test
    void cancellingConsentGivesTheAppNothing() {
        Person person = invite("declines", "USER");
        assertThatThrownBy(() -> partner.authorize(new Browser(), person, SCOPE, false))
                .isInstanceOf(AuthKitClient.AuthorizationDeniedException.class)
                .hasMessageContaining("access_denied");
    }

    @Test
    void theConsentPageExplainsEachPermission() {
        Person person = invite("reader", "USER");
        Browser browser = AuthKitClient.session(ISSUER, person);
        assertThat(partner.wouldAskForConsent(browser, SCOPE)).isTrue();
        String consent = browser.get(ISSUER + "/oauth2/consent?client_id=partner-dashboard&scope="
                + AuthKitClient.urlEncode(SCOPE) + "&state=abc").body();
        assertThat(consent).contains("Partner Dashboard").contains("Read your notes in the Notes API")
                .contains("See your name and login name");
    }

    @Test
    void pagesCarryProtectiveHeadersAndARequestId() throws Exception {
        HttpResponse<String> login = plain(ISSUER + "/login", null);
        assertThat(login.headers().firstValue("Content-Security-Policy").orElse(""))
                .contains("default-src 'self'").contains("frame-ancestors 'none'");
        assertThat(login.headers().firstValue("X-Frame-Options").orElse("")).isEqualTo("DENY");
        assertThat(login.headers().firstValue("X-Content-Type-Options").orElse("")).isEqualTo("nosniff");
        assertThat(login.headers().firstValue("X-Request-Id")).isPresent();
        assertThat(login.headers().firstValue("Set-Cookie").orElse("")).contains("HttpOnly").contains("SameSite=Lax");

        HttpResponse<String> echoed = plain(ISSUER + "/login", "test-request-0001");
        assertThat(echoed.headers().firstValue("X-Request-Id")).contains("test-request-0001");
        HttpResponse<String> unsafe = plain(ISSUER + "/login", "bad id with spaces");
        assertThat(unsafe.headers().firstValue("X-Request-Id").orElse("")).isNotEqualTo("bad id with spaces");
    }

    @Test
    void formsWithoutACsrfTokenAreRefused() {
        Browser bob = AuthKitClient.session(ISSUER, DemoAccounts.BOB);
        HttpResponse<String> response = bob.postForm(ISSUER + "/account/security/password",
                Map.of("current", "x", "password", "y", "confirmation", "y"));
        assertThat(response.statusCode()).isEqualTo(403);
    }

    private static String changePassword(Browser browser, String current, String password, String confirmation) {
        String security = browser.get(ISSUER + "/account/security").body();
        browser.postForm(ISSUER + "/account/security/password", Map.of("current", current, "password", password,
                "confirmation", confirmation, "_csrf", Browser.csrfToken(security)));
        return browser.get(ISSUER + "/account/security").body();
    }

    private static HttpResponse<String> plain(String url, String requestId) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url)).GET();
        if (requestId != null) {
            request.header("X-Request-Id", requestId);
        }
        return HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY).build()
                .send(request.build(), HttpResponse.BodyHandlers.ofString());
    }
}
