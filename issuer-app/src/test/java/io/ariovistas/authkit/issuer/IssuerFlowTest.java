package io.ariovistas.authkit.issuer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.ariovistas.authkit.walkthrough.AuthKitClient;
import io.ariovistas.authkit.walkthrough.AuthKitClient.TokenResponse;
import io.ariovistas.authkit.walkthrough.Browser;
import io.ariovistas.authkit.walkthrough.DemoAccounts;
import io.ariovistas.authkit.walkthrough.Walkthrough;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * The original first-slice journeys: code + PKCE, redirect checks, refresh races, invitations and
 * the account page, plus the whole scripted walkthrough.
 */
class IssuerFlowTest extends IssuerTestBase {

    @Test
    void theWholeWalkthroughPasses() {
        Walkthrough walkthrough = new Walkthrough(ISSUER, null);
        assertThat(walkthrough.run()).as("failed walkthrough checks: %s", walkthrough.failures()).isZero();
        assertThat(walkthrough.checks()).isGreaterThanOrEqualTo(60);
    }

    @Test
    void aWrongPkceVerifierIsRejected() {
        AuthKitClient.AuthorizationResult auth = rp.authorize(new Browser(), "bob", "copper meadow walks at noon", SCOPE);
        TokenResponse response = rp.exchangeCode(new Browser(), auth.code(), "not-the-verifier-" + auth.codeVerifier());
        assertThat(response.ok()).isFalse();
        assertThat(response.error()).isEqualTo("invalid_grant");
    }

    @Test
    void anUnregisteredRedirectUriNeverReceivesACode() {
        AuthKitClient attacker = new AuthKitClient(ISSUER, "demo-rp", "unused-secret-value-000000",
                "http://127.0.0.1:8081/somewhere-else");
        assertThatThrownBy(() -> attacker.authorize(new Browser(), "bob", "copper meadow walks at noon", SCOPE))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void aWrongPasswordDoesNotSignIn() {
        assertThatThrownBy(() -> rp.authorize(new Browser(), "bob", "not bob's password at all", SCOPE))
                .isInstanceOf(AuthKitClient.SignInFailedException.class);
    }

    /** Plan test T13.1 in miniature: parallel use of one refresh token wins at most once. */
    @Test
    void parallelRefreshesSucceedAtMostOnceAndThenTheFamilyIsRevoked() throws Exception {
        AuthKitClient.AuthorizationResult auth = rp.authorize(new Browser(), "bob", "copper meadow walks at noon", SCOPE);
        TokenResponse tokens = rp.exchangeCode(new Browser(), auth.code(), auth.codeVerifier());
        String refresh = tokens.refreshToken();

        int parallel = 20;
        ExecutorService pool = Executors.newFixedThreadPool(parallel);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<TokenResponse>> results = new ArrayList<>();
        for (int i = 0; i < parallel; i++) {
            results.add(pool.submit(() -> {
                start.await();
                return rp.refresh(new Browser(), refresh);
            }));
        }
        start.countDown();
        List<TokenResponse> successes = new ArrayList<>();
        for (Future<TokenResponse> result : results) {
            TokenResponse response = result.get();
            if (response.ok()) {
                successes.add(response);
            } else {
                assertThat(response.status()).isEqualTo(400);
            }
        }
        pool.shutdown();

        assertThat(successes).hasSizeLessThanOrEqualTo(1);
        for (TokenResponse winner : successes) {
            assertThat(rp.refresh(new Browser(), winner.refreshToken()).ok())
                    .as("the family is revoked after the replays").isFalse();
            assertThat(rp.introspect(new Browser(), winner.accessToken(), API_ID, API_SECRET)
                    .path("active").asBoolean(true)).isFalse();
        }
    }

    @Test
    void anAdminInvitationLetsANewPersonSetAPasswordAndSignIn() {
        Browser ada = console(DemoAccounts.ADA);
        String login = uniqueLogin("carol");
        String adminPage = AuthKitClient.adminForm(ada, ISSUER, "/admin/invitations",
                Map.of("login", login, "displayName", "Carol Example", "role", "USER"));
        Matcher link = Pattern.compile("(" + Pattern.quote(ISSUER) + "/invite\\?token=[A-Za-z0-9_-]+)")
                .matcher(adminPage);
        assertThat(link.find()).as("invitation link shown to the admin").isTrue();
        assertThat(ada.get(ISSUER + "/admin/accounts").body()).as("shown only once").doesNotContain(link.group(1));

        Browser carol = new Browser();
        HttpResponse<String> invitePage = carol.get(link.group(1));
        String token = link.group(1).substring(link.group(1).indexOf("token=") + 6);
        String inviteCsrf = Browser.csrfToken(invitePage.body());

        HttpResponse<String> weak = carol.postForm(ISSUER + "/invite", Map.of("token", token,
                "password", "password123", "confirmation", "password123", "_csrf", inviteCsrf));
        assertThat(weak.body()).contains("at least 15");

        String good = "violet canyon hums softly";
        HttpResponse<String> accepted = carol.postForm(ISSUER + "/invite", Map.of("token", token,
                "password", good, "confirmation", good, "_csrf", Browser.csrfToken(weak.body())));
        assertThat(accepted.body()).contains("Your account is ready");

        HttpResponse<String> reused = new Browser().get(ISSUER + "/invite?token=" + token);
        assertThat(reused.body()).contains("not valid");

        AuthKitClient.AuthorizationResult auth = rp.authorize(new Browser(), login, good, SCOPE);
        assertThat(rp.exchangeCode(new Browser(), auth.code(), auth.codeVerifier()).ok()).isTrue();
    }

    @Test
    void anAdministratorCannotDisableThemselves() {
        Browser ada = console(DemoAccounts.ADA);
        String page = AuthKitClient.adminForm(ada, ISSUER, "/admin/accounts/ada/disable", Map.of());
        assertThat(page).contains("You cannot disable your own account.");
        assertThat(ada.get(ISSUER + "/admin").statusCode()).as("ada is still signed in").isEqualTo(200);
    }

    @Test
    void peopleCanRemoveAnAppsAccessFromTheirAccountPage() {
        Browser bobBrowser = new Browser();
        AuthKitClient.AuthorizationResult auth = rp.authorize(bobBrowser, "bob", "copper meadow walks at noon", SCOPE);
        TokenResponse tokens = rp.exchangeCode(new Browser(), auth.code(), auth.codeVerifier());
        String accountPage = bobBrowser.get(ISSUER + "/account").body();
        Matcher form = Pattern.compile("action=\"(/account/grants/[^\"]+/revoke)\"").matcher(accountPage);
        assertThat(form.find()).as("a Remove access button").isTrue();
        bobBrowser.postForm(ISSUER + form.group(1), Map.of("_csrf", Browser.csrfToken(accountPage)));
        assertThat(rp.introspect(new Browser(), tokens.accessToken(), API_ID, API_SECRET)
                .path("active").asBoolean(true)).isFalse();
        assertThat(rp.refresh(new Browser(), tokens.refreshToken()).ok()).isFalse();
    }

    @Test
    void normalAccountsCannotOpenTheAdminConsole() {
        Browser bob = AuthKitClient.session(ISSUER, DemoAccounts.BOB);
        assertThat(bob.get(ISSUER + "/admin").statusCode()).isEqualTo(403);
        assertThat(bob.get(ISSUER + "/admin/audit").statusCode()).isEqualTo(403);
    }
}
