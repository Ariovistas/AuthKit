package io.ariovistas.authkit.issuer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.ariovistas.authkit.walkthrough.AuthKitClient;
import io.ariovistas.authkit.walkthrough.Browser;
import io.ariovistas.authkit.walkthrough.DemoAccounts;
import io.ariovistas.authkit.walkthrough.Person;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/** Authenticator codes at sign-in, recovery codes and the restricted session (plan C006 to C008). */
class SecondFactorTest extends IssuerTestBase {

    @Test
    void enrollingShowsTenRecoveryCodesAndTheNextSignInNeedsACode() {
        Enrolled enrolled = enroll(invite("otp", "USER"));
        assertThat(enrolled.recoveryCodes()).hasSize(10).doesNotHaveDuplicates();

        Browser browser = new Browser();
        assertThat(passwordOnly(browser, enrolled.person())).endsWith("/login/verify");
        assertThat(browser.get(ISSUER + "/account").statusCode()).as("not signed in yet").isEqualTo(302);

        AuthKitClient.TokenResponse tokens = signIn(rp, enrolled.person());
        JsonNode id = AuthKitClient.jwtPayload(tokens.idToken());
        assertThat(id.path("amr").toString()).isEqualTo("[\"pwd\",\"otp\"]");
        assertThat(id.path("auth_time").asLong()).isPositive();
    }

    @Test
    void aPasswordAloneNeverOpensTheConsole() {
        Browser browser = new Browser();
        assertThat(passwordOnly(browser, DemoAccounts.GRACE)).endsWith("/login/verify");
        assertThat(browser.get(ISSUER + "/admin").statusCode()).isEqualTo(302);
        assertThat(browser.get(ISSUER + "/admin").headers().firstValue("Location").orElse("")).endsWith("/login");
    }

    @Test
    void aWrongCodeIsRefusedAndRecorded() {
        Enrolled enrolled = enroll(invite("wrongcode", "USER"));
        Browser browser = new Browser();
        passwordOnly(browser, enrolled.person());
        HttpResponse<String> response = postCode(browser, "/login/verify", wrongCode(enrolled.person()));
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).contains("That code did not work");
        assertThat(auditEvents("login.second_factor_failed").toString()).contains(enrolled.person().login());
    }

    @Test
    void aCodeWorksOnlyOnce() {
        Enrolled enrolled = enroll(invite("onceonly", "USER"));
        Browser first = new Browser();
        passwordOnly(first, enrolled.person());
        String code = enrolled.person().codeAt(Instant.now().plusSeconds(30));
        assertThat(postCode(first, "/login/verify", code).statusCode()).isEqualTo(302);

        Browser second = new Browser();
        passwordOnly(second, enrolled.person());
        assertThat(postCode(second, "/login/verify", code).body()).contains("did not work");
    }

    @Test
    void tooManyWrongCodesAreStoppedEvenIfTheNextOneIsRight() {
        Enrolled enrolled = enroll(invite("guessing", "USER"));
        Browser browser = new Browser();
        passwordOnly(browser, enrolled.person());
        for (int i = 0; i < 5; i++) {
            postCode(browser, "/login/verify", wrongCode(enrolled.person()));
        }
        HttpResponse<String> right = postCode(browser, "/login/verify", enrolled.person().codeAt(Instant.now()));
        assertThat(right.statusCode()).isEqualTo(200);
        assertThat(right.body()).contains("Too many attempts");
    }

    @Test
    void aRecoveryCodeOnlyLetsYouSetUpANewAuthenticator() {
        Enrolled enrolled = enroll(invite("lostphone", "USER"));
        Browser browser = new Browser();
        passwordOnly(browser, enrolled.person());
        HttpResponse<String> used = postCode(browser, "/login/recovery", enrolled.recoveryCodes().get(3).toUpperCase());
        assertThat(used.headers().firstValue("Location").orElse("")).endsWith("/account/security/setup?recovery");
        assertThat(browser.get(ISSUER + "/account").statusCode()).isEqualTo(403);
        assertThatThrownBy(() -> rp.authorize(browser, enrolled.person(), SCOPE))
                .as("a restricted session cannot be used to sign in to apps")
                .isInstanceOf(IllegalStateException.class);
        assertThat(browser.get(ISSUER + "/account/security/setup?recovery").body()).contains("recovery code");
        assertThat(auditEvents("mfa.recovery_code_used").toString()).contains(enrolled.person().login());
    }

    @Test
    void newRecoveryCodesReplaceTheOldOnes() {
        Enrolled enrolled = enroll(invite("newcodes", "USER"));
        String security = enrolled.session().get(ISSUER + "/account/security").body();
        String page = enrolled.session().postForm(ISSUER + "/account/security/recovery-codes",
                Map.of("_csrf", Browser.csrfToken(security))).body();
        assertThat(recoveryCodes(page)).hasSize(10).doesNotContainAnyElementsOf(enrolled.recoveryCodes());

        Browser browser = new Browser();
        passwordOnly(browser, enrolled.person());
        assertThat(postCode(browser, "/login/recovery", enrolled.recoveryCodes().get(0)).body())
                .contains("did not work");
    }

    @Test
    void peopleCanRemoveTheirAuthenticatorButAdministratorsCannot() {
        Enrolled enrolled = enroll(invite("removes", "USER"));
        String security = enrolled.session().get(ISSUER + "/account/security").body();
        enrolled.session().postForm(ISSUER + "/account/security/remove", Map.of("_csrf", Browser.csrfToken(security)));
        assertThat(signIn(rp, Person.of(enrolled.person().login(), enrolled.person().password())).ok())
                .as("password-only sign-in works again").isTrue();

        Browser ada = console(DemoAccounts.ADA);
        String adaSecurity = ada.get(ISSUER + "/account/security").body();
        HttpResponse<String> refused = ada.postForm(ISSUER + "/account/security/remove",
                Map.of("_csrf", Browser.csrfToken(adaSecurity)));
        assertThat(refused.statusCode()).isEqualTo(302);
        assertThat(ada.get(ISSUER + "/account/security").body()).contains("must keep an authenticator app");
    }

    @Test
    void theCodePageWithoutAPasswordStepSendsYouBackToSignIn() {
        Browser browser = new Browser();
        HttpResponse<String> page = browser.get(ISSUER + "/login/verify");
        assertThat(page.headers().firstValue("Location").orElse("")).endsWith("/login?expired");
    }

    @Test
    void anAuditorWithoutAnAuthenticatorIsSentToSetOneUp() {
        Person auditor = invite("newauditor", "AUDITOR");
        Browser browser = new Browser();
        assertThat(passwordOnly(browser, auditor)).endsWith("/account/security/setup?required");
        assertThat(browser.get(ISSUER + "/admin/audit").statusCode()).isEqualTo(403);
    }

    private static String wrongCode(Person person) {
        String right = person.codeAt(Instant.now());
        String wrong = right.equals("000000") ? "111111" : "000000";
        String next = person.codeAt(Instant.now().plusSeconds(30));
        String previous = person.codeAt(Instant.now().minusSeconds(30));
        return wrong.equals(next) || wrong.equals(previous) ? "222222" : wrong;
    }
}
