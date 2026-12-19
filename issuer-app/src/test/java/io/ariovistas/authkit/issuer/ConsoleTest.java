package io.ariovistas.authkit.issuer;

import static org.assertj.core.api.Assertions.assertThat;

import io.ariovistas.authkit.walkthrough.AuthKitClient;
import io.ariovistas.authkit.walkthrough.Browser;
import io.ariovistas.authkit.walkthrough.DemoAccounts;
import io.ariovistas.authkit.walkthrough.Person;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/** The administration console: roles, the two-person rule, apps, grants, keys and the audit log. */
class ConsoleTest extends IssuerTestBase {

    private static final List<String> PAGES = List.of("/admin", "/admin/accounts", "/admin/apps", "/admin/grants",
            "/admin/keys", "/admin/approvals", "/admin/audit");

    @Test
    void anAuditorCanReadEveryPageButChangeNothing() {
        Browser max = console(DemoAccounts.MAX);
        for (String page : PAGES) {
            assertThat(max.get(ISSUER + page).statusCode()).as(page).isEqualTo(200);
        }
        assertThat(AuthKitClient.adminAction(max, ISSUER, "/admin/accounts/bob/disable")).isEqualTo(403);
        assertThat(AuthKitClient.adminAction(max, ISSUER, "/admin/keys/rotate")).isEqualTo(403);
        assertThat(AuthKitClient.adminAction(max, ISSUER, "/admin/apps/demo-rp/disable")).isEqualTo(403);
        assertThat(max.get(ISSUER + "/admin").body()).doesNotContain("Invite someone");
    }

    @Test
    void everyConsolePageRendersForAnAdministrator() {
        Browser ada = console(DemoAccounts.ADA);
        for (String page : PAGES) {
            assertThat(ada.get(ISSUER + page).statusCode()).as(page).isEqualTo(200);
        }
        assertThat(ada.get(ISSUER + "/admin").body()).contains("<svg");
    }

    @Test
    void anInvitationCannotGrantAdministratorRights() {
        Person person = invite("sneaky", "ADMIN");
        Browser browser = AuthKitClient.session(ISSUER, person);
        assertThat(browser.get(ISSUER + "/admin").statusCode()).as("invited as a normal user").isEqualTo(403);
    }

    @Test
    void nobodyApprovesTheirOwnRequestOrAChangeToTheirOwnAccount() {
        Browser ada = console(DemoAccounts.ADA);
        Browser grace = console(DemoAccounts.GRACE);
        String page = AuthKitClient.adminForm(ada, ISSUER, "/admin/approvals",
                Map.of("action", "RESET_FACTORS", "target", "grace", "reason", "Testing the rules"));
        String approve = approveLink(page, "grace");
        assertThat(AuthKitClient.adminForm(ada, ISSUER, approve, Map.of())).contains("cannot approve your own request");
        assertThat(AuthKitClient.adminForm(grace, ISSUER, approve, Map.of()))
                .contains("cannot approve a change to your own account");
        assertThat(AuthKitClient.adminForm(grace, ISSUER, approve.replace("/approve", "/reject"), Map.of()))
                .as("the person a request is about cannot decide it either way")
                .contains("cannot approve a change to your own account");
        assertThat(AuthKitClient.adminAction(console(DemoAccounts.MAX), ISSUER, approve)).isEqualTo(403);
        assertThat(grace.get(ISSUER + "/admin").statusCode()).as("grace still signed in").isEqualTo(200);
    }

    @Test
    void aRejectedRequestChangesNothing() {
        Person person = invite("hopeful", "USER");
        String page = AuthKitClient.adminForm(console(DemoAccounts.ADA), ISSUER, "/admin/approvals",
                Map.of("action", "GRANT_ADMIN", "target", person.login(), "reason", "Needs console access"));
        String reject = approveLink(page, person.login()).replace("/approve", "/reject");
        assertThat(AuthKitClient.adminForm(console(DemoAccounts.GRACE), ISSUER, reject, Map.of()))
                .contains("Request rejected");
        assertThat(AuthKitClient.session(ISSUER, person).get(ISSUER + "/admin").statusCode()).isEqualTo(403);
    }

    @Test
    void resettingFactorsSignsThePersonOutAndRemovesTheirAuthenticator() {
        Enrolled enrolled = enroll(invite("resetme", "USER"));
        String page = AuthKitClient.adminForm(console(DemoAccounts.ADA), ISSUER, "/admin/approvals",
                Map.of("action", "RESET_FACTORS", "target", enrolled.person().login(), "reason", "Lost phone"));
        assertThat(AuthKitClient.adminForm(console(DemoAccounts.GRACE), ISSUER,
                approveLink(page, enrolled.person().login()), Map.of())).contains("Approved and carried out");

        assertThat(enrolled.session().get(ISSUER + "/account").statusCode()).as("old session ended").isEqualTo(302);
        Person passwordOnly = Person.of(enrolled.person().login(), enrolled.person().password());
        assertThat(signIn(rp, passwordOnly).ok()).as("no code needed any more").isTrue();
        assertThat(auditEvents("approval.").toString()).contains("RESET_FACTORS");
    }

    @Test
    void appRegistrationChecksTheRedirectAndTheScopes() {
        Browser ada = console(DemoAccounts.ADA);
        String notLoopback = AuthKitClient.submit(ada, ISSUER, "/admin/apps", List.of(Map.entry("name", "Plain web"),
                Map.entry("redirectUri", "http://example.test/callback"), Map.entry("scopes", "openid"))).page();
        assertThat(notLoopback).contains("notice error");
        String noOpenid = AuthKitClient.submit(ada, ISSUER, "/admin/apps", List.of(Map.entry("name", "No openid"),
                Map.entry("redirectUri", "https://app.example.test/cb"), Map.entry("scopes", "profile"))).page();
        assertThat(noOpenid).contains("Every app needs the openid scope.");
        String unknownScope = AuthKitClient.submit(ada, ISSUER, "/admin/apps", List.of(Map.entry("name", "Greedy"),
                Map.entry("redirectUri", "https://app.example.test/cb"), Map.entry("scopes", "openid"),
                Map.entry("scopes", "admin.everything"))).page();
        assertThat(unknownScope).contains("Only these scopes can be given");
    }

    @Test
    void anAppRegisteredWithConsentAsksFirst() {
        Browser ada = console(DemoAccounts.ADA);
        String redirect = "https://consenting.example.test/cb";
        String page = AuthKitClient.submit(ada, ISSUER, "/admin/apps", List.of(Map.entry("name", "Consenting app"),
                Map.entry("redirectUri", redirect), Map.entry("scopes", "openid"), Map.entry("scopes", "profile"),
                Map.entry("requireConsent", "true"))).page();
        Matcher issued = Pattern.compile("Secret for (app-[a-z0-9-]+).*?class=\"secret\">([^<]+)<", Pattern.DOTALL)
                .matcher(page);
        assertThat(issued.find()).isTrue();
        assertThat(issued.group(2)).startsWith("aks_");
        AuthKitClient app = new AuthKitClient(ISSUER, issued.group(1), issued.group(2), redirect);
        Browser bob = AuthKitClient.session(ISSUER, DemoAccounts.BOB);
        assertThat(app.wouldAskForConsent(bob, "openid profile")).isTrue();
    }

    @Test
    void anAdministratorCanEndAnyGrantFromTheGrantsPage() {
        AuthKitClient.TokenResponse tokens = signIn(rp, DemoAccounts.BOB);
        Browser ada = console(DemoAccounts.ADA);
        Matcher revoke = Pattern.compile("action=\"(/admin/grants/[^\"]+/revoke)\"").matcher(ada.get(ISSUER
                + "/admin/grants").body());
        assertThat(revoke.find()).isTrue();
        // Revoke every listed grant of bob's until his newest one is gone.
        String grantsPage = ada.get(ISSUER + "/admin/grants").body();
        Matcher all = Pattern.compile("<td class=\"mono\">bob</td>(?:(?!</tr>).)*?action=\"(/admin/grants/[^\"]+/revoke)\"",
                Pattern.DOTALL)
                .matcher(grantsPage);
        while (all.find()) {
            AuthKitClient.adminAction(ada, ISSUER, all.group(1));
        }
        assertThat(active(tokens.accessToken())).isFalse();
    }

    @Test
    void theAuditApiPagesBackwardsAndFilters() {
        Browser max = console(DemoAccounts.MAX);
        JsonNode first = AuthKitClient.json(max.get(ISSUER + "/admin/api/audit?limit=5").body());
        assertThat(first.path("events")).hasSize(5);
        long cursor = first.path("nextBefore").asLong();
        JsonNode second = AuthKitClient.json(max.get(ISSUER + "/admin/api/audit?limit=5&before=" + cursor).body());
        assertThat(second.path("events").get(0).path("id").asLong()).isLessThan(cursor);

        JsonNode denied = AuthKitClient.json(max.get(ISSUER + "/admin/api/audit?limit=50&outcome=DENIED").body());
        for (JsonNode e : denied.path("events")) {
            assertThat(e.path("outcome").asString()).isEqualTo("DENIED");
        }
    }

    @Test
    void exportsAreJsonLinesOrCsvAndAreThemselvesAudited() {
        Browser max = console(DemoAccounts.MAX);
        String jsonl = max.get(ISSUER + "/admin/audit/export?format=jsonl").body();
        for (String line : jsonl.strip().split("\n")) {
            assertThat(AuthKitClient.json(line).has("type")).as(line).isTrue();
        }
        java.net.http.HttpResponse<String> csv = max.get(ISSUER + "/admin/audit/export");
        assertThat(csv.headers().firstValue("Content-Disposition").orElse("")).contains("authkit-audit.csv");
        assertThat(csv.body()).startsWith("id,at,type,actor,target,outcome,detail,request_id\n");
        assertThat(auditEvents("audit.exported").toString()).contains("format=jsonl").contains("format=csv");
    }

    @Test
    void theKeysPageShowsTheSigningKeysAndTheKeyring() {
        String page = console(DemoAccounts.ADA).get(ISSUER + "/admin/keys").body();
        assertThat(page).contains("ACTIVE").contains("k1");
    }

    private static String approveLink(String page, String target) {
        Matcher m = Pattern.compile("<td class=\"mono\">" + Pattern.quote(target)
                + "</td>(?:(?!</tr>).)*?action=\"(/admin/approvals/[A-Za-z0-9-]+/approve)\"", Pattern.DOTALL)
                .matcher(page);
        if (!m.find()) {
            throw new IllegalStateException("No pending request for " + target + " on:\n" + page);
        }
        return m.group(1);
    }
}
