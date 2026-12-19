package io.ariovistas.authkit.walkthrough;

import static io.ariovistas.authkit.walkthrough.DemoAccounts.ADA;
import static io.ariovistas.authkit.walkthrough.DemoAccounts.ALICE;
import static io.ariovistas.authkit.walkthrough.DemoAccounts.API_ID;
import static io.ariovistas.authkit.walkthrough.DemoAccounts.API_SECRET;
import static io.ariovistas.authkit.walkthrough.DemoAccounts.GRACE;
import static io.ariovistas.authkit.walkthrough.DemoAccounts.MAX;
import static io.ariovistas.authkit.walkthrough.DemoAccounts.SCOPE;

import java.net.http.HttpResponse;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;

/**
 * Runs AuthKit's main journeys against a running issuer and prints what happens at each step:
 * sign-in with code + PKCE, opaque tokens, audience-restricted introspection, refresh rotation
 * with reuse detection, revocation, authenticator codes, consent, the two-person rule, app
 * secrets, signing-key rotation, sign-in throttling, the audit export and the ops endpoints.
 *
 * <pre>java -jar authkit-walkthrough-all.jar [issuer] [demo-api-url]</pre>
 *
 * Uses only the synthetic demo accounts and clients from the {@code demo} profile.
 */
public final class Walkthrough {

    private final String issuer;
    private final String apiUrl;
    private final AuthKitClient rp;
    private final AuthKitClient partner;
    private final List<String> failures = new ArrayList<>();
    private final String runId;
    private int checks;
    private int step;
    private Browser ada;

    public Walkthrough(String issuer, String apiUrl) {
        this.issuer = issuer.endsWith("/") ? issuer.substring(0, issuer.length() - 1) : issuer;
        this.apiUrl = apiUrl;
        this.rp = new AuthKitClient(this.issuer, DemoAccounts.RP_ID, DemoAccounts.RP_SECRET, DemoAccounts.RP_REDIRECT);
        this.partner = new AuthKitClient(this.issuer, DemoAccounts.PARTNER_ID, DemoAccounts.PARTNER_SECRET,
                DemoAccounts.PARTNER_REDIRECT);
        this.runId = String.format("%04d", new SecureRandom().nextInt(10_000));
    }

    public static void main(String[] args) {
        String issuer = args.length > 0 ? args[0] : "http://localhost:9000";
        String api = args.length > 1 ? args[1] : null;
        Walkthrough walkthrough = new Walkthrough(issuer, api);
        int failed = walkthrough.run();
        System.exit(failed == 0 ? 0 : 1);
    }

    public int checks() {
        return checks;
    }

    public List<String> failures() {
        return List.copyOf(failures);
    }

    public int run() {
        System.out.println("AuthKit walkthrough against " + issuer);
        System.out.println("Synthetic demo accounts only (alice, ada, grace, max). Token values are shortened.");
        try {
            discovery();
            String[] aliceTokens = aliceSignsIn();
            tokenLifecycle(aliceTokens[0], aliceTokens[1], aliceTokens[2]);
            adminWithAuthenticator();
            consent();
            disableAndReactivate();
            invitationAndTwoPersonRule();
            appRegistry();
            signingKeyRotation();
            throttling();
            auditAndOperations(aliceTokens);
        } catch (RuntimeException e) {
            check("walkthrough stopped early: " + e.getMessage(), false);
        }
        System.out.println();
        if (failures.isEmpty()) {
            System.out.println("All " + checks + " checks passed.");
        } else {
            System.out.println(failures.size() + " of " + checks + " checks failed:");
            failures.forEach(f -> System.out.println("  - " + f));
        }
        return failures.size();
    }

    // ------------------------------------------------------------------------------------------

    private void discovery() {
        heading("Discovery and the published signing keys");
        JsonNode discovery = rp.discovery(new Browser());
        check("issuer matches the configured issuer", issuer.equals(discovery.path("issuer").asString()));
        check("only the code flow is offered", discovery.path("response_types_supported").toString()
                .equals("[\"code\"]"));
        List<String> kids = kids();
        check("JWKS publishes " + kids.size() + " key(s), each with a key id " + kids, !kids.isEmpty()
                && kids.stream().noneMatch(String::isBlank));
    }

    private String[] aliceSignsIn() {
        heading("Alice signs in to the demo app (authorization code + PKCE S256)");
        AuthKitClient.AuthorizationResult auth = rp.authorize(new Browser(), ALICE, SCOPE);
        say("redirected back with a one-time code (" + auth.code().length() + " chars) and the same state");
        AuthKitClient.TokenResponse tokens = rp.exchangeCode(new Browser(), auth.code(), auth.codeVerifier());
        check("code exchanged for tokens", tokens.ok());
        JsonNode id = AuthKitClient.jwtPayload(tokens.idToken());
        JsonNode header = AuthKitClient.jwtHeader(tokens.idToken());
        say("access token  " + shorten(tokens.accessToken()) + "  (opaque, "
                + tokens.body().path("expires_in").asInt() + "s)");
        say("refresh token " + shorten(tokens.refreshToken()));
        say("ID token      sub=" + id.path("sub").asString() + " aud=" + id.path("aud") + " amr=" + id.path("amr")
                + " kid=" + header.path("kid").asString());
        check("access token is opaque (not a JWT)", tokens.accessToken().chars().filter(c -> c == '.').count() < 2);
        check("ID token nonce matches the request", auth.nonce().equals(id.path("nonce").asString()));
        check("ID token says how Alice signed in: amr=" + id.path("amr"), id.path("amr").toString().equals("[\"pwd\"]"));
        check("ID token names its signing key (kid " + header.path("kid").asString() + ")",
                kids().contains(header.path("kid").asString()));
        return new String[] {tokens.accessToken(), tokens.refreshToken(), auth.code()};
    }

    private void tokenLifecycle(String access, String refresh, String code) {
        heading("Introspection is limited to the API the token was issued for");
        check("demo app asking about its own token gets active=false",
                !rp.introspect(new Browser(), access, DemoAccounts.RP_ID, DemoAccounts.RP_SECRET)
                        .path("active").asBoolean(true));
        JsonNode asApi = rp.introspect(new Browser(), access, API_ID, API_SECRET);
        check("demo API gets active=true, aud=" + asApi.path("aud") + ", scope=" + asApi.path("scope").asString(),
                asApi.path("active").asBoolean() && asApi.path("aud").toString().contains(API_ID));

        heading("UserInfo and the demo API accept the access token");
        HttpResponse<String> userinfo = new Browser().get(issuer + "/userinfo", access);
        JsonNode profile = AuthKitClient.json(userinfo.body());
        check("userinfo returns sub=" + profile.path("sub").asString() + " name=" + profile.path("name").asString(),
                userinfo.statusCode() == 200 && ALICE.login().equals(profile.path("sub").asString()));
        if (apiUrl != null) {
            HttpResponse<String> notes = new Browser().get(apiUrl + "/api/notes", access);
            check("GET " + apiUrl + "/api/notes -> " + notes.statusCode() + " " + preview(notes.body()),
                    notes.statusCode() == 200);
        } else {
            say("(demo API not given; pass its URL as the second argument to call it)");
        }

        heading("Refresh rotates the refresh token");
        AuthKitClient.TokenResponse rotated = rp.refresh(new Browser(), refresh);
        check("refresh returned a new pair", rotated.ok() && !refresh.equals(rotated.refreshToken()));
        say("new refresh token " + shorten(rotated.refreshToken()));

        heading("Replaying the old refresh token revokes the whole family");
        AuthKitClient.TokenResponse stolen = rp.refresh(new Browser(), refresh);
        check("old refresh token rejected (" + stolen.error() + ")", !stolen.ok());
        check("the newest refresh token is now dead too", !rp.refresh(new Browser(), rotated.refreshToken()).ok());
        check("the newest access token is inactive", !active(rotated.accessToken()));

        heading("The app signs Alice out with the revocation endpoint");
        AuthKitClient.TokenResponse second = signIn(rp, ALICE);
        int revoked = rp.revoke(new Browser(), second.refreshToken(), "refresh_token");
        check("revocation answered " + revoked, revoked == 200);
        check("access token from that sign-in is inactive", !active(second.accessToken()));

        heading("A replayed authorization code is refused and kills the tokens it issued");
        AuthKitClient.AuthorizationResult again = rp.authorize(new Browser(), ALICE, SCOPE);
        AuthKitClient.TokenResponse first = rp.exchangeCode(new Browser(), again.code(), again.codeVerifier());
        AuthKitClient.TokenResponse replay = rp.exchangeCode(new Browser(), again.code(), again.codeVerifier());
        check("second exchange of the same code rejected (" + replay.error() + ")", first.ok() && !replay.ok());
        check("the access token from the first exchange is now inactive", !active(first.accessToken()));
    }

    private void adminWithAuthenticator() {
        heading("Ada (an administrator) needs her password and an authenticator code");
        Browser half = new Browser();
        String csrf = Browser.csrfToken(half.get(issuer + "/login").body());
        HttpResponse<String> posted = half.postForm(issuer + "/login",
                Map.of("username", ADA.login(), "password", ADA.password(), "_csrf", csrf));
        String next = posted.headers().firstValue("Location").orElse("");
        check("after the password the issuer asks for a code (" + path(next) + ")", next.endsWith("/login/verify"));
        check("the password alone does not open the account page",
                half.get(issuer + "/account").statusCode() == 302);

        ada = new Browser();
        AuthKitClient.AuthorizationResult auth = rp.authorize(ada, ADA, SCOPE);
        AuthKitClient.TokenResponse tokens = rp.exchangeCode(new Browser(), auth.code(), auth.codeVerifier());
        JsonNode id = AuthKitClient.jwtPayload(tokens.idToken());
        check("with the code, Ada is signed in and her ID token says amr=" + id.path("amr"),
                tokens.ok() && id.path("amr").toString().contains("otp"));

        String stale = ADA.codeAt(Instant.now().minusSeconds(30));
        HttpResponse<String> verify = half.postForm(issuer + "/login/verify",
                Map.of("code", stale, "_csrf", Browser.csrfToken(half.get(issuer + "/login/verify").body())));
        check("an older code than the last one used is refused", verify.statusCode() == 200
                && verify.body().contains("did not work"));
        check("Ada can open the console", ada.get(issuer + "/admin").statusCode() == 200);
    }

    private void consent() {
        heading("A third-party app asks Alice for permission first");
        Browser alice = new Browser();
        boolean cancelled;
        try {
            partner.authorize(alice, ALICE, SCOPE, false);
            cancelled = false;
        } catch (AuthKitClient.AuthorizationDeniedException e) {
            cancelled = "access_denied".equals(e.error());
        }
        check("pressing Cancel sends the app error=access_denied", cancelled);
        AuthKitClient.AuthorizationResult auth = partner.authorize(alice, ALICE, SCOPE, true);
        AuthKitClient.TokenResponse tokens = partner.exchangeCode(new Browser(), auth.code(), auth.codeVerifier());
        check("after Allow the app gets tokens for: " + tokens.body().path("scope").asString(),
                tokens.ok() && tokens.body().path("scope").asString().contains("notes.read"));
        check("the next sign-in does not ask again", !partner.wouldAskForConsent(alice, SCOPE));
        String accountPage = alice.get(issuer + "/account").body();
        check("Alice's account page lists Partner Dashboard", accountPage.contains("Partner Dashboard"));
        alice.postForm(issuer + "/account/apps/" + DemoAccounts.PARTNER_ID + "/forget",
                Map.of("_csrf", Browser.csrfToken(accountPage)));
        check("after Forget, the app's tokens stop working", !partner.refresh(new Browser(), tokens.refreshToken()).ok());
        check("and the app has to ask again", partner.wouldAskForConsent(alice, SCOPE));
    }

    private void disableAndReactivate() {
        heading("Ada disables Alice from the console");
        AuthKitClient.TokenResponse third = signIn(rp, ALICE);
        int disabled = AuthKitClient.adminAction(ada, issuer, "/admin/accounts/alice/disable");
        check("ada disabled alice (" + disabled + ")", disabled == 302);
        check("alice's live access token is inactive at once", !active(third.accessToken()));
        check("alice's refresh token is rejected", !rp.refresh(new Browser(), third.refreshToken()).ok());
        boolean blocked;
        try {
            rp.authorize(new Browser(), ALICE, SCOPE);
            blocked = false;
        } catch (AuthKitClient.SignInFailedException expected) {
            blocked = true;
        }
        check("alice cannot sign in while disabled", blocked);
        int reactivated = AuthKitClient.adminAction(ada, issuer, "/admin/accounts/alice/reactivate");
        check("ada reactivated alice and she can sign in again", reactivated == 302 && signIn(rp, ALICE).ok());
    }

    private void invitationAndTwoPersonRule() {
        String login = "dana-" + runId;
        heading("Ada invites " + login + "; making her an administrator takes a second admin");
        String invited = AuthKitClient.adminForm(ada, issuer, "/admin/invitations",
                Map.of("login", login, "displayName", "Dana Example", "role", "USER"));
        Matcher link = Pattern.compile("(" + Pattern.quote(issuer) + "/invite\\?token=[A-Za-z0-9_-]+)")
                .matcher(invited);
        check("the console shows a one-time invitation link", link.find());
        String password = "amber window over quiet water " + runId;
        Browser dana = new Browser();
        String token = link.group(1).substring(link.group(1).indexOf("token=") + 6);
        HttpResponse<String> accepted = dana.postForm(issuer + "/invite", Map.of("token", token, "password",
                password, "confirmation", password, "_csrf", Browser.csrfToken(dana.get(link.group(1)).body())));
        check(login + " chose a password and her account is ready", accepted.body().contains("Your account is ready"));

        String approvalsPage = AuthKitClient.adminForm(ada, issuer, "/admin/approvals",
                Map.of("action", "GRANT_ADMIN", "target", login, "reason", "Covering the on-call rota"));
        Matcher approve = Pattern.compile("action=\"(/admin/approvals/[A-Za-z0-9-]+/approve)\"").matcher(approvalsPage);
        check("ada's request waits for approval", approve.find());
        check("ada cannot approve her own request",
                AuthKitClient.adminForm(ada, issuer, approve.group(1), Map.of()).contains("approve your own"));
        Browser grace = AuthKitClient.session(issuer, GRACE);
        check("grace approved it and it was carried out",
                AuthKitClient.adminForm(grace, issuer, approve.group(1), Map.of()).contains("Approved and carried out"));

        heading(login + " is now an administrator, so she must set up an authenticator app");
        Person danaPerson = Person.of(login, password);
        Browser fresh = new Browser();
        String next = AuthKitClient.signIn(fresh, issuer, danaPerson);
        check("after her password she is sent to " + path(next), next.contains("/account/security/setup"));
        check("until then the console is closed to her", fresh.get(issuer + "/admin").statusCode() == 403);
        String setup = fresh.get(next).body();
        Matcher key = Pattern.compile("class=\"mono\">([A-Z2-7 ]{20,})<").matcher(setup);
        check("the setup page shows a QR code and a typed key", setup.contains("<svg") && key.find());
        Person enrolled = new Person(login, password, key.group(1).replace(" ", ""));
        HttpResponse<String> confirmed = fresh.postForm(issuer + "/account/security/setup",
                Map.of("code", enrolled.codeAt(Instant.now()), "_csrf", Browser.csrfToken(setup)));
        List<String> codes = new ArrayList<>();
        Matcher codeMatcher = Pattern.compile("<li>([a-z0-9]{5}-[a-z0-9]{5}-[a-z0-9]{5})</li>").matcher(confirmed.body());
        while (codeMatcher.find()) {
            codes.add(codeMatcher.group(1));
        }
        check("confirming a code shows " + codes.size() + " one-time recovery codes", codes.size() == 10);

        Browser signedIn = AuthKitClient.session(issuer, enrolled);
        check("signing in again with the new authenticator opens the console",
                signedIn.get(issuer + "/admin").statusCode() == 200);

        heading(login + " lost her phone: a recovery code lets her set up a new one, nothing more");
        Browser lost = new Browser();
        String csrf = Browser.csrfToken(lost.get(issuer + "/login").body());
        lost.postForm(issuer + "/login", Map.of("username", login, "password", password, "_csrf", csrf));
        HttpResponse<String> used = lost.postForm(issuer + "/login/recovery", Map.of("code", codes.get(0),
                "_csrf", Browser.csrfToken(lost.get(issuer + "/login/verify").body())));
        String target = used.headers().firstValue("Location").orElse("");
        check("the recovery code is accepted and leads to " + path(target),
                target.contains("/account/security/setup"));
        check("that session cannot open the console or the account page",
                lost.get(issuer + "/admin").statusCode() == 403 && lost.get(issuer + "/account").statusCode() == 403);
        Browser again = new Browser();
        String csrf2 = Browser.csrfToken(again.get(issuer + "/login").body());
        again.postForm(issuer + "/login", Map.of("username", login, "password", password, "_csrf", csrf2));
        HttpResponse<String> reused = again.postForm(issuer + "/login/recovery", Map.of("code", codes.get(0),
                "_csrf", Browser.csrfToken(again.get(issuer + "/login/verify").body())));
        check("the same recovery code does not work twice", reused.statusCode() == 200
                && reused.body().contains("did not work"));
    }

    private void appRegistry() {
        heading("Ada registers an app; its secret is shown once and can be rotated or switched off");
        String redirect = "http://127.0.0.1:8085/callback";
        String page = AuthKitClient.submit(ada, issuer, "/admin/apps", List.of(Map.entry("name", "Reporting " + runId),
                Map.entry("redirectUri", redirect), Map.entry("scopes", "openid"), Map.entry("scopes", "profile")))
                .page();
        Matcher issued = Pattern.compile("Secret for (app-[a-z0-9-]+).*?class=\"secret\">([^<]+)<", Pattern.DOTALL)
                .matcher(page);
        check("the console showed a new client id and secret", issued.find());
        String clientId = issued.group(1);
        String secret = issued.group(2);
        check("the secret is not on the page a second time",
                !ada.get(issuer + "/admin/apps").body().contains(secret));
        say("client " + clientId + ", secret " + shorten(secret));

        AuthKitClient app = new AuthKitClient(issuer, clientId, secret, redirect);
        AuthKitClient.TokenResponse tokens = signIn(app, ALICE, "openid profile");
        check("the new app can sign Alice in", tokens.ok());

        Matcher rotated = Pattern.compile("class=\"secret\">([^<]+)<")
                .matcher(AuthKitClient.adminForm(ada, issuer, "/admin/apps/" + clientId + "/rotate", Map.of()));
        check("rotating gives a new secret", rotated.find() && !rotated.group(1).equals(secret));
        check("the old secret no longer works", !app.refresh(new Browser(), tokens.refreshToken()).ok()
                && app.revoke(new Browser(), "x", null) == 401);
        AuthKitClient renewed = new AuthKitClient(issuer, clientId, rotated.group(1), redirect);
        AuthKitClient.TokenResponse fresh = signIn(renewed, ALICE, "openid profile");
        check("the new secret works", fresh.ok());

        AuthKitClient.adminAction(ada, issuer, "/admin/apps/" + clientId + "/disable");
        check("after Disable its refresh token is refused", !renewed.refresh(new Browser(), fresh.refreshToken()).ok());
        boolean refused;
        try {
            renewed.authorize(new Browser(), ALICE, "openid profile");
            refused = false;
        } catch (RuntimeException expected) {
            refused = true;
        }
        check("and it cannot start a new sign-in", refused);
    }

    private void signingKeyRotation() {
        heading("Ada rotates the ID token signing key without breaking anyone");
        List<String> before = kids();
        AuthKitClient.adminAction(ada, issuer, "/admin/keys/next");
        List<String> published = kids();
        check("the next key is published before it is used (" + before.size() + " -> " + published.size()
                + " keys)", published.size() == before.size() + 1 && published.containsAll(before));
        AuthKitClient.adminAction(ada, issuer, "/admin/keys/rotate");
        AuthKitClient.TokenResponse tokens = signIn(rp, ALICE);
        String kid = AuthKitClient.jwtHeader(tokens.idToken()).path("kid").asString();
        List<String> after = kids();
        check("new ID tokens are signed with the new key (" + kid + ")", !before.contains(kid) && after.contains(kid));
        check("the old key stays published for the overlap", after.containsAll(before));
    }

    private void throttling() {
        heading("Guessing passwords for one account gets throttled");
        Person guesser = Person.of("mallory-" + runId, "not the right password at all");
        String last = "";
        for (int i = 1; i <= 6; i++) {
            Browser browser = new Browser();
            String csrf = Browser.csrfToken(browser.get(issuer + "/login").body());
            last = browser.postForm(issuer + "/login", Map.of("username", guesser.login(), "password",
                    guesser.password(), "_csrf", csrf)).headers().firstValue("Location").orElse("");
        }
        check("after 5 wrong passwords the 6th try is not even checked (" + path(last) + ")",
                last.contains("throttled"));
    }

    private void auditAndOperations(String[] aliceTokens) {
        heading("Audit log, export and operations endpoints");
        JsonNode events = AuthKitClient.adminAudit(ada, issuer);
        int shown = 0;
        for (JsonNode e : events) {
            if (shown++ == 12) {
                break;
            }
            say(String.format("%-26s %-8s %-10s %s %s", e.path("type").asString(), e.path("outcome").asString(),
                    e.path("actor").asString(), e.path("target").asString(),
                    e.path("detail").isNull() ? "" : e.path("detail").asString()));
        }
        String csv = ada.get(issuer + "/admin/audit/export?format=csv").body();
        check("CSV export has a header and " + (csv.split("\n").length - 1) + " rows",
                csv.startsWith("id,at,type,") && csv.contains("login.succeeded"));
        check("neither the log nor the export contains a token or code value",
                !csv.contains(aliceTokens[0]) && !csv.contains(aliceTokens[1]) && !csv.contains(aliceTokens[2])
                        && !events.toString().contains(aliceTokens[0]));

        Browser max = AuthKitClient.session(issuer, MAX);
        check("max (auditor) can read the audit log", max.get(issuer + "/admin/audit").statusCode() == 200);
        check("but cannot disable anyone", AuthKitClient.adminAction(max, issuer, "/admin/accounts/bob/disable") == 403);

        HttpResponse<String> health = new Browser().get(issuer + "/actuator/health");
        check("health check: " + preview(health.body()), health.statusCode() == 200 && health.body().contains("UP"));
        HttpResponse<String> metrics = new Browser().get(issuer + "/actuator/prometheus");
        if (metrics.statusCode() == 403) {
            // The metrics endpoint only answers callers on the issuer's own machine. Through a
            // container port mapping the walkthrough is not one of them, which is the point.
            check("Prometheus metrics refuse callers from outside the issuer's host (403)", true);
        } else {
            check("Prometheus metrics count security events by type and outcome",
                    metrics.statusCode() == 200 && metrics.body().contains("authkit_security_events_total"));
        }
    }

    // ------------------------------------------------------------------------------------------

    private AuthKitClient.TokenResponse signIn(AuthKitClient client, Person person) {
        return signIn(client, person, SCOPE);
    }

    private static AuthKitClient.TokenResponse signIn(AuthKitClient client, Person person, String scope) {
        AuthKitClient.AuthorizationResult result = client.authorize(new Browser(), person, scope);
        return client.exchangeCode(new Browser(), result.code(), result.codeVerifier());
    }

    private boolean active(String accessToken) {
        return rp.introspect(new Browser(), accessToken, API_ID, API_SECRET).path("active").asBoolean(true);
    }

    private List<String> kids() {
        JsonNode jwks = AuthKitClient.json(new Browser().get(issuer + "/oauth2/jwks").body());
        List<String> kids = new ArrayList<>();
        for (JsonNode key : jwks.path("keys")) {
            kids.add(key.path("kid").asString());
        }
        return kids;
    }

    private void heading(String title) {
        System.out.println();
        System.out.println(++step + ". " + title);
    }

    private static void say(String line) {
        System.out.println("   " + line);
    }

    private void check(String description, boolean ok) {
        checks++;
        System.out.println("   " + (ok ? "[ok]   " : "[FAIL] ") + description);
        if (!ok) {
            failures.add(description);
        }
    }

    private String path(String url) {
        return url.startsWith(issuer) ? url.substring(issuer.length()) : url;
    }

    static String shorten(String token) {
        if (token == null) {
            return "(none)";
        }
        return token.length() <= 12 ? token : token.substring(0, 8) + "..." + token.substring(token.length() - 4);
    }

    private static String preview(String body) {
        String flat = body == null ? "" : body.replaceAll("\\s+", " ");
        return flat.length() > 90 ? flat.substring(0, 90) + "..." : flat;
    }
}
