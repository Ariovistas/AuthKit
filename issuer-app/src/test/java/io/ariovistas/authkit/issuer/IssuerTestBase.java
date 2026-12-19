package io.ariovistas.authkit.issuer;

import io.ariovistas.authkit.walkthrough.AuthKitClient;
import io.ariovistas.authkit.walkthrough.Browser;
import io.ariovistas.authkit.walkthrough.DemoAccounts;
import io.ariovistas.authkit.walkthrough.Person;
import java.io.IOException;
import java.net.ServerSocket;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * Runs the real issuer (demo profile, in-memory database) on a free port, shared by every test
 * class that extends this one, and drives it over HTTP the way a browser and a client app would.
 * Synthetic accounts only.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT)
@ActiveProfiles("demo")
abstract class IssuerTestBase {

    static final int PORT = freePort();
    static final String ISSUER = "http://localhost:" + PORT;
    static final String SCOPE = DemoAccounts.SCOPE;
    static final String API_ID = DemoAccounts.API_ID;
    static final String API_SECRET = DemoAccounts.API_SECRET;

    private static final Map<String, Browser> SESSIONS = new ConcurrentHashMap<>();
    private static final AtomicInteger SEQUENCE = new AtomicInteger();

    final AuthKitClient rp = new AuthKitClient(ISSUER, DemoAccounts.RP_ID, DemoAccounts.RP_SECRET,
            DemoAccounts.RP_REDIRECT);
    final AuthKitClient partner = new AuthKitClient(ISSUER, DemoAccounts.PARTNER_ID, DemoAccounts.PARTNER_SECRET,
            DemoAccounts.PARTNER_REDIRECT);

    @DynamicPropertySource
    static void issuer(DynamicPropertyRegistry registry) {
        registry.add("server.port", () -> PORT);
        registry.add("authkit.issuer", () -> ISSUER);
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:issuer-it;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;"
                + "DEFAULT_NULL_ORDERING=HIGH;DB_CLOSE_DELAY=-1");
        // Every test signs in from 127.0.0.1; the per-address limit has its own test (RateLimitTest).
        registry.add("authkit.limits.login-per-source", () -> 100_000);
    }

    /**
     * One signed-in console session per person for the whole run. Authenticator codes work once,
     * so signing the same administrator in again and again within 30 seconds would be refused.
     */
    static Browser console(Person person) {
        return SESSIONS.computeIfAbsent(person.login(), login -> AuthKitClient.session(ISSUER, person));
    }

    /** A login nobody else in the run uses. */
    static String uniqueLogin(String prefix) {
        return prefix + "-" + SEQUENCE.incrementAndGet() + "-" + System.nanoTime() % 10_000;
    }

    /** Invites someone through Ada's console and accepts the invitation; returns them signed out. */
    static Person invite(String prefix, String role) {
        String login = uniqueLogin(prefix);
        String page = AuthKitClient.adminForm(console(DemoAccounts.ADA), ISSUER, "/admin/invitations",
                Map.of("login", login, "displayName", "Test " + prefix, "role", role));
        java.util.regex.Matcher link = java.util.regex.Pattern
                .compile(java.util.regex.Pattern.quote(ISSUER) + "/invite\\?token=([A-Za-z0-9_-]+)").matcher(page);
        if (!link.find()) {
            throw new IllegalStateException("No invitation link for " + login);
        }
        String password = "slate river under winter light " + Long.toString(System.nanoTime(), 36);
        Browser browser = new Browser();
        String form = browser.get(ISSUER + "/invite?token=" + link.group(1)).body();
        String accepted = browser.postForm(ISSUER + "/invite", Map.of("token", link.group(1), "password", password,
                "confirmation", password, "_csrf", Browser.csrfToken(form))).body();
        if (!accepted.contains("Your account is ready")) {
            throw new IllegalStateException("Invitation for " + login + " was not accepted");
        }
        return Person.of(login, password);
    }

    /** Someone with an authenticator app (their seed) and the recovery codes they were shown. */
    record Enrolled(Person person, java.util.List<String> recoveryCodes, Browser session) {
    }

    /** Signs the person in and sets up an authenticator app from their security page. */
    static Enrolled enroll(Person person) {
        Browser browser = AuthKitClient.session(ISSUER, person);
        String setup = browser.get(ISSUER + "/account/security/setup").body();
        java.util.regex.Matcher key = java.util.regex.Pattern.compile("class=\"mono\">([A-Z2-7 ]{20,})<")
                .matcher(setup);
        if (!key.find()) {
            throw new IllegalStateException("No key on the setup page");
        }
        Person withSeed = new Person(person.login(), person.password(), key.group(1).replace(" ", ""));
        String page = browser.postForm(ISSUER + "/account/security/setup", Map.of("code",
                withSeed.codeAt(java.time.Instant.now()), "_csrf", Browser.csrfToken(setup))).body();
        return new Enrolled(withSeed, recoveryCodes(page), browser);
    }

    static java.util.List<String> recoveryCodes(String page) {
        java.util.List<String> codes = new java.util.ArrayList<>();
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("<li>([a-z0-9]{5}-[a-z0-9]{5}-[a-z0-9]{5})</li>").matcher(page);
        while (m.find()) {
            codes.add(m.group(1));
        }
        return codes;
    }

    /** Posts the password only; the browser then waits at the code page (or wherever it was sent). */
    static String passwordOnly(Browser browser, Person person) {
        String csrf = Browser.csrfToken(browser.get(ISSUER + "/login").body());
        return browser.postForm(ISSUER + "/login", Map.of("username", person.login(), "password",
                person.password(), "_csrf", csrf)).headers().firstValue("Location").orElse("");
    }

    /** Posts one code on the code page and returns the response. */
    static java.net.http.HttpResponse<String> postCode(Browser browser, String path, String code) {
        String csrf = Browser.csrfToken(browser.get(ISSUER + "/login/verify").body());
        return browser.postForm(ISSUER + path, Map.of("code", code, "_csrf", csrf));
    }

    /** The console's JSON audit page, filtered by event type. */
    static tools.jackson.databind.JsonNode auditEvents(String type) {
        return AuthKitClient.json(console(DemoAccounts.MAX).get(ISSUER + "/admin/api/audit?limit=100&type=" + type)
                .body()).path("events");
    }

    AuthKitClient.TokenResponse signIn(AuthKitClient client, Person person) {
        AuthKitClient.AuthorizationResult auth = client.authorize(new Browser(), person, SCOPE);
        return client.exchangeCode(new Browser(), auth.code(), auth.codeVerifier());
    }

    boolean active(String accessToken) {
        return rp.introspect(new Browser(), accessToken, API_ID, API_SECRET).path("active").asBoolean(true);
    }

    private static int freePort() {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
