package io.ariovistas.authkit.walkthrough;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * A headless confidential OAuth client for AuthKit: authorization code + S256 PKCE, token,
 * refresh, introspection and revocation, plus the admin actions the walkthrough needs.
 */
public final class AuthKitClient {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final SecureRandom RANDOM = new SecureRandom();

    private final String issuer;
    private final String clientId;
    private final String clientSecret;
    private final String redirectUri;

    public AuthKitClient(String issuer, String clientId, String clientSecret, String redirectUri) {
        this.issuer = issuer.endsWith("/") ? issuer.substring(0, issuer.length() - 1) : issuer;
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        this.redirectUri = redirectUri;
    }

    public String issuer() {
        return issuer;
    }

    /** Result of the browser part of the flow. */
    public record AuthorizationResult(String code, String codeVerifier, String nonce, String state,
            String callbackUrl) {
    }

    /** Result of a token endpoint call (successful or not). */
    public record TokenResponse(int status, JsonNode body) {
        public boolean ok() {
            return status == 200;
        }

        public String accessToken() {
            return text("access_token");
        }

        public String refreshToken() {
            return text("refresh_token");
        }

        public String idToken() {
            return text("id_token");
        }

        public String error() {
            return text("error");
        }

        private String text(String field) {
            JsonNode node = body == null ? null : body.get(field);
            return node == null || node.isNull() ? null : node.asString();
        }
    }

    public JsonNode discovery(Browser browser) {
        return json(browser.get(issuer + "/.well-known/openid-configuration").body());
    }

    /**
     * Signs in at the issuer's login page (if needed) and runs the authorization request until the
     * issuer redirects back to the client's redirect URI with a code. Consent, when the app asks
     * for it, is given.
     */
    public AuthorizationResult authorize(Browser browser, String login, String password, String scope) {
        return authorize(browser, Person.of(login, password), scope, true);
    }

    public AuthorizationResult authorize(Browser browser, Person person, String scope) {
        return authorize(browser, person, scope, true);
    }

    /**
     * Full browser part of the flow: sign-in (password, then an authenticator code if the account
     * has one), the consent screen if shown (allowed or cancelled), and the redirect back.
     */
    public AuthorizationResult authorize(Browser browser, Person person, String scope, boolean allowConsent) {
        String verifier = randomToken();
        String challenge = s256(verifier);
        String state = randomToken();
        String nonce = randomToken();
        Map<String, String> params = new LinkedHashMap<>();
        params.put("response_type", "code");
        params.put("client_id", clientId);
        params.put("redirect_uri", redirectUri);
        params.put("scope", scope);
        params.put("state", state);
        params.put("nonce", nonce);
        params.put("code_challenge", challenge);
        params.put("code_challenge_method", "S256");
        String authorizeUrl = issuer + "/oauth2/authorize?" + Browser.encode(params);

        String landing = browser.followUntil(authorizeUrl, redirectUri, 10);
        if (!landing.startsWith(redirectUri) && landing.startsWith(issuer + "/login")) {
            // Sent to the login page: sign in, then the issuer resumes the saved request.
            landing = browser.followUntil(signIn(browser, issuer, person), redirectUri, 10);
        }
        if (!landing.startsWith(redirectUri) && landing.startsWith(issuer + "/oauth2/consent")) {
            landing = browser.followUntil(answerConsent(browser, landing, allowConsent), redirectUri, 10);
        }
        if (!landing.startsWith(redirectUri)) {
            throw new IllegalStateException("Authorization did not return to the client: " + landing);
        }
        Map<String, String> callback = Browser.queryParams(landing);
        if (callback.containsKey("error")) {
            throw new AuthorizationDeniedException(callback.get("error"));
        }
        if (!state.equals(callback.get("state"))) {
            throw new IllegalStateException("State mismatch in callback");
        }
        return new AuthorizationResult(callback.get("code"), verifier, nonce, state, landing);
    }

    /** True when a fresh sign-in for this app would show the consent screen. */
    public boolean wouldAskForConsent(Browser signedIn, String scope) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("response_type", "code");
        params.put("client_id", clientId);
        params.put("redirect_uri", redirectUri);
        params.put("scope", scope);
        params.put("state", randomToken());
        params.put("code_challenge", s256(randomToken()));
        params.put("code_challenge_method", "S256");
        String landing = signedIn.followUntil(issuer + "/oauth2/authorize?" + Browser.encode(params), redirectUri, 10);
        return landing.startsWith(issuer + "/oauth2/consent");
    }

    /** Reads the consent page and presses Allow (with every listed permission) or Cancel. */
    static String answerConsent(Browser browser, String consentUrl, boolean allow) {
        String html = browser.get(consentUrl).body();
        List<Map.Entry<String, String>> form = new ArrayList<>();
        form.add(Map.entry("client_id", hidden(html, "client_id")));
        form.add(Map.entry("state", hidden(html, "state")));
        form.add(Map.entry("_csrf", Browser.csrfToken(html)));
        if (allow) {
            Matcher scopes = Pattern.compile("name=\"scope\"\\s+value=\"([^\"]+)\"").matcher(html);
            while (scopes.find()) {
                form.add(Map.entry("scope", scopes.group(1)));
            }
        }
        HttpResponse<String> posted = browser.postPairs(URI.create(consentUrl).resolve("/oauth2/authorize").toString(),
                form);
        return URI.create(consentUrl).resolve(posted.headers().firstValue("Location").orElse("/")).toString();
    }

    private static String hidden(String html, String name) {
        Matcher m = Pattern.compile("name=\"" + Pattern.quote(name) + "\"\\s+value=\"([^\"]*)\"").matcher(html);
        if (!m.find()) {
            throw new IllegalStateException("No " + name + " field on the page");
        }
        return m.group(1).replace("&#45;", "-").replace("&amp;", "&");
    }

    /**
     * Signs in at the login page: password first, then (for accounts with an authenticator) the
     * current six-digit code. Returns the URL the issuer sends the browser to next.
     */
    public static String signIn(Browser browser, String issuer, Person person) {
        String csrf = Browser.csrfToken(browser.get(issuer + "/login").body());
        HttpResponse<String> posted = browser.postForm(issuer + "/login",
                Map.of("username", person.login(), "password", person.password(), "_csrf", csrf));
        String next = URI.create(issuer + "/login").resolve(posted.headers().firstValue("Location").orElse(""))
                .toString();
        if (next.contains("/login?error") || next.contains("/login?throttled")) {
            throw new SignInFailedException(person.login());
        }
        if (next.startsWith(issuer + "/login/verify")) {
            if (person.totpSeed() == null) {
                throw new SignInFailedException(person.login());
            }
            next = submitCode(browser, issuer, person);
        }
        return next;
    }

    /**
     * Enters the authenticator code. Each code works once, so if the current one was already used
     * (two sign-ins inside 30 seconds) the next one, which the issuer also accepts, is tried.
     */
    static String submitCode(Browser browser, String issuer, Person person) {
        String page = browser.get(issuer + "/login/verify").body();
        for (int ahead = 0; ahead <= 1; ahead++) {
            String code = person.codeAt(Instant.now().plusSeconds(30L * ahead));
            HttpResponse<String> response = browser.postForm(issuer + "/login/verify",
                    Map.of("code", code, "_csrf", Browser.csrfToken(page)));
            if (response.statusCode() == 302) {
                return URI.create(issuer + "/login/verify")
                        .resolve(response.headers().firstValue("Location").orElse("/")).toString();
            }
            page = response.body();
        }
        throw new SignInFailedException(person.login() + " (authenticator code)");
    }

    public TokenResponse exchangeCode(Browser browser, String code, String codeVerifier) {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "authorization_code");
        form.put("code", code);
        form.put("redirect_uri", redirectUri);
        form.put("code_verifier", codeVerifier);
        return token(browser, form);
    }

    public TokenResponse refresh(Browser browser, String refreshToken) {
        return token(browser, Map.of("grant_type", "refresh_token", "refresh_token", refreshToken));
    }

    public JsonNode introspect(Browser browser, String token, String asClientId, String asClientSecret) {
        HttpResponse<String> response = browser.postForm(issuer + "/oauth2/introspect",
                Map.of("token", token), new String[] {asClientId, asClientSecret});
        return json(response.body());
    }

    public int revoke(Browser browser, String token, String hint) {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("token", token);
        if (hint != null) {
            form.put("token_type_hint", hint);
        }
        return browser.postForm(issuer + "/oauth2/revoke", form, new String[] {clientId, clientSecret})
                .statusCode();
    }

    private TokenResponse token(Browser browser, Map<String, String> form) {
        HttpResponse<String> response = browser.postForm(issuer + "/oauth2/token", form,
                new String[] {clientId, clientSecret});
        return new TokenResponse(response.statusCode(), json(response.body()));
    }

    /** Signs a separate browser in (password only: accounts without an authenticator). */
    public static Browser adminSession(String issuer, String login, String password) {
        return session(issuer, Person.of(login, password));
    }

    /** Signs a separate browser in, with an authenticator code when the person has one. */
    public static Browser session(String issuer, Person person) {
        Browser browser = new Browser();
        signIn(browser, issuer, person);
        return browser;
    }

    /** What a console form did: the POST status and the page shown next (with its one-time message). */
    public record ConsoleResult(int status, String page) {
    }

    /**
     * Runs one console action form (disable, enable, revoke...) the way the console page does and
     * returns the status of the POST (302 when the console accepted it).
     */
    public static int adminAction(Browser admin, String issuer, String path) {
        return submit(admin, issuer, path, List.of()).status();
    }

    /**
     * Posts a console form with extra fields and returns the page the console shows next, with
     * its one-time message (for example a new secret or invitation link).
     */
    public static String adminForm(Browser admin, String issuer, String path, Map<String, String> fields) {
        return submit(admin, issuer, path, new ArrayList<>(fields.entrySet())).page();
    }

    /** Posts a console form (repeated field names allowed) and reports what happened. */
    public static ConsoleResult submit(Browser admin, String issuer, String path,
            List<Map.Entry<String, String>> fields) {
        String csrf = Browser.csrfToken(admin.get(issuer + "/admin").body());
        List<Map.Entry<String, String>> form = new ArrayList<>(fields);
        form.add(Map.entry("_csrf", csrf));
        HttpResponse<String> response = admin.postPairs(issuer + path, form);
        if (response.statusCode() != 302) {
            return new ConsoleResult(response.statusCode(), response.body());
        }
        // Read the next page now, so its one-time message is not left for a later visit.
        String next = response.headers().firstValue("Location").orElse("/admin");
        String page = admin.get(URI.create(issuer + "/").resolve(next).toString()).body();
        return new ConsoleResult(302, page);
    }

    /** The newest audit events, newest first (one page of the console's JSON API). */
    public static JsonNode adminAudit(Browser admin, String issuer) {
        return json(admin.get(issuer + "/admin/api/audit?limit=50").body()).path("events");
    }

    /** Decodes (without verifying) the header of a JWT, for display. */
    public static JsonNode jwtHeader(String jwt) {
        return json(new String(Base64.getUrlDecoder().decode(jwt.split("\\.")[0]), StandardCharsets.UTF_8));
    }

    /** Decodes (without verifying) the payload of a JWT, for display. */
    public static JsonNode jwtPayload(String jwt) {
        String[] parts = jwt.split("\\.");
        return json(new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8));
    }

    public static JsonNode json(String body) {
        if (body == null || body.isBlank()) {
            return JSON.createObjectNode();
        }
        try {
            return JSON.readTree(body);
        } catch (RuntimeException e) {
            return JSON.createObjectNode().put("raw", body);
        }
    }

    static String randomToken() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static String s256(String verifier) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String urlEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    /** Thrown when the person cancels the consent screen or the issuer refuses the request. */
    public static final class AuthorizationDeniedException extends RuntimeException {
        private final String error;

        public AuthorizationDeniedException(String error) {
            super("Authorization failed: " + error);
            this.error = error;
        }

        public String error() {
            return error;
        }
    }

    /** Thrown when the issuer's login page rejects the credentials. */
    public static final class SignInFailedException extends RuntimeException {
        public SignInFailedException(String login) {
            super("Sign-in failed for " + login);
        }
    }
}
