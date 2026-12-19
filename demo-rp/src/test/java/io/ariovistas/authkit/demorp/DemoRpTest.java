package io.ariovistas.authkit.demorp;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oidcLogin;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * The demo relying party without a running issuer: a tiny in-process HTTP server answers the
 * OpenID discovery call the app makes at startup, and sign-ins are simulated with Spring
 * Security's test support.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.MOCK)
class DemoRpTest {

    private static HttpServer fakeIssuer;

    @BeforeAll
    static void startFakeIssuer() throws IOException {
        fakeIssuer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        fakeIssuer.createContext("/.well-known/openid-configuration", exchange -> {
            String base = issuer();
            byte[] body = ("{\"issuer\":\"" + base + "\",\"authorization_endpoint\":\"" + base
                    + "/oauth2/authorize\",\"token_endpoint\":\"" + base + "/oauth2/token\",\"jwks_uri\":\""
                    + base + "/oauth2/jwks\",\"userinfo_endpoint\":\"" + base + "/userinfo\",\"end_session_endpoint\":\""
                    + base + "/connect/logout\",\"response_types_supported\":[\"code\"],"
                    + "\"subject_types_supported\":[\"public\"],\"id_token_signing_alg_values_supported\":[\"RS256\"],"
                    + "\"scopes_supported\":[\"openid\",\"profile\",\"notes.read\"]}").getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        fakeIssuer.start();
    }

    @AfterAll
    static void stopFakeIssuer() {
        fakeIssuer.stop(0);
    }

    static String issuer() {
        return "http://127.0.0.1:" + fakeIssuer.getAddress().getPort();
    }

    @DynamicPropertySource
    static void issuerProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.security.oauth2.client.provider.authkit.issuer-uri", DemoRpTest::issuer);
        registry.add("demo-rp.api-url", () -> "http://127.0.0.1:9");
    }

    @Autowired
    WebApplicationContext context;

    @Autowired
    DemoRpApplication.CanonicalHostFilter canonicalHost;

    MockMvc mvc;

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.webAppContextSetup(context).addFilters(canonicalHost).apply(springSecurity()).build();
    }

    @Test
    void theHomePageOffersSignInWithAuthKit() throws Exception {
        mvc.perform(get("http://127.0.0.1/"))
                .andExpect(status().isOk())
                .andExpect(content().string(Matchers.containsString("Sign in with AuthKit")))
                .andExpect(content().string(Matchers.containsString("/oauth2/authorization/authkit")));
    }

    @Test
    void signInStartsAnAuthorizationCodeRequestWithPkce() throws Exception {
        String location = mvc.perform(get("http://127.0.0.1/oauth2/authorization/authkit"))
                .andExpect(status().is3xxRedirection())
                .andReturn().getResponse().getRedirectedUrl();
        assertThat(location).startsWith(issuer() + "/oauth2/authorize?")
                .contains("response_type=code")
                .contains("client_id=demo-rp")
                .contains("code_challenge_method=S256")
                .contains("code_challenge=")
                .contains("state=")
                .contains("scope=openid%20profile%20notes.read");
    }

    @Test
    void theNotesPageNeedsASignIn() throws Exception {
        mvc.perform(get("http://127.0.0.1/notes")).andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/"));
    }

    @Test
    void aSignedInUserSeesTheirIdTokenClaims() throws Exception {
        mvc.perform(get("http://127.0.0.1/").with(oidcLogin().idToken(token -> token
                        .subject("alice").claim("name", "Alice Example").claim("amr", List.of("pwd")))))
                .andExpect(status().isOk())
                .andExpect(content().string(Matchers.containsString("Signed in as Alice Example")))
                .andExpect(content().string(Matchers.containsString("amr")));
    }

    @Test
    void anUnreachableApiIsExplainedOnThePage() throws Exception {
        mvc.perform(get("http://127.0.0.1/notes").with(oidcLogin().idToken(token -> token.subject("alice"))))
                .andExpect(status().isOk())
                .andExpect(content().string(Matchers.containsString("demo API")));
    }

    @Test
    void localhostVisitorsAreSentToTheRegisteredHost() throws Exception {
        mvc.perform(get("http://localhost:8081/notes?x=1"))
                .andExpect(status().is3xxRedirection())
                .andExpect(header().string("Location", "http://127.0.0.1:8081/notes?x=1"));
    }

    @Test
    void onlyTheUsefulClaimsAreShownInOrder() {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("nonce", "n-1");
        claims.put("exp", 2);
        claims.put("sub", "alice");
        claims.put("at_hash", "abc");
        claims.put("amr", List.of("pwd", "otp"));
        Map<String, Object> shown = DemoRpApplication.displayClaims(claims);
        assertThat(shown.keySet()).containsExactly("sub", "amr", "exp");
    }

}
