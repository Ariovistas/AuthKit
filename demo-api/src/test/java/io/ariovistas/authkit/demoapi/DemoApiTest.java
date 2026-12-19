package io.ariovistas.authkit.demoapi;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.opaqueToken;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * The demo API on its own: which routes need a token, which need the notes.read scope, and the
 * audience check in front of introspection. A tiny in-process HTTP server stands in for AuthKit's
 * introspection endpoint, so these tests need no running issuer.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.MOCK)
class DemoApiTest {

    private static HttpServer fakeIssuer;
    private static final AtomicReference<String> NEXT_ANSWER = new AtomicReference<>();
    private static final AtomicReference<String> LAST_AUTHORIZATION = new AtomicReference<>();

    @BeforeAll
    static void startFakeIssuer() throws IOException {
        fakeIssuer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        fakeIssuer.createContext("/oauth2/introspect", exchange -> {
            LAST_AUTHORIZATION.set(exchange.getRequestHeaders().getFirst("Authorization"));
            byte[] body = NEXT_ANSWER.get().getBytes(StandardCharsets.UTF_8);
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

    @DynamicPropertySource
    static void issuer(DynamicPropertyRegistry registry) {
        registry.add("demo-api.introspection-uri",
                () -> "http://127.0.0.1:" + fakeIssuer.getAddress().getPort() + "/oauth2/introspect");
    }

    @Autowired
    WebApplicationContext context;

    @Autowired
    OpaqueTokenIntrospector introspector;

    MockMvc mvc;

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    }

    @Test
    void healthIsPublic() throws Exception {
        mvc.perform(get("/api/health")).andExpect(status().isOk()).andExpect(jsonPath("$.status").value("up"));
    }

    @Test
    void notesNeedAToken() throws Exception {
        mvc.perform(get("/api/notes")).andExpect(status().isUnauthorized());
    }

    @Test
    void notesNeedTheNotesReadScope() throws Exception {
        mvc.perform(get("/api/notes").with(opaqueToken().authorities(new SimpleGrantedAuthority("SCOPE_profile"))))
                .andExpect(status().isForbidden());
    }

    @Test
    void notesAreShownToTheTokenOwner() throws Exception {
        mvc.perform(get("/api/notes").with(opaqueToken()
                        .attributes(a -> a.put("sub", "alice"))
                        .authorities(new SimpleGrantedAuthority("SCOPE_notes.read"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.owner").value("alice"))
                .andExpect(jsonPath("$.notes.length()").value(2));
    }

    @Test
    void aTokenForThisApiIsAccepted() {
        NEXT_ANSWER.set("""
                {"active":true,"sub":"alice","aud":["authkit-demo-api"],"scope":"notes.read","client_id":"demo-rp"}""");
        assertThat(introspector.introspect("test-token-1").getName()).isEqualTo("alice");
        assertThat(LAST_AUTHORIZATION.get()).startsWith("Basic ");
    }

    @Test
    void aTokenMeantForAnotherApiIsRefused() {
        NEXT_ANSWER.set("""
                {"active":true,"sub":"alice","aud":["some-other-api"],"scope":"notes.read"}""");
        assertThatThrownBy(() -> introspector.introspect("test-token-2"))
                .isInstanceOf(BadOpaqueTokenException.class)
                .hasMessageContaining("not meant for this API");
    }

    @Test
    void aTokenWithNoAudienceIsRefused() {
        NEXT_ANSWER.set("""
                {"active":true,"sub":"alice","scope":"notes.read"}""");
        assertThatThrownBy(() -> introspector.introspect("test-token-3")).isInstanceOf(BadOpaqueTokenException.class);
    }

    @Test
    void anInactiveTokenIsRefused() {
        NEXT_ANSWER.set("{\"active\":false}");
        assertThatThrownBy(() -> introspector.introspect("test-token-4")).isInstanceOf(BadOpaqueTokenException.class);
    }
}
