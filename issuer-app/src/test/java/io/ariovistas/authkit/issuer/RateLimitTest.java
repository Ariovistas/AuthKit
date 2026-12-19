package io.ariovistas.authkit.issuer;

import static org.assertj.core.api.Assertions.assertThat;

import io.ariovistas.authkit.walkthrough.AuthKitClient;
import io.ariovistas.authkit.walkthrough.Browser;
import io.ariovistas.authkit.walkthrough.DemoAccounts;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.http.HttpResponse;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** Throttling with deliberately tiny limits, in an issuer of its own (plan C016). */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT)
@ActiveProfiles("demo")
class RateLimitTest {

    static final int PORT = freePort();
    static final String ISSUER = "http://localhost:" + PORT;

    @DynamicPropertySource
    static void issuer(DynamicPropertyRegistry registry) {
        registry.add("server.port", () -> PORT);
        registry.add("authkit.issuer", () -> ISSUER);
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:rate-limits;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;"
                + "DEFAULT_NULL_ORDERING=HIGH;DB_CLOSE_DELAY=-1");
        registry.add("authkit.limits.login-per-source", () -> 4);
        registry.add("authkit.limits.token-per-client", () -> 3);
    }

    @Test
    void oneAddressCannotKeepPostingTheLoginForm() {
        String last = "";
        for (int i = 0; i < 5; i++) {
            Browser browser = new Browser();
            String csrf = Browser.csrfToken(browser.get(ISSUER + "/login").body());
            last = browser.postForm(ISSUER + "/login", Map.of("username", DemoAccounts.BOB.login(), "password",
                    DemoAccounts.BOB.password(), "_csrf", csrf)).headers().firstValue("Location").orElse("");
        }
        assertThat(last).as("even the right password is not checked").endsWith("/login?throttled");
        Browser browser = new Browser();
        String page = browser.get(ISSUER + "/login?throttled").body();
        assertThat(page).contains("Too many");
    }

    @Test
    void aClientThatCallsTheTokenEndpointTooOftenIsToldToSlowDown() {
        AuthKitClient app = new AuthKitClient(ISSUER, "authkit-demo-api", DemoAccounts.API_SECRET,
                "http://127.0.0.1:1/unused");
        HttpResponse<String> last = null;
        for (int i = 0; i < 4; i++) {
            last = new Browser().postForm(ISSUER + "/oauth2/token", Map.of("grant_type", "refresh_token",
                    "refresh_token", "not-a-real-token"), new String[] {"authkit-demo-api", DemoAccounts.API_SECRET});
        }
        assertThat(last.statusCode()).isEqualTo(429);
        assertThat(last.headers().firstValue("Retry-After")).isPresent();
        assertThat(AuthKitClient.json(last.body()).path("error").asString()).isEqualTo("slow_down");
        assertThat(app.issuer()).isEqualTo(ISSUER);
    }

    private static int freePort() {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
