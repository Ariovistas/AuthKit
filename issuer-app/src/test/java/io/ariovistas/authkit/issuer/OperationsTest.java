package io.ariovistas.authkit.issuer;

import static org.assertj.core.api.Assertions.assertThat;

import io.ariovistas.authkit.walkthrough.AuthKitClient;
import io.ariovistas.authkit.walkthrough.Browser;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/** Health, metrics and the public OpenID metadata (plan C017 and C018). */
class OperationsTest extends IssuerTestBase {

    @Test
    void healthIsUpAndShowsNoDetails() {
        HttpResponse<String> health = new Browser().get(ISSUER + "/actuator/health");
        assertThat(health.statusCode()).isEqualTo(200);
        assertThat(health.body()).contains("\"status\":\"UP\"").doesNotContain("authkit").doesNotContain("db");
        assertThat(new Browser().get(ISSUER + "/actuator/health/liveness").statusCode()).isEqualTo(200);
        assertThat(new Browser().get(ISSUER + "/actuator/health/readiness").statusCode()).isEqualTo(200);
    }

    @Test
    void prometheusMetricsIncludeSecurityEvents() {
        signIn(rp, io.ariovistas.authkit.walkthrough.DemoAccounts.BOB);
        HttpResponse<String> metrics = new Browser().get(ISSUER + "/actuator/prometheus");
        assertThat(metrics.statusCode()).isEqualTo(200);
        assertThat(metrics.body()).contains("authkit_security_events_total{")
                .contains("type=\"login.succeeded\"").contains("jvm_memory_used_bytes");
    }

    @Test
    void otherActuatorEndpointsAreNotExposed() {
        assertThat(new Browser().get(ISSUER + "/actuator/env").statusCode()).isIn(302, 401, 403, 404);
        assertThat(new Browser().get(ISSUER + "/actuator/beans").statusCode()).isIn(302, 401, 403, 404);
    }

    @Test
    void discoveryDescribesACodeOnlyIssuer() {
        JsonNode discovery = AuthKitClient.json(new Browser().get(ISSUER + "/.well-known/openid-configuration").body());
        assertThat(discovery.path("issuer").asString()).isEqualTo(ISSUER);
        assertThat(discovery.path("grant_types_supported").toString()).contains("authorization_code")
                .contains("refresh_token").doesNotContain("password").doesNotContain("implicit");
        assertThat(discovery.path("code_challenge_methods_supported").toString()).isEqualTo("[\"S256\"]");
        assertThat(discovery.path("jwks_uri").asString()).isEqualTo(ISSUER + "/oauth2/jwks");
    }

    @Test
    void theJwksNeverContainsPrivateKeyMaterial() {
        JsonNode jwks = AuthKitClient.json(new Browser().get(ISSUER + "/oauth2/jwks").body());
        assertThat(jwks.path("keys").size()).isPositive();
        for (JsonNode key : jwks.path("keys")) {
            assertThat(key.has("d")).isFalse();
            assertThat(key.has("p")).isFalse();
            assertThat(key.path("kid").asString()).startsWith("ak-");
            assertThat(key.path("use").asString()).isEqualTo("sig");
        }
    }

    @Test
    void theRequestIdIsStoredWithAuditEvents() {
        Browser max = console(io.ariovistas.authkit.walkthrough.DemoAccounts.MAX);
        max.get(ISSUER + "/admin/audit/export?format=jsonl");
        JsonNode events = auditEvents("audit.exported");
        assertThat(events.get(0).path("requestId").asString()).isNotBlank();
    }
}
