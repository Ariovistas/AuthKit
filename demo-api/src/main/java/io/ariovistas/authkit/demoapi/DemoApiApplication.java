package io.ariovistas.authkit.demoapi;

import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;
import org.springframework.security.oauth2.server.resource.introspection.SpringOpaqueTokenIntrospector;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * A tiny protected API for the demo. Every request's bearer token is checked at the issuer's
 * introspection endpoint (AuthKit tokens are opaque), and the API also checks that the token's
 * audience names this API before trusting it.
 */
@SpringBootApplication
@RestController
public class DemoApiApplication {

    public static void main(String[] args) {
        SpringApplication.run(DemoApiApplication.class, args);
    }

    @Bean
    SecurityFilterChain api(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/api/health").permitAll()
                        .requestMatchers("/api/notes").hasAuthority("SCOPE_notes.read")
                        .anyRequest().authenticated())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(csrf -> csrf.disable()) // stateless bearer-token API, no cookies
                .oauth2ResourceServer(resourceServer -> resourceServer.opaqueToken(opaque -> { }));
        return http.build();
    }

    /** Introspection, plus the audience check: a token minted for another API is refused here too. */
    @Bean
    OpaqueTokenIntrospector introspector(@Value("${demo-api.introspection-uri}") String introspectionUri,
            @Value("${demo-api.client-id}") String clientId, @Value("${demo-api.client-secret}") String secret,
            @Value("${demo-api.audience}") String audience) {
        OpaqueTokenIntrospector remote = SpringOpaqueTokenIntrospector
                .withIntrospectionUri(introspectionUri)
                .clientId(clientId)
                .clientSecret(secret)
                .build();
        return token -> {
            OAuth2AuthenticatedPrincipal principal = remote.introspect(token);
            Object aud = principal.getAttribute("aud");
            boolean forUs = aud instanceof List<?> list ? list.contains(audience) : audience.equals(aud);
            if (!forUs) {
                throw new BadOpaqueTokenException("Token is not meant for this API");
            }
            return principal;
        };
    }

    @GetMapping("/api/health")
    Map<String, String> health() {
        return Map.of("status", "up");
    }

    /** Synthetic notes, so the demo has something to show. */
    @GetMapping("/api/notes")
    Map<String, Object> notes(@AuthenticationPrincipal OAuth2AuthenticatedPrincipal principal) {
        String who = principal.getName();
        return Map.of(
                "owner", who,
                "notes", List.of(
                        Map.of("id", 1, "title", "Welcome, " + who, "body", "This came from the demo API."),
                        Map.of("id", 2, "title", "How you got here",
                                "body", "Your app sent an opaque token; the API asked AuthKit if it was valid.")));
    }
}
