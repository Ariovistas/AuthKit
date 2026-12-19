package io.ariovistas.authkit.demorp;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.oidc.web.logout.OidcClientInitiatedLogoutSuccessHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.client.web.client.OAuth2ClientHttpRequestInterceptor;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * The demo relying party: a server-side web app that signs people in with AuthKit using the
 * authorization code flow with PKCE, shows the ID token claims, calls the demo API with the
 * opaque access token (refreshing it when needed), and on sign-out revokes its refresh token and
 * ends the AuthKit session.
 */
@SpringBootApplication
public class DemoRpApplication {

    static final String REGISTRATION = "authkit";

    public static void main(String[] args) {
        SpringApplication.run(DemoRpApplication.class, args);
    }

    @Bean
    SecurityFilterChain web(HttpSecurity http, ClientRegistrationRepository registrations,
            OAuth2AuthorizedClientService authorizedClients, RestClient.Builder rest,
            @Value("${demo-rp.revocation-uri:}") String revocationUri) throws Exception {
        DefaultOAuth2AuthorizationRequestResolver resolver =
                new DefaultOAuth2AuthorizationRequestResolver(registrations, "/oauth2/authorization");
        resolver.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce());

        OidcClientInitiatedLogoutSuccessHandler endIssuerSession =
                new OidcClientInitiatedLogoutSuccessHandler(registrations);
        endIssuerSession.setPostLogoutRedirectUri("{baseUrl}/");
        RestClient plain = rest.build();

        http.authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/", "/css/**", "/error", "/favicon.ico").permitAll()
                        .anyRequest().authenticated())
                .oauth2Login(login -> login
                        .loginPage("/")
                        .authorizationEndpoint(endpoint -> endpoint.authorizationRequestResolver(resolver)))
                .logout(logout -> logout
                        // Revoke the refresh token at AuthKit before the local session goes away.
                        .addLogoutHandler((request, response, authentication) -> {
                            if (authentication == null) {
                                return;
                            }
                            OAuth2AuthorizedClient client = authorizedClients.loadAuthorizedClient(
                                    REGISTRATION, authentication.getName());
                            if (client != null && client.getRefreshToken() != null) {
                                revoke(plain, client.getClientRegistration(), revocationUri,
                                        client.getRefreshToken().getTokenValue());
                            }
                            authorizedClients.removeAuthorizedClient(REGISTRATION, authentication.getName());
                        })
                        .logoutSuccessHandler(endIssuerSession));
        return http.build();
    }

    private static void revoke(RestClient rest, ClientRegistration registration, String configuredUri,
            String refreshToken) {
        // Normally derived from the issuer; set demo-rp.revocation-uri when the app reaches the
        // issuer by another address than the browser does (the Docker Compose setup).
        String revocationUri = configuredUri != null && !configuredUri.isBlank() ? configuredUri
                : registration.getProviderDetails().getIssuerUri() + "/oauth2/revoke";
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("token", refreshToken);
        form.add("token_type_hint", "refresh_token");
        try {
            rest.post().uri(revocationUri)
                    .headers(headers -> headers.setBasicAuth(registration.getClientId(),
                            registration.getClientSecret()))
                    .body(form)
                    .retrieve()
                    .toBodilessEntity();
        } catch (RuntimeException ignored) {
            // Sign-out still completes; the token expires on its own.
        }
    }

    /** Calls the demo API with the signed-in user's access token, refreshing it if it expired. */
    @Bean
    RestClient demoApi(RestClient.Builder builder, OAuth2AuthorizedClientManager manager,
            @Value("${demo-rp.api-url}") String apiUrl) {
        OAuth2ClientHttpRequestInterceptor interceptor = new OAuth2ClientHttpRequestInterceptor(manager);
        interceptor.setClientRegistrationIdResolver(request -> REGISTRATION);
        return builder.baseUrl(apiUrl).requestInterceptor(interceptor).build();
    }

    /**
     * The registered redirect URI is http://127.0.0.1:8081/..., and cookies are per host. Visitors
     * who type localhost:8081 are sent to 127.0.0.1:8081 first so the sign-in round trip works.
     */
    @Component
    @Order(Ordered.HIGHEST_PRECEDENCE)
    static class CanonicalHostFilter extends OncePerRequestFilter {
        @Value("${demo-rp.canonical-host:127.0.0.1}")
        private String canonicalHost;

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                FilterChain chain) throws ServletException, IOException {
            if ("localhost".equalsIgnoreCase(request.getServerName()) && "GET".equals(request.getMethod())) {
                String query = request.getQueryString() == null ? "" : "?" + request.getQueryString();
                response.sendRedirect("http://" + canonicalHost + ":" + request.getServerPort()
                        + request.getRequestURI() + query);
                return;
            }
            chain.doFilter(request, response);
        }
    }

    static Map<String, Object> displayClaims(Map<String, Object> claims) {
        Map<String, Object> shown = new LinkedHashMap<>();
        for (String name : new String[] {"sub", "name", "iss", "aud", "amr", "auth_time", "iat", "exp"}) {
            if (claims.containsKey(name)) {
                shown.put(name, claims.get(name));
            }
        }
        return shown;
    }
}
