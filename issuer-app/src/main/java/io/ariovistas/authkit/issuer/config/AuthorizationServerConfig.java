package io.ariovistas.authkit.issuer.config;

import io.ariovistas.authkit.core.TokenDigester;
import io.ariovistas.authkit.issuer.account.AccountRepository;
import io.ariovistas.authkit.issuer.audit.AuditLog;
import io.ariovistas.authkit.issuer.token.AudienceRestrictedIntrospectionProvider;
import io.ariovistas.authkit.issuer.token.DigestTokenStore;
import io.ariovistas.authkit.issuer.token.FamilyRepository;
import io.ariovistas.authkit.issuer.token.GrantRevoker;
import io.ariovistas.authkit.issuer.token.LifecycleAuthorizationService;
import io.ariovistas.authkit.issuer.token.LocalOpaqueTokenIntrospector;
import io.ariovistas.authkit.issuer.token.OpaqueAccessTokenDecoder;
import io.ariovistas.authkit.issuer.clients.ClientAdminService;
import io.ariovistas.authkit.issuer.web.LoginThrottleFilter;
import io.ariovistas.authkit.issuer.web.PasswordStepHandler;
import io.ariovistas.authkit.issuer.web.SignIn;
import io.ariovistas.authkit.issuer.web.TokenThrottleFilter;
import java.util.function.Consumer;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationValidator;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;
import io.ariovistas.authkit.issuer.web.SessionEpochFilter;
import java.time.Clock;
import java.util.Map;
import java.util.LinkedHashMap;
import java.util.List;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.NoOpPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenIntrospectionAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.transaction.PlatformTransactionManager;

/**
 * Two security filter chains: the OAuth 2.0 / OIDC protocol endpoints (framework-provided, with
 * AuthKit's store plugged in) and the browser pages (login, invitations, account, admin).
 */
@Configuration(proxyBeanMethods = false)
public class AuthorizationServerConfig {

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    TokenDigester tokenDigester(AuthKitProperties properties) {
        return TokenDigester.fromBase64(properties.tokenDigestKey());
    }

    /** Argon2id for new hashes (Spring Security's v5.8 defaults, via BouncyCastle). */
    @Bean
    @SuppressWarnings("deprecation")
    PasswordEncoder passwordEncoder() {
        String id = "argon2@SpringSecurity_v5_8";
        Map<String, PasswordEncoder> encoders = Map.of(
                id, Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8(),
                // Only used for the "no password" placeholder of disabled or invited accounts.
                "noop", NoOpPasswordEncoder.getInstance());
        return new DelegatingPasswordEncoder(id, encoders);
    }

    @Bean
    RegisteredClientRepository registeredClientRepository(JdbcOperations jdbc) {
        return new JdbcRegisteredClientRepository(jdbc);
    }

    @Bean
    DigestTokenStore digestTokenStore(JdbcOperations jdbc, RegisteredClientRepository clients) {
        return new DigestTokenStore(jdbc, clients);
    }

    @Bean
    OAuth2AuthorizationService authorizationService(DigestTokenStore store, FamilyRepository families,
            AccountRepository accounts, RegisteredClientRepository clients, GrantRevoker revoker, AuditLog audit,
            TokenDigester digester, PlatformTransactionManager transactionManager, Clock clock,
            AuthKitProperties properties) {
        return new LifecycleAuthorizationService(store, families, accounts, clients, revoker, audit, digester,
                new TransactionTemplate(transactionManager), clock, properties.familyAbsoluteLifetime());
    }

    @Bean
    OpaqueTokenIntrospector localOpaqueTokenIntrospector(OAuth2AuthorizationService authorizationService) {
        return new LocalOpaqueTokenIntrospector(authorizationService);
    }

    @Bean
    AuthorizationServerSettings authorizationServerSettings(AuthKitProperties properties) {
        String issuer = properties.issuer().toString();
        return AuthorizationServerSettings.builder()
                .issuer(issuer.endsWith("/") ? issuer.substring(0, issuer.length() - 1) : issuer)
                .build();
    }

    @Bean
    OAuth2AuthorizationConsentService authorizationConsentService(JdbcOperations jdbc,
            RegisteredClientRepository clients) {
        return new JdbcOAuth2AuthorizationConsentService(jdbc, clients);
    }

    private static final List<String> SUPPORTED_GRANTS = List.of("authorization_code", "refresh_token");
    private static final List<String> BASIC = List.of("client_secret_basic");

    @Bean
    @Order(1)
    SecurityFilterChain protocolEndpoints(HttpSecurity http, OpaqueTokenIntrospector localIntrospector,
            SessionEpochFilter sessionEpochFilter, AccountRepository accounts, ClientAdminService clientAdmin,
            TokenThrottleFilter tokenThrottle, io.ariovistas.authkit.issuer.audit.AuditLog audit) throws Exception {
        http.oauth2AuthorizationServer(authorizationServer -> {
            http.securityMatcher(authorizationServer.getEndpointsMatcher());
            authorizationServer
                    .oidc(oidc -> oidc
                            .userInfoEndpoint(userInfo -> userInfo.userInfoMapper(
                                    context -> userInfo(accounts, context)))
                            // Advertise only what this beta actually supports.
                            .providerConfigurationEndpoint(metadata -> metadata.providerConfigurationCustomizer(
                                    builder -> builder
                                            .grantTypes(types -> types.retainAll(SUPPORTED_GRANTS))
                                            .tokenEndpointAuthenticationMethods(m -> m.retainAll(BASIC))
                                            .tokenRevocationEndpointAuthenticationMethods(m -> m.retainAll(BASIC))
                                            .tokenIntrospectionEndpointAuthenticationMethods(m -> m.retainAll(BASIC))
                                            .claims(claims -> claims.remove("dpop_signing_alg_values_supported")))))
                    .authorizationEndpoint(authorization -> authorization
                            .consentPage("/oauth2/consent")
                            .authenticationProviders(providers -> providers.forEach(provider -> {
                                if (provider instanceof OAuth2AuthorizationCodeRequestAuthenticationProvider p) {
                                    p.setAuthenticationValidator(new OAuth2AuthorizationCodeRequestAuthenticationValidator()
                                            .andThen(activeClientsOnly(clientAdmin)));
                                }
                            })))
                    .tokenIntrospectionEndpoint(introspection -> introspection.authenticationProviders(providers ->
                            providers.replaceAll(provider -> provider instanceof OAuth2TokenIntrospectionAuthenticationProvider
                                    ? new AudienceRestrictedIntrospectionProvider(provider) : provider)));
        });
        http.authorizeHttpRequests(authorize -> authorize.anyRequest().access(fullSessionsOnly()))
                .addFilterAfter(sessionEpochFilter, SecurityContextHolderFilter.class)
                .addFilterBefore(tokenThrottle, BasicAuthenticationFilter.class)
                // A disabled app is refused before anyone is asked to sign in.
                .addFilterBefore(new io.ariovistas.authkit.issuer.web.DisabledClientFilter(clientAdmin, audit),
                        BasicAuthenticationFilter.class)
                // Browsers that are not signed in go to the login page; API clients get a 401.
                .exceptionHandling(exceptions -> exceptions.defaultAuthenticationEntryPointFor(
                        new LoginUrlAuthenticationEntryPoint("/login"),
                        new MediaTypeRequestMatcher(MediaType.TEXT_HTML)))
                // UserInfo accepts AuthKit's opaque access tokens, looked up locally in the store.
                .oauth2ResourceServer(resourceServer -> resourceServer.jwt(
                        jwt -> jwt.decoder(new OpaqueAccessTokenDecoder(localIntrospector))));
        return http.build();
    }

    @Bean
    @Order(2)
    SecurityFilterChain browserPages(HttpSecurity http, SessionEpochFilter sessionEpochFilter,
            PasswordStepHandler passwordStep, LoginThrottleFilter loginThrottle) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/login", "/login/verify", "/login/recovery", "/invite", "/css/**",
                                "/img/**", "/error", "/favicon.ico", "/actuator/health", "/actuator/health/**")
                        .permitAll()
                        .requestMatchers("/actuator/prometheus").access(loopbackOnly())
                        // A restricted session (recovery code, or an admin who must set up an app) can only do this.
                        .requestMatchers("/account/security/setup").hasAnyAuthority(SignIn.RESTRICTED, "ROLE_USER")
                        .requestMatchers(org.springframework.http.HttpMethod.GET, "/admin", "/admin/**")
                        .hasAnyRole("ADMIN", "AUDITOR")
                        .requestMatchers("/admin/**").hasRole("ADMIN")
                        .anyRequest().hasRole("USER"))
                .addFilterAfter(sessionEpochFilter, SecurityContextHolderFilter.class)
                .addFilterBefore(loginThrottle, UsernamePasswordAuthenticationFilter.class)
                .formLogin(form -> form.loginPage("/login").successHandler(passwordStep).permitAll())
                .logout(logout -> logout.logoutSuccessUrl("/login?logout"))
                .sessionManagement(session -> session.sessionFixation(fixation -> fixation.changeSessionId()))
                .headers(headers -> headers
                        .contentSecurityPolicy(csp -> csp.policyDirectives(
                                "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; "
                                        + "form-action 'self' http: https:"))
                        .referrerPolicy(referrer -> referrer.policy(
                                ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER)));
        return http.build();
    }

    /** Protocol endpoints refuse restricted sessions: a recovery code alone never authorizes an app. */
    static AuthorizationManager<RequestAuthorizationContext> fullSessionsOnly() {
        return (authentication, context) -> {
            var auth = authentication.get();
            boolean ok = auth != null && auth.isAuthenticated()
                    && !(auth instanceof org.springframework.security.authentication.AnonymousAuthenticationToken)
                    && auth.getAuthorities().stream().noneMatch(a -> SignIn.RESTRICTED.equals(a.getAuthority()));
            return new AuthorizationDecision(ok);
        };
    }

    /** Metrics are for the local scraper only (put a sidecar or a network policy in front in production). */
    static AuthorizationManager<RequestAuthorizationContext> loopbackOnly() {
        return (authentication, context) -> {
            String addr = context.getRequest().getRemoteAddr();
            return new AuthorizationDecision("127.0.0.1".equals(addr) || "0:0:0:0:0:0:0:1".equals(addr)
                    || "::1".equals(addr));
        };
    }

    /** A disabled app cannot start a sign-in; the error goes back to its (already validated) redirect URI. */
    static Consumer<OAuth2AuthorizationCodeRequestAuthenticationContext> activeClientsOnly(ClientAdminService clients) {
        return context -> {
            String clientId = context.getRegisteredClient().getClientId();
            if (!"ACTIVE".equals(clients.status(clientId).orElse("ACTIVE"))) {
                throw new OAuth2AuthorizationCodeRequestAuthenticationException(
                        new OAuth2Error("unauthorized_client", "This app has been disabled by an administrator.", null),
                        context.getAuthentication());
            }
        };
    }

    /** UserInfo: sub always; name and preferred_username only when the token has the profile scope. */
    private static OidcUserInfo userInfo(AccountRepository accounts, OidcUserInfoAuthenticationContext context) {
        String login = context.getAuthorization().getPrincipalName();
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("sub", login);
        if (context.getAccessToken().getScopes().contains("profile")) {
            accounts.findByLogin(login).ifPresent(account -> {
                claims.put("preferred_username", account.login());
                if (account.displayName() != null) {
                    claims.put("name", account.displayName());
                }
            });
        }
        return new OidcUserInfo(claims);
    }
}
