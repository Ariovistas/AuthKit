package io.ariovistas.authkit.issuer.web;

import io.ariovistas.authkit.core.FixedWindowLimit;
import io.ariovistas.authkit.issuer.account.AccountRepository;
import io.ariovistas.authkit.issuer.audit.AuditLog;
import io.ariovistas.authkit.issuer.config.AuthKitProperties;
import io.ariovistas.authkit.issuer.ratelimit.RateLimiter;
import java.time.Clock;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.event.EventListener;
import org.springframework.core.Ordered;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AbstractAuthenticationFailureEvent;

@Configuration(proxyBeanMethods = false)
@EnableScheduling
public class WebConfig {

    @Bean
    SessionEpochFilter sessionEpochFilter(AccountRepository accounts, AuthKitProperties properties, Clock clock) {
        return new SessionEpochFilter(accounts, properties.sessionAbsoluteLifetime(), clock);
    }

    @Bean
    LoginThrottleFilter loginThrottleFilter(RateLimiter limiter, AuthKitProperties properties,
            io.ariovistas.authkit.issuer.audit.AuditLog audit) {
        return new LoginThrottleFilter(limiter, properties, audit);
    }

    @Bean
    TokenThrottleFilter tokenThrottleFilter(RateLimiter limiter, AuthKitProperties properties) {
        return new TokenThrottleFilter(limiter, properties);
    }

    /** These filters run inside the security chains only, not a second time as servlet filters. */
    @Bean
    FilterRegistrationBean<SessionEpochFilter> sessionEpochFilterRegistration(SessionEpochFilter filter) {
        return disabled(filter);
    }

    @Bean
    FilterRegistrationBean<LoginThrottleFilter> loginThrottleRegistration(LoginThrottleFilter filter) {
        return disabled(filter);
    }

    @Bean
    FilterRegistrationBean<TokenThrottleFilter> tokenThrottleRegistration(TokenThrottleFilter filter) {
        return disabled(filter);
    }

    /** The request id filter runs first, for every request. */
    @Bean
    FilterRegistrationBean<RequestIdFilter> requestIdFilter() {
        FilterRegistrationBean<RequestIdFilter> registration = new FilterRegistrationBean<>(new RequestIdFilter());
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
        return registration;
    }

    private static <T extends jakarta.servlet.Filter> FilterRegistrationBean<T> disabled(T filter) {
        FilterRegistrationBean<T> registration = new FilterRegistrationBean<>(filter);
        registration.setEnabled(false);
        return registration;
    }

    @Bean
    LoginFailureAudit loginFailureAudit(AuditLog audit, RateLimiter limiter, AuthKitProperties properties) {
        return new LoginFailureAudit(audit, limiter, properties);
    }

    /**
     * Records failed password sign-ins with one generic outcome (no reason that reveals account
     * state) and counts them against the account's failed-attempt limit.
     */
    public static class LoginFailureAudit {
        private final AuditLog audit;
        private final RateLimiter limiter;
        private final FixedWindowLimit limit;

        LoginFailureAudit(AuditLog audit, RateLimiter limiter, AuthKitProperties properties) {
            this.audit = audit;
            this.limiter = limiter;
            this.limit = new FixedWindowLimit(properties.limits().loginPerAccount(),
                    properties.limits().loginPerAccountWindow());
        }

        @EventListener
        public void onFailure(AbstractAuthenticationFailureEvent event) {
            if (event.getAuthentication() instanceof UsernamePasswordAuthenticationToken token) {
                String attempted = String.valueOf(token.getName());
                String shown = attempted.length() > 64 ? attempted.substring(0, 64) : attempted;
                audit.record("login.failed", shown, "method=pwd", "DENIED", null);
                limiter.hit(RateLimiter.Scope.LOGIN_ACCOUNT, attempted, limit);
            }
        }
    }
}
