package io.ariovistas.authkit.issuer.web;

import io.ariovistas.authkit.core.FixedWindowLimit;
import io.ariovistas.authkit.issuer.audit.AuditLog;
import io.ariovistas.authkit.issuer.config.AuthKitProperties;
import io.ariovistas.authkit.issuer.ratelimit.RateLimiter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Slows password guessing (plan C016). Every POST to /login counts against the caller's address;
 * failed attempts count against the account (see {@code WebConfig.LoginFailureAudit}). When either
 * is spent the form answers with the same generic message, without checking the password.
 * The address is the socket peer: forwarded headers are not trusted here.
 */
public class LoginThrottleFilter extends OncePerRequestFilter {

    private final RateLimiter limiter;
    private final AuthKitProperties.Limits limits;
    private final AuditLog audit;

    public LoginThrottleFilter(RateLimiter limiter, AuthKitProperties properties, AuditLog audit) {
        this.limiter = limiter;
        this.limits = properties.limits();
        this.audit = audit;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !("POST".equals(request.getMethod()) && "/login".equals(request.getServletPath()));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        FixedWindowLimit source = new FixedWindowLimit(limits.loginPerSource(), limits.loginPerSourceWindow());
        FixedWindowLimit account = new FixedWindowLimit(limits.loginPerAccount(), limits.loginPerAccountWindow());
        String login = request.getParameter("username");
        boolean sourceOk = limiter.hit(RateLimiter.Scope.LOGIN_SOURCE, request.getRemoteAddr(), source).allowed();
        boolean accountOk = login == null || limiter.wouldAllow(RateLimiter.Scope.LOGIN_ACCOUNT, login, account);
        if (!sourceOk || !accountOk) {
            String login1 = login == null ? null : login.strip().toLowerCase(java.util.Locale.ROOT);
            audit.record("login.throttled", login1, login1 == null ? "login" : "account=" + login1, "DENIED",
                    sourceOk ? "limit=account" : "limit=source");
            response.sendRedirect(request.getContextPath() + "/login?throttled");
            return;
        }
        chain.doFilter(request, response);
    }
}
