package io.ariovistas.authkit.issuer.web;

import io.ariovistas.authkit.core.FixedWindowLimit;
import io.ariovistas.authkit.issuer.config.AuthKitProperties;
import io.ariovistas.authkit.issuer.ratelimit.RateLimiter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Caps token endpoint calls per client (plan C016). The client id comes from the Basic
 * Authorization header before the secret is checked, so a flood of bad secrets is capped too.
 * Over the cap the answer is 429 with Retry-After and an OAuth-style error body.
 */
public class TokenThrottleFilter extends OncePerRequestFilter {

    private final RateLimiter limiter;
    private final FixedWindowLimit limit;

    public TokenThrottleFilter(RateLimiter limiter, AuthKitProperties properties) {
        this.limiter = limiter;
        this.limit = new FixedWindowLimit(properties.limits().tokenPerClient(),
                properties.limits().tokenPerClientWindow());
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !("POST".equals(request.getMethod()) && "/oauth2/token".equals(request.getServletPath()));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String clientId = basicClientId(request.getHeader("Authorization"));
        if (clientId != null) {
            FixedWindowLimit.Decision decision = limiter.hit(RateLimiter.Scope.TOKEN_CLIENT, clientId, limit);
            if (!decision.allowed()) {
                response.setStatus(429);
                response.setHeader("Retry-After", String.valueOf(Math.max(1, decision.retryAfter().toSeconds())));
                response.setContentType("application/json");
                response.getWriter().write("{\"error\":\"slow_down\",\"error_description\":"
                        + "\"Too many token requests for this client; try again later.\"}");
                return;
            }
        }
        chain.doFilter(request, response);
    }

    static String basicClientId(String header) {
        if (header == null || !header.regionMatches(true, 0, "Basic ", 0, 6)) {
            return null;
        }
        try {
            String decoded = new String(Base64.getDecoder().decode(header.substring(6).strip()), StandardCharsets.UTF_8);
            int colon = decoded.indexOf(':');
            String id = colon < 0 ? decoded : decoded.substring(0, colon);
            id = java.net.URLDecoder.decode(id, StandardCharsets.UTF_8);
            return id.isBlank() || id.length() > 100 ? null : id;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
