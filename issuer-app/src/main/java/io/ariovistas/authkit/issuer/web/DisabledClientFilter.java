package io.ariovistas.authkit.issuer.web;

import io.ariovistas.authkit.issuer.audit.AuditLog;
import io.ariovistas.authkit.issuer.clients.ClientAdminService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Stops authorization requests for an app an administrator disabled, before anyone is asked to
 * sign in. The request is answered here (HTTP 400) and never redirected, because a disabled app's
 * redirect URI is not one AuthKit should keep sending people to.
 */
public class DisabledClientFilter extends OncePerRequestFilter {

    static final String ENDPOINT = "/oauth2/authorize";

    private final ClientAdminService clients;
    private final AuditLog audit;

    public DisabledClientFilter(ClientAdminService clients, AuditLog audit) {
        this.clients = clients;
        this.audit = audit;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !ENDPOINT.equals(request.getRequestURI().substring(request.getContextPath().length()));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String clientId = request.getParameter("client_id");
        if (clientId != null && clients.status(clientId).filter(s -> !"ACTIVE".equals(s)).isPresent()) {
            audit.record("authorize.refused", null, "client=" + clientId, "DENIED", "reason=client_disabled");
            response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
            response.setContentType(MediaType.TEXT_HTML_VALUE + ";charset=UTF-8");
            response.getWriter().write("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                    + "<title>App disabled</title><link rel=\"stylesheet\" href=\"/css/authkit.css\"></head>"
                    + "<body><main class=\"narrow\"><h1>This app is not available</h1><p class=\"lead\">An "
                    + "administrator has switched it off. You can close this page.</p></main></body></html>");
            return;
        }
        chain.doFilter(request, response);
    }
}
