package io.ariovistas.authkit.issuer.web;

import io.ariovistas.authkit.issuer.account.Account;
import io.ariovistas.authkit.issuer.account.AccountRepository;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.util.Optional;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Ends issuer browser sessions that belong to an older security epoch. When an account is
 * disabled (or reactivated) its epoch changes, so every existing session is dropped on its next
 * request, including one that is about to authorize a client. Sessions also end once they are
 * older than {@code authkit.session-absolute-lifetime}.
 */
public class SessionEpochFilter extends OncePerRequestFilter {

    public static final String EPOCH_ATTRIBUTE = "authkit.security_epoch";

    private final AccountRepository accounts;
    private final java.time.Duration absoluteLifetime;
    private final java.time.Clock clock;

    public SessionEpochFilter(AccountRepository accounts, java.time.Duration absoluteLifetime, java.time.Clock clock) {
        this.accounts = accounts;
        this.absoluteLifetime = absoluteLifetime;
        this.clock = clock;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        HttpSession session = request.getSession(false);
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (session != null && authentication != null && authentication.isAuthenticated()
                && !(authentication instanceof AnonymousAuthenticationToken)
                && authentication.getPrincipal() instanceof UserDetails user) {
            Object epoch = session.getAttribute(EPOCH_ATTRIBUTE);
            Optional<Account> account = accounts.findByLogin(user.getUsername());
            boolean stale = account.isEmpty() || !account.get().status().canAuthenticate()
                    || !(epoch instanceof Integer e) || e != account.get().securityEpoch()
                    || tooOld(session.getAttribute(SignIn.AUTH_TIME_ATTRIBUTE));
            if (stale) {
                session.invalidate();
                SecurityContextHolder.clearContext();
            }
        }
        chain.doFilter(request, response);
    }

    /** Sessions end after the absolute lifetime, however active they are (plan C008). */
    private boolean tooOld(Object authTime) {
        return !(authTime instanceof java.time.Instant at) || clock.instant().isAfter(at.plus(absoluteLifetime));
    }
}
