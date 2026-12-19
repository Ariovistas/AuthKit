package io.ariovistas.authkit.issuer.web;

import io.ariovistas.authkit.issuer.account.Account;
import io.ariovistas.authkit.issuer.account.AccountRepository;
import io.ariovistas.authkit.issuer.audit.AuditLog;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.Serializable;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.stereotype.Component;

/**
 * Turns a checked password (and second factor) into a browser session. Three outcomes:
 * <ul>
 *   <li><b>full</b>: roles plus {@code AMR_*} authorities that say how the person signed in;</li>
 *   <li><b>pending</b>: the password was right but a code is still needed; the session holds only a
 *       short-lived note, nobody is signed in;</li>
 *   <li><b>restricted</b>: after a recovery code, or for an administrator who must set up an
 *       authenticator first. Such a session can only open the authenticator setup page.</li>
 * </ul>
 */
@Component
public class SignIn {

    public static final String PENDING_ATTRIBUTE = "authkit.pending_login";
    public static final String AUTH_TIME_ATTRIBUTE = "authkit.auth_time";
    public static final String RESTRICTED = "RESTRICTED";
    public static final String AMR_PREFIX = "AMR_";
    static final Duration PENDING_TTL = Duration.ofMinutes(5);

    /** A password that checked out, waiting for its second factor. */
    public record Pending(String login, int epoch, Instant at) implements Serializable {
    }

    private final AccountRepository accounts;
    private final AuditLog audit;
    private final Clock clock;
    private final SecurityContextRepository contexts = new HttpSessionSecurityContextRepository();
    private final RequestCache requestCache = new HttpSessionRequestCache();

    public SignIn(AccountRepository accounts, AuditLog audit, Clock clock) {
        this.accounts = accounts;
        this.audit = audit;
        this.clock = clock;
    }

    /** Signs the person in with every role. {@code methods} become the ID token's amr claim. */
    public void complete(HttpServletRequest request, HttpServletResponse response, Account account,
            List<String> methods) {
        List<GrantedAuthority> authorities = new ArrayList<>();
        account.roles().forEach(r -> authorities.add(new SimpleGrantedAuthority("ROLE_" + r)));
        methods.forEach(m -> authorities.add(new SimpleGrantedAuthority(AMR_PREFIX + m)));
        // Spring Security's factor authorities carry the sign-in time (the ID token's auth_time).
        Instant now = clock.instant();
        for (String m : methods) {
            authorities.add(("pwd".equals(m)
                    ? FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY)
                    : FactorGrantedAuthority.withFactor(m.toUpperCase(java.util.Locale.ROOT))).issuedAt(now).build());
        }
        establish(request, response, account, authorities);
        accounts.recordLogin(account.login(), clock.instant());
        audit.record("login.succeeded", account.login(), "method=" + String.join("+", methods), "SUCCESS", null);
    }

    /** A session that can only set up an authenticator. */
    public void restrict(HttpServletRequest request, HttpServletResponse response, Account account, String why) {
        establish(request, response, account, List.of(new SimpleGrantedAuthority(RESTRICTED)));
        audit.record("login.restricted", account.login(), "account=" + account.login(), "SUCCESS", "reason=" + why);
    }

    /** Password was right; nobody is signed in until the second factor checks out. */
    public void hold(HttpServletRequest request, HttpServletResponse response, Account account) {
        SecurityContextHolder.clearContext();
        contexts.saveContext(SecurityContextHolder.createEmptyContext(), request, response);
        request.getSession().setAttribute(PENDING_ATTRIBUTE,
                new Pending(account.login(), account.securityEpoch(), clock.instant()));
    }

    /** The pending sign-in of this session, if it is fresh and the account has not changed since. */
    public Account pending(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session == null || !(session.getAttribute(PENDING_ATTRIBUTE) instanceof Pending p)) {
            return null;
        }
        if (clock.instant().isAfter(p.at().plus(PENDING_TTL))) {
            session.removeAttribute(PENDING_ATTRIBUTE);
            return null;
        }
        Account account = accounts.findByLogin(p.login()).orElse(null);
        if (account == null || !account.status().canAuthenticate() || account.securityEpoch() != p.epoch()) {
            session.removeAttribute(PENDING_ATTRIBUTE);
            return null;
        }
        return account;
    }

    /** Where to go after signing in: the page that asked for it (an authorize request) or the account page. */
    public String target(HttpServletRequest request, HttpServletResponse response) {
        SavedRequest saved = requestCache.getRequest(request, response);
        if (saved != null) {
            requestCache.removeRequest(request, response);
            return saved.getRedirectUrl();
        }
        return "/account";
    }

    private void establish(HttpServletRequest request, HttpServletResponse response, Account account,
            List<GrantedAuthority> authorities) {
        HttpSession session = request.getSession();
        session.removeAttribute(PENDING_ATTRIBUTE);
        request.changeSessionId(); // new session id for every privilege change
        User principal = (User) User.withUsername(account.login()).password("").authorities(authorities).build();
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(principal, null, authorities));
        SecurityContextHolder.setContext(context);
        contexts.saveContext(context, request, response);
        request.getSession().setAttribute(SessionEpochFilter.EPOCH_ATTRIBUTE, account.securityEpoch());
        request.getSession().setAttribute(AUTH_TIME_ATTRIBUTE, clock.instant());
    }
}
