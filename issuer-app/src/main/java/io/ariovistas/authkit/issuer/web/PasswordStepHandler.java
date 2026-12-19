package io.ariovistas.authkit.issuer.web;

import io.ariovistas.authkit.issuer.account.Account;
import io.ariovistas.authkit.issuer.account.AccountRepository;
import io.ariovistas.authkit.issuer.config.AuthKitProperties;
import io.ariovistas.authkit.issuer.mfa.TotpService;
import io.ariovistas.authkit.issuer.ratelimit.RateLimiter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

/**
 * Runs after the password check. With an authenticator the person is asked for a code; an
 * administrator or auditor without one is sent to set one up (when policy requires it); everyone
 * else is signed in.
 */
@Component
public class PasswordStepHandler implements AuthenticationSuccessHandler {

    private final AccountRepository accounts;
    private final TotpService totp;
    private final SignIn signIn;
    private final RateLimiter limiter;
    private final AuthKitProperties properties;

    public PasswordStepHandler(AccountRepository accounts, TotpService totp, SignIn signIn, RateLimiter limiter,
            AuthKitProperties properties) {
        this.accounts = accounts;
        this.totp = totp;
        this.signIn = signIn;
        this.limiter = limiter;
        this.properties = properties;
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
            Authentication authentication) throws IOException {
        Account account = accounts.findByLogin(authentication.getName()).orElseThrow();
        limiter.reset(RateLimiter.Scope.LOGIN_ACCOUNT, account.login());
        if (totp.hasActive(account.id())) {
            signIn.hold(request, response, account);
            response.sendRedirect(request.getContextPath() + "/login/verify");
        } else if (account.isPrivileged() && properties.mfa().requiredForAdmins()) {
            signIn.restrict(request, response, account, "mfa_setup_required");
            response.sendRedirect(request.getContextPath() + "/account/security/setup?required");
        } else {
            signIn.complete(request, response, account, List.of("pwd"));
            response.sendRedirect(signIn.target(request, response));
        }
    }
}
