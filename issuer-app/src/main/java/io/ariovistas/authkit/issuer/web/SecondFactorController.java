package io.ariovistas.authkit.issuer.web;

import io.ariovistas.authkit.core.FixedWindowLimit;
import io.ariovistas.authkit.issuer.account.Account;
import io.ariovistas.authkit.issuer.audit.AuditLog;
import io.ariovistas.authkit.issuer.config.AuthKitProperties;
import io.ariovistas.authkit.issuer.mfa.RecoveryCodeService;
import io.ariovistas.authkit.issuer.mfa.TotpService;
import io.ariovistas.authkit.issuer.ratelimit.RateLimiter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.List;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/** The second step of signing in: a code from the authenticator app, or a recovery code. */
@Controller
public class SecondFactorController {

    private final SignIn signIn;
    private final TotpService totp;
    private final RecoveryCodeService recoveryCodes;
    private final RateLimiter limiter;
    private final AuditLog audit;
    private final FixedWindowLimit limit;

    public SecondFactorController(SignIn signIn, TotpService totp, RecoveryCodeService recoveryCodes,
            RateLimiter limiter, AuditLog audit, AuthKitProperties properties) {
        this.signIn = signIn;
        this.totp = totp;
        this.recoveryCodes = recoveryCodes;
        this.limiter = limiter;
        this.audit = audit;
        this.limit = new FixedWindowLimit(properties.limits().secondFactorPerAccount(),
                properties.limits().secondFactorPerAccountWindow());
    }

    @GetMapping("/login/verify")
    public String page(HttpServletRequest request, Model model) {
        Account account = signIn.pending(request);
        if (account == null) {
            return "redirect:/login?expired";
        }
        model.addAttribute("login", account.login());
        return "verify";
    }

    @PostMapping("/login/verify")
    public String verify(@RequestParam String code, HttpServletRequest request, HttpServletResponse response,
            Model model) {
        Account account = signIn.pending(request);
        if (account == null) {
            return "redirect:/login?expired";
        }
        if (!limiter.hit(RateLimiter.Scope.SECOND_FACTOR, account.login(), limit).allowed()) {
            return failed(model, account, "Too many attempts. Wait a few minutes, then try again.");
        }
        if (!totp.verify(account, code)) {
            audit.record("login.second_factor_failed", account.login(), "method=otp", "DENIED", null);
            return failed(model, account, "That code did not work. Codes change every 30 seconds and work once.");
        }
        limiter.reset(RateLimiter.Scope.SECOND_FACTOR, account.login());
        signIn.complete(request, response, account, List.of("pwd", "otp"));
        return "redirect:" + signIn.target(request, response);
    }

    @PostMapping("/login/recovery")
    public String recovery(@RequestParam String code, HttpServletRequest request, HttpServletResponse response,
            Model model) {
        Account account = signIn.pending(request);
        if (account == null) {
            return "redirect:/login?expired";
        }
        if (!limiter.hit(RateLimiter.Scope.SECOND_FACTOR, account.login(), limit).allowed()) {
            return failed(model, account, "Too many attempts. Wait a few minutes, then try again.");
        }
        if (!recoveryCodes.consume(account, code)) {
            audit.record("login.second_factor_failed", account.login(), "method=recovery", "DENIED", null);
            return failed(model, account, "That recovery code did not work. Each code works once.");
        }
        audit.record("mfa.recovery_code_used", account.login(), "account=" + account.login(), "SUCCESS",
                "left=" + recoveryCodes.remaining(account.id()));
        signIn.restrict(request, response, account, "recovery_code");
        return "redirect:/account/security/setup?recovery";
    }

    private String failed(Model model, Account account, String message) {
        model.addAttribute("login", account.login());
        model.addAttribute("error", message);
        return "verify";
    }
}
