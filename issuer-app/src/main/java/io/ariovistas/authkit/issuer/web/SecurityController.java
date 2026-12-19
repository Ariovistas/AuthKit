package io.ariovistas.authkit.issuer.web;

import io.ariovistas.authkit.issuer.account.Account;
import io.ariovistas.authkit.issuer.account.AccountRepository;
import io.ariovistas.authkit.issuer.account.AccountService;
import io.ariovistas.authkit.issuer.mfa.QrCodes;
import io.ariovistas.authkit.issuer.mfa.RecoveryCodeService;
import io.ariovistas.authkit.issuer.mfa.TotpService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.security.Principal;
import java.util.List;
import java.util.Optional;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/** The person's own sign-in security: authenticator app, recovery codes and password. */
@Controller
public class SecurityController {

    static final String SETUP_SECRET = "authkit.totp_setup_secret";

    private final AccountRepository accounts;
    private final AccountService accountService;
    private final TotpService totp;
    private final RecoveryCodeService recoveryCodes;

    public SecurityController(AccountRepository accounts, AccountService accountService, TotpService totp,
            RecoveryCodeService recoveryCodes) {
        this.accounts = accounts;
        this.accountService = accountService;
        this.totp = totp;
        this.recoveryCodes = recoveryCodes;
    }

    @GetMapping("/account/security")
    public String page(Principal principal, Model model) {
        Account account = accounts.findByLogin(principal.getName()).orElseThrow();
        model.addAttribute("account", account);
        model.addAttribute("totp", totp.status(account));
        model.addAttribute("minLength", io.ariovistas.authkit.core.PasswordPolicy.MIN_LENGTH);
        return "security";
    }

    /** Shows a new secret and its QR code. The secret stays in the server-side session until confirmed. */
    @GetMapping("/account/security/setup")
    public String setup(Principal principal, Authentication authentication, HttpServletRequest request,
            Model model) {
        Account account = accounts.findByLogin(principal.getName()).orElseThrow();
        TotpService.Enrollment enrollment = totp.begin(account);
        request.getSession().setAttribute(SETUP_SECRET, enrollment.secret());
        model.addAttribute("secret", group(enrollment.secret()));
        model.addAttribute("qr", QrCodes.svg(enrollment.uri(), 4));
        model.addAttribute("restricted", isRestricted(authentication));
        model.addAttribute("required", request.getParameter("required") != null);
        model.addAttribute("recovery", request.getParameter("recovery") != null);
        return "setup";
    }

    @PostMapping("/account/security/setup")
    public String confirm(@RequestParam String code, Principal principal, Authentication authentication,
            HttpServletRequest request, Model model) {
        Account account = accounts.findByLogin(principal.getName()).orElseThrow();
        HttpSession session = request.getSession();
        String secret = (String) session.getAttribute(SETUP_SECRET);
        if (secret == null) {
            return "redirect:/account/security/setup";
        }
        Optional<List<String>> codes = totp.confirm(account, secret, code);
        if (codes.isEmpty()) {
            TotpService.Enrollment again = new TotpService.Enrollment(secret,
                    io.ariovistas.authkit.core.Totp.provisioningUri("AuthKit", account.login(),
                            io.ariovistas.authkit.core.Base32.decode(secret)));
            model.addAttribute("secret", group(secret));
            model.addAttribute("qr", QrCodes.svg(again.uri(), 4));
            model.addAttribute("restricted", isRestricted(authentication));
            model.addAttribute("error", "That code did not match. Check the time on your phone and try the next code.");
            return "setup";
        }
        session.removeAttribute(SETUP_SECRET);
        model.addAttribute("codes", codes.get());
        model.addAttribute("restricted", isRestricted(authentication));
        if (isRestricted(authentication)) {
            // A restricted session never becomes a full one: the person signs in again with the new app.
            session.invalidate();
        }
        return "recovery-codes";
    }

    @PostMapping("/account/security/recovery-codes")
    public String newRecoveryCodes(Principal principal, Model model, RedirectAttributes flash) {
        Account account = accounts.findByLogin(principal.getName()).orElseThrow();
        if (!totp.hasActive(account.id())) {
            flash.addFlashAttribute("error", "Set up an authenticator app first.");
            return "redirect:/account/security";
        }
        model.addAttribute("codes", recoveryCodes.issue(account));
        model.addAttribute("restricted", false);
        return "recovery-codes";
    }

    @PostMapping("/account/security/remove")
    public String remove(Principal principal, RedirectAttributes flash) {
        Account account = accounts.findByLogin(principal.getName()).orElseThrow();
        if (account.isPrivileged()) {
            flash.addFlashAttribute("error", "Administrators and auditors must keep an authenticator app.");
            return "redirect:/account/security";
        }
        totp.remove(account, account.login());
        flash.addFlashAttribute("message", "Authenticator app removed. Your recovery codes no longer work.");
        return "redirect:/account/security";
    }

    @PostMapping("/account/security/password")
    public String password(@RequestParam String current, @RequestParam String password,
            @RequestParam String confirmation, Principal principal, HttpServletRequest request,
            RedirectAttributes flash) {
        try {
            int epoch = accountService.changePassword(principal.getName(), current, password, confirmation);
            // This session carries on with the new epoch; every other session and app grant has ended.
            request.getSession().setAttribute(SessionEpochFilter.EPOCH_ATTRIBUTE, epoch);
            flash.addFlashAttribute("message", "Password changed. You were signed out everywhere else, "
                    + "and apps will ask you to sign in again.");
        } catch (AccountService.AccountException e) {
            flash.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/account/security";
    }

    static boolean isRestricted(Authentication authentication) {
        return authentication != null && authentication.getAuthorities().stream()
                .anyMatch(a -> SignIn.RESTRICTED.equals(a.getAuthority()));
    }

    static String group(String secret) {
        return secret.replaceAll("(.{4})(?!$)", "$1 ");
    }
}
