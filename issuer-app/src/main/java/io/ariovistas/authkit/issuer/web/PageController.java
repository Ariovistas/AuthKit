package io.ariovistas.authkit.issuer.web;

import io.ariovistas.authkit.core.RevocationReason;
import io.ariovistas.authkit.issuer.account.Account;
import io.ariovistas.authkit.issuer.account.AccountRepository;
import io.ariovistas.authkit.issuer.account.AccountService;
import io.ariovistas.authkit.issuer.audit.AuditLog;
import io.ariovistas.authkit.issuer.config.AuthKitProperties;
import io.ariovistas.authkit.issuer.token.FamilyRepository;
import io.ariovistas.authkit.issuer.token.GrantRevoker;
import java.security.Principal;
import java.util.Optional;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/** Server-rendered pages: login, invitation, the user's account page and the admin console. */
@Controller
public class PageController {

    private final AccountService accountService;
    private final AccountRepository accounts;
    private final FamilyRepository families;
    private final GrantRevoker revoker;
    private final AuditLog audit;
    private final AuthKitProperties properties;
    private final io.ariovistas.authkit.issuer.mfa.TotpService totp;
    private final org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository registeredClients;
    private final org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService consents;
    private final org.springframework.jdbc.core.simple.JdbcClient jdbc;

    public PageController(AccountService accountService, AccountRepository accounts, FamilyRepository families,
            GrantRevoker revoker, AuditLog audit, AuthKitProperties properties,
            io.ariovistas.authkit.issuer.mfa.TotpService totp,
            org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository registeredClients,
            org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService consents,
            org.springframework.jdbc.core.simple.JdbcClient jdbc) {
        this.totp = totp;
        this.registeredClients = registeredClients;
        this.consents = consents;
        this.jdbc = jdbc;
        this.accountService = accountService;
        this.accounts = accounts;
        this.families = families;
        this.revoker = revoker;
        this.audit = audit;
        this.properties = properties;
    }

    @GetMapping("/")
    public String home() {
        return "redirect:/account";
    }

    @GetMapping("/login")
    public String login(jakarta.servlet.http.HttpServletRequest request, Model model) {
        model.addAttribute("throttled", request.getParameter("throttled") != null);
        return "login";
    }

    // ---------------------------------------------------------------- invitations

    @GetMapping("/invite")
    public String invitation(@RequestParam(required = false) String token, Model model) {
        Optional<String> login = accountService.pendingInvitationLogin(token);
        model.addAttribute("token", token);
        model.addAttribute("login", login.orElse(null));
        return "invite";
    }

    @PostMapping("/invite")
    public String acceptInvitation(@RequestParam String token, @RequestParam String password,
            @RequestParam String confirmation, Model model) {
        try {
            String login = accountService.acceptInvitation(token, password, confirmation);
            model.addAttribute("activated", login);
            return "invite";
        } catch (AccountService.AccountException e) {
            model.addAttribute("token", token);
            model.addAttribute("login", accountService.pendingInvitationLogin(token).orElse(null));
            model.addAttribute("error", e.getMessage());
            return "invite";
        }
    }

    // ---------------------------------------------------------------- account page

    @GetMapping("/account")
    public String account(Principal principal, Model model) {
        Account account = accounts.findByLogin(principal.getName()).orElseThrow();
        model.addAttribute("account", account);
        model.addAttribute("grants", families.grantsForLogin(account.login(), 25));
        model.addAttribute("totp", totp.status(account));
        model.addAttribute("allowedApps", jdbc.sql("""
                SELECT c.registered_client_id, r.client_name, c.authorities FROM oauth2_authorization_consent c
                JOIN oauth2_registered_client r ON r.id = c.registered_client_id
                WHERE c.principal_name = :login ORDER BY r.client_name""")
                .param("login", account.login())
                .query((rs, n) -> java.util.List.of(rs.getString(1), rs.getString(2),
                        rs.getString(3).replace("SCOPE_", "").replace(",", ", ")))
                .list());
        return "account";
    }

    @PostMapping("/account/grants/{id}/revoke")
    public String revokeOwnGrant(@PathVariable String id, Principal principal, RedirectAttributes flash) {
        boolean done = revoker.revoke(id, RevocationReason.USER_REVOKED, principal.getName(),
                Optional.of(principal.getName()));
        flash.addFlashAttribute("message", done ? "Access removed for that app." : "That access was already removed.");
        return "redirect:/account";
    }

    /** Forget an app: removes the remembered consent and ends this person's grants to it. */
    @PostMapping("/account/apps/{clientId}/forget")
    public String forgetApp(@PathVariable String clientId, Principal principal, RedirectAttributes flash) {
        org.springframework.security.oauth2.server.authorization.client.RegisteredClient client =
                registeredClients.findByClientId(clientId);
        if (client != null) {
            org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent consent =
                    consents.findById(client.getId(), principal.getName());
            if (consent != null) {
                consents.remove(consent);
            }
            for (String id : families.activeIdsForLoginAndClient(principal.getName(), clientId)) {
                revoker.revoke(id, RevocationReason.USER_REVOKED, principal.getName(), Optional.of(principal.getName()));
            }
            audit.record("consent.forgotten", principal.getName(), "client=" + clientId, "SUCCESS", null);
        }
        flash.addFlashAttribute("message", "That app will ask again before it gets access.");
        return "redirect:/account";
    }
}
