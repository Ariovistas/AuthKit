package io.ariovistas.authkit.issuer.web;

import io.ariovistas.authkit.core.ApprovalRules;
import io.ariovistas.authkit.core.RevocationReason;
import io.ariovistas.authkit.core.Role;
import io.ariovistas.authkit.issuer.account.Account;
import io.ariovistas.authkit.issuer.account.AccountRepository;
import io.ariovistas.authkit.issuer.account.AccountService;
import io.ariovistas.authkit.issuer.approvals.ApprovalService;
import io.ariovistas.authkit.issuer.audit.AuditExport;
import io.ariovistas.authkit.issuer.audit.AuditLog;
import io.ariovistas.authkit.issuer.clients.ClientAdminService;
import io.ariovistas.authkit.issuer.config.AuthKitProperties;
import io.ariovistas.authkit.issuer.keys.SigningKeyService;
import io.ariovistas.authkit.issuer.mfa.TotpService;
import io.ariovistas.authkit.issuer.token.FamilyRepository;
import io.ariovistas.authkit.issuer.token.GrantRevoker;
import io.ariovistas.authkit.core.SeedCipher;
import java.security.Principal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/**
 * The administration console (plan C014). Administrators manage accounts, apps, grants and keys;
 * auditors can open every page (GET) but change nothing (POST needs ADMIN, see the security chain).
 */
@Controller
public class AdminController {

    /** An account row with what the console shows next to it. */
    public record AccountRow(Account account, boolean hasAuthenticator) {
    }

    private final AccountService accountService;
    private final AccountRepository accounts;
    private final FamilyRepository families;
    private final GrantRevoker revoker;
    private final AuditLog audit;
    private final ClientAdminService clients;
    private final SigningKeyService keys;
    private final ApprovalService approvals;
    private final TotpService totp;
    private final SeedCipher cipher;
    private final AuthKitProperties properties;

    public AdminController(AccountService accountService, AccountRepository accounts, FamilyRepository families,
            GrantRevoker revoker, AuditLog audit, ClientAdminService clients, SigningKeyService keys,
            ApprovalService approvals, TotpService totp, SeedCipher cipher, AuthKitProperties properties) {
        this.accountService = accountService;
        this.accounts = accounts;
        this.families = families;
        this.revoker = revoker;
        this.audit = audit;
        this.clients = clients;
        this.keys = keys;
        this.approvals = approvals;
        this.totp = totp;
        this.cipher = cipher;
        this.properties = properties;
    }

    // ---------------------------------------------------------------- overview

    @GetMapping("/admin")
    public String overview(Model model) {
        Map<String, Long> byStatus = accounts.countByStatus();
        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("Active accounts", byStatus.getOrDefault("ACTIVE", 0L));
        stats.put("Invited", byStatus.getOrDefault("INVITED", 0L));
        stats.put("Disabled", byStatus.getOrDefault("DISABLED", 0L));
        stats.put("Active grants", families.countActive());
        stats.put("Apps", clients.list().size());
        stats.put("Pending approvals", approvals.pendingCount());
        model.addAttribute("tab", "overview");
        model.addAttribute("stats", stats);
        model.addAttribute("chart", Charts.eventsByHour(audit.hourly(24)));
        model.addAttribute("events", audit.recent(10));
        model.addAttribute("activeKid", keys.activeKid());
        return "admin/overview";
    }

    // ---------------------------------------------------------------- accounts

    @GetMapping("/admin/accounts")
    public String accounts(Model model) {
        List<AccountRow> rows = new ArrayList<>();
        for (Account a : accounts.findAll()) {
            rows.add(new AccountRow(a, totp.hasActive(a.id())));
        }
        model.addAttribute("tab", "accounts");
        model.addAttribute("rows", rows);
        model.addAttribute("roles", List.of(Role.USER, Role.AUDITOR));
        return "admin/accounts";
    }

    @PostMapping("/admin/invitations")
    public String invite(@RequestParam String login, @RequestParam(required = false) String displayName,
            @RequestParam(defaultValue = "USER") String role, Principal principal, RedirectAttributes flash) {
        try {
            Role chosen = Role.parse(role).filter(r -> r != Role.ADMIN).orElse(Role.USER);
            AccountService.Invitation invitation = accountService.invite(login, displayName, chosen,
                    principal.getName());
            String base = properties.issuer().toString().replaceAll("/$", "");
            flash.addFlashAttribute("invitationLink", base + "/invite?token=" + invitation.token());
            flash.addFlashAttribute("message", "Invitation created for " + invitation.login()
                    + ". Copy the link now: it is shown only once.");
        } catch (AccountService.AccountException e) {
            flash.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/admin/accounts";
    }

    @PostMapping("/admin/accounts/{login}/disable")
    public String disable(@PathVariable String login, Principal principal, RedirectAttributes flash) {
        try {
            int revoked = accountService.disable(login, principal.getName());
            flash.addFlashAttribute("message", "Disabled " + login + " and revoked " + revoked + " grant(s).");
        } catch (AccountService.AccountException e) {
            flash.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/admin/accounts";
    }

    @PostMapping("/admin/accounts/{login}/reactivate")
    public String reactivate(@PathVariable String login, Principal principal, RedirectAttributes flash) {
        try {
            accountService.reactivate(login, principal.getName());
            flash.addFlashAttribute("message", "Reactivated " + login + ". Earlier tokens stay revoked.");
        } catch (AccountService.AccountException e) {
            flash.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/admin/accounts";
    }

    // ---------------------------------------------------------------- approvals (two-person rule)

    @GetMapping("/admin/approvals")
    public String approvals(Model model) {
        model.addAttribute("tab", "approvals");
        model.addAttribute("requests", approvals.recent(50));
        model.addAttribute("actions", ApprovalRules.Action.values());
        model.addAttribute("logins", accounts.findAll().stream().map(Account::login).toList());
        return "admin/approvals";
    }

    @PostMapping("/admin/approvals")
    public String requestApproval(@RequestParam String action, @RequestParam String target,
            @RequestParam String reason, Principal principal, RedirectAttributes flash) {
        try {
            approvals.request(ApprovalRules.Action.valueOf(action), target, reason, principal.getName());
            flash.addFlashAttribute("message", "Request sent. Another administrator has to approve it.");
        } catch (ApprovalService.ApprovalException | IllegalArgumentException e) {
            flash.addFlashAttribute("error", e instanceof IllegalArgumentException ? "Unknown action." : e.getMessage());
        }
        return "redirect:/admin/approvals";
    }

    @PostMapping("/admin/approvals/{id}/approve")
    public String approve(@PathVariable String id, Principal principal, RedirectAttributes flash) {
        return decide(id, principal, flash, true);
    }

    @PostMapping("/admin/approvals/{id}/reject")
    public String reject(@PathVariable String id, Principal principal, RedirectAttributes flash) {
        return decide(id, principal, flash, false);
    }

    private String decide(String id, Principal principal, RedirectAttributes flash, boolean approve) {
        try {
            ApprovalRules.State state = approvals.decide(id, principal.getName(), approve);
            flash.addFlashAttribute("message", state == ApprovalRules.State.EXECUTED
                    ? "Approved and carried out." : "Request rejected.");
        } catch (ApprovalService.ApprovalException e) {
            flash.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/admin/approvals";
    }

    // ---------------------------------------------------------------- apps

    @GetMapping("/admin/apps")
    public String apps(Model model) {
        model.addAttribute("tab", "apps");
        model.addAttribute("apps", clients.list());
        model.addAttribute("scopes", clients.assignableScopes());
        return "admin/apps";
    }

    @PostMapping("/admin/apps")
    public String register(@RequestParam String name, @RequestParam String redirectUri,
            @RequestParam(required = false) List<String> scopes,
            @RequestParam(defaultValue = "false") boolean requireConsent, Principal principal,
            RedirectAttributes flash) {
        try {
            ClientAdminService.IssuedSecret issued = clients.register(name, redirectUri, scopes, requireConsent,
                    principal.getName());
            flash.addFlashAttribute("issued", issued);
            flash.addFlashAttribute("message", "App registered. Copy the secret now: it is shown only once.");
        } catch (ClientAdminService.ClientException e) {
            flash.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/admin/apps";
    }

    @PostMapping("/admin/apps/{clientId}/rotate")
    public String rotate(@PathVariable String clientId, Principal principal, RedirectAttributes flash) {
        try {
            flash.addFlashAttribute("issued", clients.rotateSecret(clientId, principal.getName()));
            flash.addFlashAttribute("message", "New secret issued; the old one no longer works and the app's "
                    + "grants ended. Copy it now: it is shown only once.");
        } catch (ClientAdminService.ClientException e) {
            flash.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/admin/apps";
    }

    @PostMapping("/admin/apps/{clientId}/disable")
    public String disableApp(@PathVariable String clientId, Principal principal, RedirectAttributes flash) {
        try {
            int revoked = clients.disable(clientId, principal.getName());
            flash.addFlashAttribute("message", "Disabled " + clientId + " and revoked " + revoked + " grant(s).");
        } catch (ClientAdminService.ClientException e) {
            flash.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/admin/apps";
    }

    @PostMapping("/admin/apps/{clientId}/enable")
    public String enableApp(@PathVariable String clientId, Principal principal, RedirectAttributes flash) {
        try {
            clients.enable(clientId, principal.getName());
            flash.addFlashAttribute("message", "Enabled " + clientId + ".");
        } catch (ClientAdminService.ClientException e) {
            flash.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/admin/apps";
    }

    // ---------------------------------------------------------------- grants

    @GetMapping("/admin/grants")
    public String grants(Model model) {
        model.addAttribute("tab", "grants");
        model.addAttribute("grants", families.recentGrants(100));
        return "admin/grants";
    }

    @PostMapping("/admin/grants/{id}/revoke")
    public String revokeGrant(@PathVariable String id, Principal principal, RedirectAttributes flash) {
        boolean done = revoker.revoke(id, RevocationReason.ADMIN_REVOKED, principal.getName(), Optional.empty());
        flash.addFlashAttribute("message", done ? "Grant revoked." : "That grant was already revoked.");
        return "redirect:/admin/grants";
    }

    // ---------------------------------------------------------------- keys

    @GetMapping("/admin/keys")
    public String keys(Model model) {
        model.addAttribute("tab", "keys");
        model.addAttribute("keys", keys.list());
        model.addAttribute("overlap", properties.signingKeyOverlap());
        model.addAttribute("activeEncryptionKey", cipher.activeKeyId());
        model.addAttribute("keyring", properties.encryptionKeys().keySet());
        model.addAttribute("staleSeeds", totp.sealedUnderOlderKeys());
        return "admin/keys";
    }

    @PostMapping("/admin/keys/next")
    public String prepareNext(Principal principal, RedirectAttributes flash) {
        String kid = keys.prepareNext(principal.getName());
        flash.addFlashAttribute("message", "Key " + kid + " is published as the next key. Rotate once "
                + "relying parties have refreshed their key cache.");
        return "redirect:/admin/keys";
    }

    @PostMapping("/admin/keys/rotate")
    public String rotateKey(Principal principal, RedirectAttributes flash) {
        String kid = keys.rotate(principal.getName());
        flash.addFlashAttribute("message", "Key " + kid + " now signs ID tokens. The previous key stays "
                + "published for " + properties.signingKeyOverlap().toHours() + " hours.");
        return "redirect:/admin/keys";
    }

    // ---------------------------------------------------------------- audit

    @GetMapping("/admin/audit")
    public String audit(@RequestParam(required = false) Long before, @RequestParam(required = false) String type,
            @RequestParam(required = false) String outcome, Model model) {
        AuditLog.Page page = audit.page(before, 50, type, outcome);
        model.addAttribute("tab", "audit");
        model.addAttribute("page", page);
        model.addAttribute("type", type);
        model.addAttribute("outcome", outcome);
        return "admin/audit";
    }

    /** JSON with cursor paging: {@code ?before=<id>&limit=&type=login.&outcome=DENIED}. */
    @GetMapping("/admin/api/audit")
    @ResponseBody
    public ResponseEntity<AuditLog.Page> auditJson(@RequestParam(required = false) Long before,
            @RequestParam(defaultValue = "20") int limit, @RequestParam(required = false) String type,
            @RequestParam(required = false) String outcome) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(audit.page(before, limit, type, outcome));
    }

    /** Export of the newest events (up to 5000) as CSV or JSON Lines. The export itself is audited. */
    @GetMapping("/admin/audit/export")
    public ResponseEntity<String> export(@RequestParam(defaultValue = "csv") String format,
            @RequestParam(required = false) String type, @RequestParam(required = false) String outcome,
            Principal principal) {
        List<AuditLog.Event> events = new ArrayList<>();
        Long before = null;
        do {
            AuditLog.Page page = audit.page(before, 200, type, outcome);
            events.addAll(page.events());
            before = page.nextBefore();
        } while (before != null && events.size() < 5000);
        boolean jsonl = "jsonl".equalsIgnoreCase(format);
        audit.record("audit.exported", principal.getName(), "audit_event", "SUCCESS",
                "format=" + (jsonl ? "jsonl" : "csv") + " rows=" + events.size());
        String body = jsonl ? AuditExport.jsonLines(events) : AuditExport.csv(events);
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"authkit-audit."
                        + (jsonl ? "jsonl" : "csv") + "\"")
                .contentType(jsonl ? MediaType.parseMediaType("application/x-ndjson")
                        : MediaType.parseMediaType("text/csv"))
                .body(body);
    }
}
