package io.ariovistas.authkit.issuer.web;

import io.ariovistas.authkit.issuer.config.AuthKitProperties;
import java.security.Principal;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * The consent screen (plan C010) for apps that ask for it. It lists what the app wants in plain
 * words; the form posts the person's choice back to the authorization endpoint. Scopes approved
 * before are shown as already allowed.
 */
@Controller
public class ConsentController {

    public record ScopeLine(String scope, String description) {
    }

    private final RegisteredClientRepository clients;
    private final OAuth2AuthorizationConsentService consents;
    private final AuthKitProperties properties;

    public ConsentController(RegisteredClientRepository clients, OAuth2AuthorizationConsentService consents,
            AuthKitProperties properties) {
        this.clients = clients;
        this.consents = consents;
        this.properties = properties;
    }

    @GetMapping("/oauth2/consent")
    public String consent(Principal principal, Model model,
            @RequestParam("client_id") String clientId,
            @RequestParam("scope") String scope,
            @RequestParam("state") String state) {
        RegisteredClient client = clients.findByClientId(clientId);
        if (client == null) {
            return "redirect:/account";
        }
        OAuth2AuthorizationConsent previous = consents.findById(client.getId(), principal.getName());
        Set<String> approved = previous == null ? Set.of() : previous.getScopes();
        List<ScopeLine> toApprove = new ArrayList<>();
        List<ScopeLine> already = new ArrayList<>();
        for (String s : new LinkedHashSet<>(Arrays.asList(scope.split(" ")))) {
            if (s.isBlank() || OidcScopes.OPENID.equals(s)) {
                continue; // openid itself is not a permission to ask about
            }
            ScopeLine line = new ScopeLine(s, describe(s));
            (approved.contains(s) ? already : toApprove).add(line);
        }
        model.addAttribute("clientId", clientId);
        model.addAttribute("clientName", client.getClientName());
        model.addAttribute("state", state);
        model.addAttribute("scopes", toApprove);
        model.addAttribute("approved", already);
        model.addAttribute("login", principal.getName());
        return "consent";
    }

    private String describe(String scope) {
        String d = properties.scopeDescriptions().get(scope);
        if (d != null) {
            return d;
        }
        return switch (scope) {
            case "profile" -> "See your name and login name";
            case "email" -> "See your email address";
            default -> "Use the permission \"" + scope + "\"";
        };
    }
}
