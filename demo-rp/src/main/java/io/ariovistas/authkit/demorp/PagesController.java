package io.ariovistas.authkit.demorp;

import java.util.Map;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

@Controller
class PagesController {

    private final RestClient demoApi;

    PagesController(RestClient demoApi) {
        this.demoApi = demoApi;
    }

    @GetMapping("/")
    String home(@AuthenticationPrincipal OidcUser user, Model model) {
        if (user != null) {
            model.addAttribute("name", user.getFullName() != null ? user.getFullName() : user.getSubject());
            model.addAttribute("claims", DemoRpApplication.displayClaims(user.getClaims()));
        }
        return "home";
    }

    @GetMapping("/notes")
    String notes(@AuthenticationPrincipal OidcUser user, Model model) {
        model.addAttribute("name", user.getFullName() != null ? user.getFullName() : user.getSubject());
        try {
            Map<String, Object> notes = demoApi.get().uri("/api/notes").retrieve()
                    .body(new ParameterizedTypeReference<Map<String, Object>>() { });
            model.addAttribute("notes", notes == null ? null : notes.get("notes"));
        } catch (RestClientResponseException e) {
            model.addAttribute("apiError", "The demo API answered " + e.getStatusCode().value()
                    + ". Your access may have been revoked; sign out and in again.");
        } catch (RuntimeException e) {
            model.addAttribute("apiError", "Could not reach the demo API (" + e.getClass().getSimpleName()
                    + "). Is it running on port 8082?");
        }
        return "notes";
    }
}
