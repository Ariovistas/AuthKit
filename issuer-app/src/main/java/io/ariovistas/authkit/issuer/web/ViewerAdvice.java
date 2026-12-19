package io.ariovistas.authkit.issuer.web;

import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ModelAttribute;

/** Adds who is signed in to every page, for the header. */
@ControllerAdvice
class ViewerAdvice {

    @ModelAttribute("viewer")
    String viewer() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return auth == null || auth instanceof AnonymousAuthenticationToken || !auth.isAuthenticated()
                ? null : auth.getName();
    }

    @ModelAttribute("viewerCanConsole")
    boolean viewerCanConsole() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return viewer() != null && auth.getAuthorities().stream()
                .anyMatch(a -> "ROLE_ADMIN".equals(a.getAuthority()) || "ROLE_AUDITOR".equals(a.getAuthority()));
    }

    @ModelAttribute("viewerRestricted")
    boolean viewerRestricted() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return viewer() != null && auth.getAuthorities().stream()
                .anyMatch(a -> SignIn.RESTRICTED.equals(a.getAuthority()));
    }

    @ModelAttribute("viewerIsAdmin")
    boolean viewerIsAdmin() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return viewer() != null && auth.getAuthorities().stream()
                .anyMatch(a -> "ROLE_ADMIN".equals(a.getAuthority()));
    }
}
