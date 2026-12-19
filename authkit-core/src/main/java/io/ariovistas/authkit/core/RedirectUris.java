package io.ariovistas.authkit.core;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import java.util.Optional;

/**
 * Validation for registered redirect and post-logout URIs (plan C009): absolute, exact literals.
 * https everywhere except loopback hosts during local development; no wildcards, fragments,
 * user info or custom schemes.
 */
public final class RedirectUris {

    public static final int MAX_LENGTH = 500;

    private RedirectUris() {
    }

    /** Returns a reason the URI is not acceptable, or empty when it is fine. */
    public static Optional<String> problem(String value) {
        if (value == null || value.isBlank()) {
            return Optional.of("A redirect URI is required.");
        }
        if (value.length() > MAX_LENGTH) {
            return Optional.of("Redirect URIs are limited to " + MAX_LENGTH + " characters.");
        }
        if (value.contains("*")) {
            return Optional.of("Wildcards are not allowed; register each exact URI.");
        }
        if (!value.equals(value.strip()) || value.chars().anyMatch(ch -> ch < 0x21 || ch > 0x7e)) {
            return Optional.of("Redirect URIs must be plain ASCII with no spaces.");
        }
        URI uri;
        try {
            uri = new URI(value);
        } catch (URISyntaxException e) {
            return Optional.of("Not a valid URI.");
        }
        if (!uri.isAbsolute() || uri.getHost() == null) {
            return Optional.of("Redirect URIs must be absolute, with a host.");
        }
        if (uri.getRawFragment() != null) {
            return Optional.of("Redirect URIs must not have a fragment.");
        }
        if (uri.getRawUserInfo() != null) {
            return Optional.of("Redirect URIs must not contain user info.");
        }
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        if ("https".equals(scheme)) {
            return Optional.empty();
        }
        if ("http".equals(scheme) && isLoopback(uri.getHost())) {
            return Optional.empty();
        }
        return Optional.of("Redirect URIs must use https (http is allowed only for localhost and 127.0.0.1).");
    }

    public static boolean isLoopback(String host) {
        if (host == null) {
            return false;
        }
        String h = host.toLowerCase(Locale.ROOT);
        return "localhost".equals(h) || "127.0.0.1".equals(h) || "[::1]".equals(h) || "::1".equals(h);
    }
}
