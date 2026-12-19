package io.ariovistas.authkit.core;

import java.text.Normalizer;
import java.util.Locale;
import java.util.regex.Pattern;

/** Normalizes login names so "Alice" and "alice " are the same account. */
public final class LoginNames {

    private static final Pattern ALLOWED = Pattern.compile("[a-z0-9][a-z0-9._-]{2,63}");

    private LoginNames() {
    }

    /**
     * Returns the normalized login, or throws if it is not acceptable.
     * Rules: NFKC, trimmed, lower case, 3 to 64 characters of a-z, 0-9, dot, dash or underscore.
     */
    public static String normalize(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("Login is required.");
        }
        String normalized = Normalizer.normalize(raw, Normalizer.Form.NFKC).strip().toLowerCase(Locale.ROOT);
        if (!ALLOWED.matcher(normalized).matches()) {
            throw new IllegalArgumentException(
                    "Login must be 3 to 64 characters: letters, digits, dot, dash or underscore.");
        }
        return normalized;
    }
}
