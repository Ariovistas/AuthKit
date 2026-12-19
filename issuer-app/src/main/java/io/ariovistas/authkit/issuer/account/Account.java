package io.ariovistas.authkit.issuer.account;

import io.ariovistas.authkit.core.AccountStatus;
import java.time.Instant;
import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;

public record Account(String id, String login, String displayName, String email, AccountStatus status,
        Set<String> roles, String passwordHash, int securityEpoch, Instant createdAt, Instant updatedAt,
        Instant lastLoginAt) {

    public boolean isAdmin() {
        return roles.contains("ADMIN");
    }

    public boolean isAuditor() {
        return roles.contains("AUDITOR");
    }

    /** Accounts that can open the admin console (and so must have a second factor when policy says so). */
    public boolean isPrivileged() {
        return isAdmin() || isAuditor();
    }

    static Set<String> parseRoles(String csv) {
        return Arrays.stream(csv.split(",")).map(String::strip).filter(s -> !s.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
    }

    static String formatRoles(Set<String> roles) {
        return roles.stream().sorted().collect(Collectors.joining(","));
    }
}
