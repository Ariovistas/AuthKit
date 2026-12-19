package io.ariovistas.authkit.core;

import java.util.Collection;
import java.util.EnumSet;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * Least-privilege roles (plan C015). Everyone is a USER. ADMIN manages identities, apps and keys;
 * AUDITOR reads and exports the redacted audit trail and nothing else.
 */
public enum Role {
    USER, ADMIN, AUDITOR;

    /** What each role may do. Checked in the service layer, not only in URL rules. */
    public enum Permission {
        VIEW_CONSOLE,
        INVITE_ACCOUNT,
        DISABLE_ACCOUNT,
        REQUEST_APPROVAL,
        DECIDE_APPROVAL,
        MANAGE_CLIENTS,
        ROTATE_KEYS,
        REVOKE_ANY_GRANT,
        READ_AUDIT,
        EXPORT_AUDIT
    }

    public Set<Permission> permissions() {
        return switch (this) {
            case USER -> EnumSet.noneOf(Permission.class);
            case ADMIN -> EnumSet.of(Permission.VIEW_CONSOLE, Permission.INVITE_ACCOUNT, Permission.DISABLE_ACCOUNT,
                    Permission.REQUEST_APPROVAL, Permission.DECIDE_APPROVAL, Permission.MANAGE_CLIENTS,
                    Permission.ROTATE_KEYS, Permission.REVOKE_ANY_GRANT, Permission.READ_AUDIT,
                    Permission.EXPORT_AUDIT);
            case AUDITOR -> EnumSet.of(Permission.VIEW_CONSOLE, Permission.READ_AUDIT, Permission.EXPORT_AUDIT);
        };
    }

    public static boolean allows(Collection<String> roleNames, Permission permission) {
        for (String name : roleNames) {
            Optional<Role> role = parse(name);
            if (role.isPresent() && role.get().permissions().contains(permission)) {
                return true;
            }
        }
        return false;
    }

    public static Optional<Role> parse(String name) {
        if (name == null) {
            return Optional.empty();
        }
        String clean = name.strip().toUpperCase(Locale.ROOT);
        if (clean.startsWith("ROLE_")) {
            clean = clean.substring(5);
        }
        for (Role role : values()) {
            if (role.name().equals(clean)) {
                return Optional.of(role);
            }
        }
        return Optional.empty();
    }
}
