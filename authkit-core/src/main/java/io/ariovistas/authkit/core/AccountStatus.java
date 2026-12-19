package io.ariovistas.authkit.core;

import java.util.EnumSet;
import java.util.Set;

/**
 * Account lifecycle from the plan: INVITED -> ACTIVE -> DISABLED, and DISABLED -> ACTIVE only by an
 * explicit reactivation (which also bumps the security epoch, so nothing issued before comes back).
 */
public enum AccountStatus {
    INVITED, ACTIVE, DISABLED;

    public Set<AccountStatus> allowedNext() {
        return switch (this) {
            case INVITED -> EnumSet.of(ACTIVE, DISABLED);
            case ACTIVE -> EnumSet.of(DISABLED);
            case DISABLED -> EnumSet.of(ACTIVE);
        };
    }

    public boolean canMoveTo(AccountStatus next) {
        return allowedNext().contains(next);
    }

    /** Only active accounts may sign in or receive tokens. */
    public boolean canAuthenticate() {
        return this == ACTIVE;
    }

    public AccountStatus requireTransition(AccountStatus next) {
        if (!canMoveTo(next)) {
            throw new IllegalStateException("Account cannot move from " + this + " to " + next + ".");
        }
        return next;
    }
}
