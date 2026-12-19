package io.ariovistas.authkit.core;

import java.time.Instant;
import java.util.Optional;

/**
 * Two-person rule for high-risk administrator actions (plan C015). An approval binds one action on
 * one target at one version of that target. It is decided by a different administrator, before it
 * expires, and can be used exactly once.
 */
public final class ApprovalRules {

    /** The high-risk actions that need a second administrator. */
    public enum Action {
        /** Give an existing account the ADMIN role. */
        GRANT_ADMIN,
        /** Remove an account's second factor and recovery codes, revoke its grants, and issue a re-enrollment invitation. */
        RESET_FACTORS
    }

    public enum State { PENDING, APPROVED, REJECTED, EXECUTED, EXPIRED }

    /** The facts a decision or execution is checked against. */
    public record Request(Action action, String target, int targetVersion, String requester, State state,
            String approver, Instant expiresAt) {
    }

    private ApprovalRules() {
    }

    /** Why {@code approver} may not approve, or empty if they may. */
    public static Optional<String> cannotApprove(Request request, String approver, int currentTargetVersion,
            Instant now) {
        if (request.state() != State.PENDING) {
            return Optional.of("This request is no longer pending.");
        }
        if (!now.isBefore(request.expiresAt())) {
            return Optional.of("This request has expired.");
        }
        if (request.requester().equals(approver)) {
            return Optional.of("A second administrator must approve; you cannot approve your own request.");
        }
        if (request.target().equals(approver)) {
            return Optional.of("You cannot approve a change to your own account.");
        }
        if (request.targetVersion() != currentTargetVersion) {
            return Optional.of("The account changed since this request was made; ask for a new request.");
        }
        return Optional.empty();
    }

    /** Why the approved request may not be executed now, or empty if it may. */
    public static Optional<String> cannotExecute(Request request, int currentTargetVersion, Instant now) {
        if (request.state() != State.APPROVED) {
            return Optional.of("Only an approved request can be carried out, once.");
        }
        if (!now.isBefore(request.expiresAt())) {
            return Optional.of("This approval has expired.");
        }
        if (request.targetVersion() != currentTargetVersion) {
            return Optional.of("The account changed since this request was approved.");
        }
        if (request.approver() == null || request.approver().equals(request.requester())) {
            return Optional.of("The approval is not from a second administrator.");
        }
        return Optional.empty();
    }
}
