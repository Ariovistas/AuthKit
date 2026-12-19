package io.ariovistas.authkit.core;

import static org.assertj.core.api.Assertions.assertThat;

import io.ariovistas.authkit.core.ApprovalRules.Action;
import io.ariovistas.authkit.core.ApprovalRules.Request;
import io.ariovistas.authkit.core.ApprovalRules.State;
import java.time.Instant;
import org.junit.jupiter.api.Test;

/** Plan T15.2: self-approval, stale target version, expiry and replay are all denied. */
class ApprovalRulesTest {

    static final Instant NOW = Instant.parse("2026-12-01T10:00:00Z");
    static final Request PENDING = new Request(Action.GRANT_ADMIN, "bob", 3, "ada", State.PENDING, null,
            NOW.plusSeconds(3600));

    @Test
    void aSecondAdministratorMayApprove() {
        assertThat(ApprovalRules.cannotApprove(PENDING, "grace", 3, NOW)).isEmpty();
    }

    @Test
    void theRequesterCannotApproveTheirOwnRequest() {
        assertThat(ApprovalRules.cannotApprove(PENDING, "ada", 3, NOW)).get().asString().contains("second");
    }

    @Test
    void theTargetCannotApproveAChangeToThemselves() {
        assertThat(ApprovalRules.cannotApprove(PENDING, "bob", 3, NOW)).isPresent();
    }

    @Test
    void aStaleTargetVersionIsRefused() {
        assertThat(ApprovalRules.cannotApprove(PENDING, "grace", 4, NOW)).get().asString().contains("changed");
    }

    @Test
    void anExpiredRequestIsRefused() {
        assertThat(ApprovalRules.cannotApprove(PENDING, "grace", 3, NOW.plusSeconds(3600))).isPresent();
    }

    @Test
    void onlyPendingRequestsCanBeDecided() {
        for (State state : new State[] {State.APPROVED, State.REJECTED, State.EXECUTED, State.EXPIRED}) {
            Request r = new Request(Action.GRANT_ADMIN, "bob", 3, "ada", state, "grace", NOW.plusSeconds(60));
            assertThat(ApprovalRules.cannotApprove(r, "grace", 3, NOW)).isPresent();
        }
    }

    @Test
    void executionNeedsAFreshDistinctApproval() {
        Request approved = new Request(Action.RESET_FACTORS, "bob", 3, "ada", State.APPROVED, "grace",
                NOW.plusSeconds(60));
        assertThat(ApprovalRules.cannotExecute(approved, 3, NOW)).isEmpty();
        assertThat(ApprovalRules.cannotExecute(approved, 4, NOW)).isPresent();
        assertThat(ApprovalRules.cannotExecute(approved, 3, NOW.plusSeconds(61))).isPresent();
        Request replayed = new Request(Action.RESET_FACTORS, "bob", 3, "ada", State.EXECUTED, "grace",
                NOW.plusSeconds(60));
        assertThat(ApprovalRules.cannotExecute(replayed, 3, NOW)).isPresent();
        Request selfApproved = new Request(Action.RESET_FACTORS, "bob", 3, "ada", State.APPROVED, "ada",
                NOW.plusSeconds(60));
        assertThat(ApprovalRules.cannotExecute(selfApproved, 3, NOW)).isPresent();
    }
}
