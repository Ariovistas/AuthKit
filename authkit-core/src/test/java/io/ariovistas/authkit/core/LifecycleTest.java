package io.ariovistas.authkit.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class LifecycleTest {

    @Test
    void accountStateMachineFollowsThePlan() {
        assertThat(AccountStatus.INVITED.canMoveTo(AccountStatus.ACTIVE)).isTrue();
        assertThat(AccountStatus.ACTIVE.canMoveTo(AccountStatus.DISABLED)).isTrue();
        assertThat(AccountStatus.DISABLED.canMoveTo(AccountStatus.ACTIVE)).isTrue();
        assertThat(AccountStatus.ACTIVE.canMoveTo(AccountStatus.INVITED)).isFalse();
        assertThat(AccountStatus.DISABLED.canMoveTo(AccountStatus.INVITED)).isFalse();
        assertThatThrownBy(() -> AccountStatus.ACTIVE.requireTransition(AccountStatus.INVITED))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void onlyActiveAccountsAuthenticate() {
        assertThat(AccountStatus.ACTIVE.canAuthenticate()).isTrue();
        assertThat(AccountStatus.INVITED.canAuthenticate()).isFalse();
        assertThat(AccountStatus.DISABLED.canAuthenticate()).isFalse();
    }

    @Test
    void loginNamesAreNormalized() {
        assertThat(LoginNames.normalize("  Alice.Smith ")).isEqualTo("alice.smith");
        assertThatThrownBy(() -> LoginNames.normalize("a")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> LoginNames.normalize("bob smith")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> LoginNames.normalize("../admin")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void secureTokensAreRandomAndUrlSafe() {
        String a = SecureTokens.generate();
        assertThat(a).hasSize(43).matches("[A-Za-z0-9_-]+").isNotEqualTo(SecureTokens.generate());
    }
}
