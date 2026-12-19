package io.ariovistas.authkit.core;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class PasswordPolicyTest {

    private final PasswordPolicy policy = PasswordPolicy.withBundledBlocklist();

    @Test
    void acceptsALongPassphraseWithSpaces() {
        assertThat(policy.check("alice", "tangerine kite under the bridge")).isEmpty();
    }

    @Test
    void rejectsShortPasswordsWithoutCompositionRules() {
        assertThat(policy.check("alice", "Sh0rt!Pass#1")).singleElement().asString().contains("at least 15");
    }

    @Test
    void rejectsTooLongPasswords() {
        assertThat(policy.check("alice", "x".repeat(30) + "y".repeat(40))).anyMatch(p -> p.contains("at most 64"));
    }

    @Test
    void countsCodePointsNotUtf16Units() {
        // 15 emoji are 30 UTF-16 units but 15 characters.
        String emoji = "\uD83D\uDE00\uD83C\uDF4E\uD83D\uDE80\uD83C\uDF1F\uD83D\uDC31".repeat(3);
        assertThat(policy.check("alice", emoji)).isEmpty();
    }

    @Test
    void rejectsBlocklistedPasswordsIgnoringCase() {
        assertThat(policy.check("alice", "PasswordPassword")).anyMatch(p -> p.contains("commonly used"));
    }

    @Test
    void rejectsPasswordsContainingTheLogin() {
        assertThat(policy.check("alice", "my name is alice and hi")).anyMatch(p -> p.contains("login name"));
    }

    @Test
    void rejectsOneRepeatedCharacter() {
        assertThat(policy.check("alice", "zzzzzzzzzzzzzzzzzz")).anyMatch(p -> p.contains("repeated"));
    }
}
