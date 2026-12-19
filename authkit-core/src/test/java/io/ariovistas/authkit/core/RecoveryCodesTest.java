package io.ariovistas.authkit.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class RecoveryCodesTest {

    @Test
    void tenDistinctReadableCodes() {
        List<String> codes = RecoveryCodes.generate();
        assertThat(codes).hasSize(10).doesNotHaveDuplicates();
        assertThat(codes).allMatch(code -> code.matches("[a-z2-9]{5}-[a-z2-9]{5}-[a-z2-9]{5}"));
        assertThat(String.join("", codes)).doesNotContain("0", "1", "o", "l", "i");
    }

    @Test
    void manySetsNeverCollide() {
        Set<String> all = new HashSet<>();
        for (int i = 0; i < 200; i++) {
            all.addAll(RecoveryCodes.generate());
        }
        assertThat(all).hasSize(2000);
    }

    @Test
    void normalizeAcceptsHowPeopleTypeCodes() {
        String code = RecoveryCodes.generate().getFirst();
        String canonical = code.replace("-", "");
        assertThat(RecoveryCodes.normalize(code)).isEqualTo(canonical);
        assertThat(RecoveryCodes.normalize(code.toUpperCase())).isEqualTo(canonical);
        assertThat(RecoveryCodes.normalize(" " + code.replace("-", " ") + " ")).isEqualTo(canonical);
    }

    @Test
    void normalizeRejectsWhatCannotBeACode() {
        assertThat(RecoveryCodes.normalize(null)).isNull();
        assertThat(RecoveryCodes.normalize("short")).isNull();
        assertThat(RecoveryCodes.normalize("abcde-abcde-abcd0")).isNull();
        assertThat(RecoveryCodes.normalize("123456")).isNull();
    }
}
