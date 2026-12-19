package io.ariovistas.authkit.issuer.mfa;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class QrCodesTest {

    @Test
    void anOtpauthUriBecomesASelfContainedSvg() {
        String svg = QrCodes.svg("otpauth://totp/AuthKit:alice?secret=JBSWY3DPEHPK3PXP&issuer=AuthKit", 4);
        assertThat(svg).startsWith("<svg").contains("viewBox").endsWith("</svg>")
                .doesNotContain("<script").doesNotContain("href");
        assertThat(svg.length()).isGreaterThan(500);
    }

    @Test
    void differentTextGivesADifferentCode() {
        assertThat(QrCodes.svg("otpauth://totp/a?secret=AAAA", 4))
                .isNotEqualTo(QrCodes.svg("otpauth://totp/b?secret=AAAA", 4));
    }
}
