package io.ariovistas.authkit.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HashSet;
import java.util.OptionalLong;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Plan T06.1: the published RFC 4226 and RFC 6238 test vectors, plus AuthKit's replay rules. */
class TotpTest {

    private static final byte[] SHA1_SEED = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SHA256_SEED = "12345678901234567890123456789012".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SHA512_SEED =
            ("1234567890123456789012345678901234567890123456789012345678901234").getBytes(StandardCharsets.US_ASCII);

    @ParameterizedTest(name = "HOTP counter {0} -> {1}")
    @CsvSource({"0,755224", "1,287082", "2,359152", "3,969429", "4,338314", "5,254676", "6,287922",
            "7,162583", "8,399871", "9,520489"})
    void rfc4226HotpVectors(long counter, String expected) {
        assertThat(Totp.hotp(SHA1_SEED, counter, 6, "HmacSHA1")).isEqualTo(expected);
    }

    @ParameterizedTest(name = "RFC 6238 {1} at t={0}")
    @CsvSource({
            "59,HmacSHA1,94287082", "1111111109,HmacSHA1,07081804", "1111111111,HmacSHA1,14050471",
            "1234567890,HmacSHA1,89005924", "2000000000,HmacSHA1,69279037", "20000000000,HmacSHA1,65353130",
            "59,HmacSHA256,46119246", "1111111109,HmacSHA256,68084774", "1111111111,HmacSHA256,67062674",
            "1234567890,HmacSHA256,91819424", "2000000000,HmacSHA256,90698825", "20000000000,HmacSHA256,77737706",
            "59,HmacSHA512,90693936", "1111111109,HmacSHA512,25091201", "1111111111,HmacSHA512,99943326",
            "1234567890,HmacSHA512,93441116", "2000000000,HmacSHA512,38618901", "20000000000,HmacSHA512,47863826"})
    void rfc6238TotpVectors(long epochSeconds, String algorithm, String expected) {
        byte[] seed = switch (algorithm) {
            case "HmacSHA1" -> SHA1_SEED;
            case "HmacSHA256" -> SHA256_SEED;
            default -> SHA512_SEED;
        };
        long step = Totp.step(Instant.ofEpochSecond(epochSeconds));
        assertThat(Totp.hotp(seed, step, 8, algorithm)).isEqualTo(expected);
    }

    @Test
    void sixDigitCodesAreTheLastSixOfTheEightDigitVector() {
        assertThat(Totp.codeAt(SHA1_SEED, Instant.ofEpochSecond(59))).isEqualTo("287082");
        assertThat(Totp.codeAt(SHA1_SEED, Instant.ofEpochSecond(1111111109))).isEqualTo("081804");
    }

    @Test
    void verifyAcceptsTheCurrentAndNeighbouringStepsOnly() {
        Instant now = Instant.ofEpochSecond(1_700_000_015);
        long step = Totp.step(now);
        for (int offset = -1; offset <= 1; offset++) {
            String code = Totp.hotp(SHA1_SEED, step + offset, 6, "HmacSHA1");
            assertThat(Totp.verify(SHA1_SEED, code, now, -1)).hasValue(step + offset);
        }
        assertThat(Totp.verify(SHA1_SEED, Totp.hotp(SHA1_SEED, step - 2, 6, "HmacSHA1"), now, -1)).isEmpty();
        assertThat(Totp.verify(SHA1_SEED, Totp.hotp(SHA1_SEED, step + 2, 6, "HmacSHA1"), now, -1)).isEmpty();
    }

    @Test
    void aStepThatWasAlreadyAcceptedNeverMatchesAgain() {
        Instant now = Instant.ofEpochSecond(1_700_000_015);
        String code = Totp.codeAt(SHA1_SEED, now);
        OptionalLong first = Totp.verify(SHA1_SEED, code, now, -1);
        assertThat(first).isPresent();
        assertThat(Totp.verify(SHA1_SEED, code, now, first.getAsLong())).isEmpty();
        // An older code inside the window is also refused once a newer step was used.
        String previous = Totp.hotp(SHA1_SEED, Totp.step(now) - 1, 6, "HmacSHA1");
        assertThat(Totp.verify(SHA1_SEED, previous, now, first.getAsLong())).isEmpty();
    }

    @Test
    void codesWorkAcrossAStepBoundary() {
        Instant endOfStep = Instant.ofEpochSecond(1_700_000_009); // step boundary at ...010
        String code = Totp.codeAt(SHA1_SEED, endOfStep);
        assertThat(Totp.verify(SHA1_SEED, code, endOfStep.plusSeconds(2), -1)).isPresent();
        assertThat(Totp.verify(SHA1_SEED, code, endOfStep.plusSeconds(25), -1)).isPresent();
        assertThat(Totp.verify(SHA1_SEED, code, endOfStep.plusSeconds(61), -1)).isEmpty();
    }

    @Test
    void malformedCodesAreRejectedWithoutError() {
        Instant now = Instant.ofEpochSecond(1_700_000_000);
        assertThat(Totp.verify(SHA1_SEED, null, now, -1)).isEmpty();
        assertThat(Totp.verify(SHA1_SEED, "", now, -1)).isEmpty();
        assertThat(Totp.verify(SHA1_SEED, "12345", now, -1)).isEmpty();
        assertThat(Totp.verify(SHA1_SEED, "1234567", now, -1)).isEmpty();
        assertThat(Totp.verify(SHA1_SEED, "12a456", now, -1)).isEmpty();
    }

    @Test
    void codesMayBeTypedWithASpace() {
        Instant now = Instant.ofEpochSecond(1_700_000_000);
        String code = Totp.codeAt(SHA1_SEED, now);
        assertThat(Totp.verify(SHA1_SEED, code.substring(0, 3) + " " + code.substring(3), now, -1)).isPresent();
    }

    @Test
    void seedsAreRandomAnd160Bits() {
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < 50; i++) {
            byte[] seed = Totp.newSeed();
            assertThat(seed).hasSize(20);
            assertThat(seen.add(Base32.encode(seed))).isTrue();
        }
    }

    @Test
    void provisioningUriHasTheStandardParameters() {
        String uri = Totp.provisioningUri("AuthKit demo", "alice", SHA1_SEED);
        assertThat(uri).startsWith("otpauth://totp/AuthKit%20demo:alice?secret=")
                .contains("secret=" + Base32.encode(SHA1_SEED))
                .contains("issuer=AuthKit%20demo").contains("digits=6").contains("period=30")
                .contains("algorithm=SHA1");
    }

    @Test
    void hotpRejectsUnsupportedDigitCounts() {
        assertThatThrownBy(() -> Totp.hotp(SHA1_SEED, 1, 5, "HmacSHA1")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Totp.hotp(SHA1_SEED, 1, 9, "HmacSHA1")).isInstanceOf(IllegalArgumentException.class);
    }
}
