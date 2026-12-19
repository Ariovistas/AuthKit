package io.ariovistas.authkit.core;

import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.OptionalLong;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Time-based one-time passwords (RFC 6238 over RFC 4226 HOTP) with the parameters every
 * authenticator app supports: HMAC-SHA1, 30-second steps, six digits.
 *
 * <p>Only the standard algorithm on the JDK's HMAC; nothing invented. {@link #verify} returns the
 * time step that matched, so the caller can store it and refuse the same step a second time
 * (plan C006: a code is accepted once per authenticator).
 */
public final class Totp {

    public static final int PERIOD_SECONDS = 30;
    public static final int DIGITS = 6;
    /** Steps accepted either side of now, for clock drift. Plan C006 proposes plus or minus one. */
    public static final int WINDOW = 1;
    /** Seed size: 160 bits, the HMAC-SHA1 block-friendly size RFC 4226 recommends. */
    public static final int SEED_BYTES = 20;

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int[] POW10 = {1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000};

    private Totp() {
    }

    public static byte[] newSeed() {
        byte[] seed = new byte[SEED_BYTES];
        RANDOM.nextBytes(seed);
        return seed;
    }

    public static long step(Instant at) {
        return Math.floorDiv(at.getEpochSecond(), PERIOD_SECONDS);
    }

    /** HOTP value for a counter, as a zero-padded string of {@code digits} digits. */
    public static String hotp(byte[] seed, long counter, int digits, String algorithm) {
        if (digits < 6 || digits > 8) {
            throw new IllegalArgumentException("digits must be 6 to 8");
        }
        try {
            Mac mac = Mac.getInstance(algorithm);
            mac.init(new SecretKeySpec(seed, algorithm));
            byte[] hash = mac.doFinal(ByteBuffer.allocate(8).putLong(counter).array());
            int offset = hash[hash.length - 1] & 0x0f;
            int binary = ((hash[offset] & 0x7f) << 24) | ((hash[offset + 1] & 0xff) << 16)
                    | ((hash[offset + 2] & 0xff) << 8) | (hash[offset + 3] & 0xff);
            String code = Integer.toString(binary % POW10[digits]);
            return "0".repeat(digits - code.length()) + code;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(algorithm + " is not available", e);
        }
    }

    /** The six-digit code for the step containing {@code at}. */
    public static String codeAt(byte[] seed, Instant at) {
        return hotp(seed, step(at), DIGITS, "HmacSHA1");
    }

    /**
     * Checks a code against the steps around {@code now}. Returns the matching step, or empty.
     * Steps at or before {@code lastAcceptedStep} never match, so a code works once.
     */
    public static OptionalLong verify(byte[] seed, String code, Instant now, long lastAcceptedStep) {
        if (code == null) {
            return OptionalLong.empty();
        }
        String digits = code.replace(" ", "").strip();
        if (digits.length() != DIGITS || !digits.chars().allMatch(Character::isDigit)) {
            return OptionalLong.empty();
        }
        long current = step(now);
        long matched = -1;
        // Check every candidate step, so timing does not reveal which one matched.
        for (long s = current - WINDOW; s <= current + WINDOW; s++) {
            String expected = hotp(seed, s, DIGITS, "HmacSHA1");
            boolean equal = MessageDigest.isEqual(expected.getBytes(StandardCharsets.US_ASCII),
                    digits.getBytes(StandardCharsets.US_ASCII));
            if (equal && s > lastAcceptedStep && matched < 0) {
                matched = s;
            }
        }
        return matched < 0 ? OptionalLong.empty() : OptionalLong.of(matched);
    }

    /** otpauth:// URI for the enrollment QR code. Shown once, never logged. */
    public static String provisioningUri(String issuerLabel, String accountLabel, byte[] seed) {
        String label = enc(issuerLabel) + ":" + enc(accountLabel);
        return "otpauth://totp/" + label + "?secret=" + Base32.encode(seed) + "&issuer=" + enc(issuerLabel)
                + "&algorithm=SHA1&digits=" + DIGITS + "&period=" + PERIOD_SECONDS;
    }

    private static String enc(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
