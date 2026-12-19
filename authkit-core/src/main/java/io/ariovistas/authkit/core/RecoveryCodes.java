package io.ariovistas.authkit.core;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Single-use recovery codes (plan C007): ten codes of 15 characters from a 32-letter alphabet
 * without look-alikes (about 74 bits each), shown once, stored only as keyed digests.
 */
public final class RecoveryCodes {

    public static final int COUNT = 10;
    private static final String ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"; // 31 symbols, no 0/o/1/l/i
    private static final int GROUPS = 3;
    private static final int GROUP_LENGTH = 5;
    private static final SecureRandom RANDOM = new SecureRandom();

    private RecoveryCodes() {
    }

    public static List<String> generate() {
        return generate(COUNT);
    }

    public static List<String> generate(int count) {
        List<String> codes = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            StringBuilder code = new StringBuilder();
            for (int g = 0; g < GROUPS; g++) {
                if (g > 0) {
                    code.append('-');
                }
                for (int c = 0; c < GROUP_LENGTH; c++) {
                    code.append(ALPHABET.charAt(RANDOM.nextInt(ALPHABET.length())));
                }
            }
            codes.add(code.toString());
        }
        return codes;
    }

    /**
     * Canonical form for digesting: lower case, separators and spaces removed. Returns null for
     * input that cannot be a recovery code, so callers reject it without a database lookup.
     */
    public static String normalize(String input) {
        if (input == null) {
            return null;
        }
        String clean = input.toLowerCase(Locale.ROOT).replace("-", "").replace(" ", "").strip();
        if (clean.length() != GROUPS * GROUP_LENGTH) {
            return null;
        }
        for (char ch : clean.toCharArray()) {
            if (ALPHABET.indexOf(ch) < 0) {
                return null;
            }
        }
        return clean;
    }
}
