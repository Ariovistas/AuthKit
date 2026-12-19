package io.ariovistas.authkit.core;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Password rules from the plan (C003): long passwords, no composition rules, a local blocklist.
 *
 * <ul>
 *   <li>at least 15 characters (code points), at most 64</li>
 *   <li>not on the bundled list of common passwords</li>
 *   <li>does not contain the login name and is not one repeated character</li>
 * </ul>
 * Spaces and pasted passwords are allowed on purpose, so password managers work.
 */
public final class PasswordPolicy {

    public static final int MIN_LENGTH = 15;
    public static final int MAX_LENGTH = 64;

    private final Set<String> blocklist;

    public PasswordPolicy(Set<String> blocklist) {
        this.blocklist = Set.copyOf(blocklist);
    }

    /** Policy with the bundled blocklist ({@code common-passwords.txt}). */
    public static PasswordPolicy withBundledBlocklist() {
        try (InputStream in = PasswordPolicy.class.getResourceAsStream("common-passwords.txt")) {
            if (in == null) {
                throw new IllegalStateException("common-passwords.txt is missing from the classpath");
            }
            Set<String> words = new HashSet<>();
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String word = line.strip();
                    if (!word.isEmpty() && !word.startsWith("#")) {
                        words.add(word.toLowerCase(Locale.ROOT));
                    }
                }
            }
            return new PasswordPolicy(words);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Returns the list of problems; an empty list means the password is acceptable. */
    public List<String> check(String login, String password) {
        List<String> problems = new ArrayList<>();
        if (password == null) {
            problems.add("Enter a password.");
            return problems;
        }
        int length = password.codePointCount(0, password.length());
        if (length < MIN_LENGTH) {
            problems.add("Use at least " + MIN_LENGTH + " characters. A short phrase works well.");
        }
        if (length > MAX_LENGTH) {
            problems.add("Use at most " + MAX_LENGTH + " characters.");
        }
        String lower = password.toLowerCase(Locale.ROOT);
        if (blocklist.contains(lower) || blocklist.contains(lower.strip())) {
            problems.add("This password is on a list of commonly used passwords.");
        }
        if (login != null && login.length() >= 3 && lower.contains(login.toLowerCase(Locale.ROOT))) {
            problems.add("The password must not contain your login name.");
        }
        if (length > 0 && password.codePoints().distinct().count() == 1) {
            problems.add("The password must not be a single repeated character.");
        }
        return problems;
    }

    public boolean isAcceptable(String login, String password) {
        return check(login, password).isEmpty();
    }
}
