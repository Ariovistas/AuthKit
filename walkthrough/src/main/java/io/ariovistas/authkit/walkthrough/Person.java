package io.ariovistas.authkit.walkthrough;

/**
 * Someone the walkthrough signs in as. {@code totpSeed} is the Base32 authenticator seed for
 * accounts with an authenticator app (the published demo seeds), or null.
 */
public record Person(String login, String password, String totpSeed) {

    public static Person of(String login, String password) {
        return new Person(login, password, null);
    }

    /** The six-digit code an authenticator app would show at {@code at}. */
    public String codeAt(java.time.Instant at) {
        if (totpSeed == null) {
            throw new IllegalStateException(login + " has no authenticator seed");
        }
        return io.ariovistas.authkit.core.Totp.codeAt(io.ariovistas.authkit.core.Base32.decode(totpSeed), at);
    }
}
