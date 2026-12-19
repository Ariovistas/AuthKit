package io.ariovistas.authkit.core;

/** Why a token family (one grant to one client) stopped working. Shown in the audit log and admin page. */
public enum RevocationReason {
    /** A refresh token that was already used came back: the family is treated as stolen. */
    REFRESH_REUSE,
    /** The client or the user revoked a token through the revocation endpoint. */
    TOKEN_REVOKED,
    /** The account was disabled, so every grant it held ends. */
    ACCOUNT_DISABLED,
    /** An administrator revoked the grant. */
    ADMIN_REVOKED,
    /** The user revoked the grant from their account page. */
    USER_REVOKED,
    /** An authorization code was used twice, so the tokens it produced are revoked. */
    CODE_REUSE,
    /** An administrator rotated the client's secret; grants issued with the old secret end. */
    CLIENT_SECRET_ROTATED,
    /** An administrator disabled the client app. */
    CLIENT_DISABLED,
    /** The account's second factor was reset through the two-person recovery procedure. */
    FACTORS_RESET,
    /** The account owner changed their password. */
    PASSWORD_CHANGED
}
