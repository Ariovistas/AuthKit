package io.ariovistas.authkit.issuer.token;

import java.time.Instant;

/** One grant to one client, with its refresh-token generation counter (plan C013). */
public record TokenFamily(String authorizationId, String accountId, String clientId, int accountEpoch,
        int currentGeneration, String status, String revokedReason, String revokedBy, Instant revokedAt,
        Instant createdAt, Instant absoluteExpiresAt) {

    public boolean isActive() {
        return "ACTIVE".equals(status);
    }
}
