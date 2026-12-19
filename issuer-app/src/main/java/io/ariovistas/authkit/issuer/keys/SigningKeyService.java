package io.ariovistas.authkit.issuer.keys;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import io.ariovistas.authkit.core.SeedCipher;
import io.ariovistas.authkit.issuer.audit.AuditLog;
import io.ariovistas.authkit.issuer.config.AuthKitProperties;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.text.ParseException;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * ID token signing keys (plan C011/C018), kept in the database so they survive restarts and are
 * shared by every issuer node. Lifecycle: NEXT (published, not used yet, so relying parties can
 * cache it) → ACTIVE (signs) → RETIRED (still published for the overlap period, so tokens it
 * signed keep verifying). Private keys are AES-GCM ciphertext, bound to their key id.
 */
@Service
public class SigningKeyService {

    public record KeyView(String kid, String algorithm, String status, Instant createdAt, Instant activatedAt,
            Instant retiredAt, boolean published) {
    }

    /** What signing and the JWKS endpoint use; rebuilt after every change. */
    record Snapshot(String activeKid, List<JWK> jwks) {
    }

    private final JdbcClient jdbc;
    private final SeedCipher cipher;
    private final AuditLog audit;
    private final Clock clock;
    private final AuthKitProperties properties;
    private volatile Snapshot snapshot;

    public SigningKeyService(JdbcClient jdbc, SeedCipher cipher, AuditLog audit, Clock clock,
            AuthKitProperties properties) {
        this.jdbc = jdbc;
        this.cipher = cipher;
        this.audit = audit;
        this.clock = clock;
        this.properties = properties;
    }

    /** Makes sure one key is ACTIVE (first start). */
    @Transactional
    public void ensureActiveKey() {
        if (count("ACTIVE") == 0) {
            String kid = insert(generate(), "ACTIVE");
            audit.record("key.created", "system", "kid=" + kid, "SUCCESS", "status=ACTIVE reason=first_start");
        }
        reload();
    }

    /** Publishes the next key ahead of time. Relying parties that cache the JWKS will already know it. */
    @Transactional
    public String prepareNext(String actor) {
        Optional<String> existing = jdbc.sql("SELECT kid FROM signing_key WHERE status = 'NEXT'")
                .query(String.class).optional();
        if (existing.isPresent()) {
            return existing.get();
        }
        String kid = insert(generate(), "NEXT");
        audit.record("key.created", actor, "kid=" + kid, "SUCCESS", "status=NEXT");
        reload();
        return kid;
    }

    /** NEXT (or a new key) becomes ACTIVE; the old ACTIVE key is RETIRED and stays published for the overlap. */
    @Transactional
    public String rotate(String actor) {
        Instant now = clock.instant();
        Optional<String> next = jdbc.sql("SELECT kid FROM signing_key WHERE status = 'NEXT' FOR UPDATE")
                .query(String.class).optional();
        String kid = next.orElseGet(() -> insert(generate(), "NEXT"));
        List<String> old = jdbc.sql("SELECT kid FROM signing_key WHERE status = 'ACTIVE' FOR UPDATE")
                .query(String.class).list();
        jdbc.sql("UPDATE signing_key SET status = 'RETIRED', retired_at = :now WHERE status = 'ACTIVE'")
                .param("now", Timestamp.from(now)).update();
        jdbc.sql("UPDATE signing_key SET status = 'ACTIVE', activated_at = :now WHERE kid = :kid")
                .param("now", Timestamp.from(now)).param("kid", kid).update();
        audit.record("key.rotated", actor, "kid=" + kid, "SUCCESS", "retired=" + String.join(",", old));
        reload();
        return kid;
    }

    public List<KeyView> list() {
        Instant cutoff = clock.instant().minus(properties.signingKeyOverlap());
        return jdbc.sql("""
                SELECT kid, algorithm, status, created_at, activated_at, retired_at FROM signing_key
                ORDER BY created_at DESC""")
                .query((rs, n) -> {
                    Instant retired = ts(rs.getTimestamp("retired_at"));
                    String status = rs.getString("status");
                    return new KeyView(rs.getString("kid"), rs.getString("algorithm"), status,
                            ts(rs.getTimestamp("created_at")), ts(rs.getTimestamp("activated_at")), retired,
                            !"RETIRED".equals(status) || (retired != null && retired.isAfter(cutoff)));
                })
                .list();
    }

    public String activeKid() {
        return current().activeKid();
    }

    /** Keys for the JWK source: the ACTIVE one with its private part, the rest public only. */
    public List<JWK> jwks() {
        return current().jwks();
    }

    Snapshot current() {
        Snapshot s = snapshot;
        if (s == null) {
            s = reload();
        }
        return s;
    }

    /** Re-reads the table (after a change here, or periodically so other nodes' rotations show up). */
    public synchronized Snapshot reload() {
        Instant cutoff = clock.instant().minus(properties.signingKeyOverlap());
        record Row(String kid, String status, String publicJwk, String privateCiphertext, Instant retiredAt) {
        }
        List<Row> rows = jdbc.sql("""
                SELECT kid, status, public_jwk, private_ciphertext, retired_at FROM signing_key
                ORDER BY CASE status WHEN 'ACTIVE' THEN 0 WHEN 'NEXT' THEN 1 ELSE 2 END, created_at DESC""")
                .query((rs, n) -> new Row(rs.getString("kid"), rs.getString("status"), rs.getString("public_jwk"),
                        rs.getString("private_ciphertext"), ts(rs.getTimestamp("retired_at"))))
                .list();
        String activeKid = null;
        List<JWK> jwks = new ArrayList<>();
        for (Row row : rows) {
            try {
                if ("ACTIVE".equals(row.status()) && activeKid == null) {
                    String json = new String(cipher.decrypt(row.privateCiphertext(), row.kid()), StandardCharsets.UTF_8);
                    jwks.add(JWK.parse(json));
                    activeKid = row.kid();
                } else if (!"RETIRED".equals(row.status())
                        || (row.retiredAt() != null && row.retiredAt().isAfter(cutoff))) {
                    jwks.add(JWK.parse(row.publicJwk()));
                }
            } catch (ParseException e) {
                throw new IllegalStateException("Signing key " + row.kid() + " is unreadable", e);
            }
        }
        Snapshot s = new Snapshot(activeKid, List.copyOf(jwks));
        snapshot = s;
        return s;
    }

    private long count(String status) {
        return jdbc.sql("SELECT COUNT(*) FROM signing_key WHERE status = :s").param("s", status)
                .query(Long.class).single();
    }

    private String insert(RSAKey key, String status) {
        Instant now = clock.instant();
        jdbc.sql("""
                INSERT INTO signing_key (kid, algorithm, public_jwk, private_ciphertext, status, created_at, activated_at)
                VALUES (:kid, 'RS256', :pub, :priv, :status, :now, :activated)""")
                .param("kid", key.getKeyID())
                .param("pub", key.toPublicJWK().toJSONString())
                .param("priv", cipher.encrypt(key.toJSONString().getBytes(StandardCharsets.UTF_8), key.getKeyID()))
                .param("status", status)
                .param("now", Timestamp.from(now))
                .param("activated", "ACTIVE".equals(status) ? Timestamp.from(now) : null)
                .update();
        return key.getKeyID();
    }

    private static RSAKey generate() {
        try {
            return new RSAKeyGenerator(3072).keyUse(KeyUse.SIGNATURE)
                    .algorithm(com.nimbusds.jose.JWSAlgorithm.RS256)
                    .keyID("ak-" + UUID.randomUUID().toString().substring(0, 13)).generate();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Instant ts(Timestamp t) {
        return t == null ? null : t.toInstant();
    }
}
