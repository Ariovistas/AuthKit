package io.ariovistas.authkit.walkthrough;

/**
 * The synthetic accounts and clients of the {@code demo} profile. Every value here is published
 * on purpose and works only against a local demo issuer.
 */
public final class DemoAccounts {

    public static final Person ADA = new Person("ada", "lantern harbor seven quiet owls",
            "DEMOADAAUTHKITTOTPSEED2345672345");
    public static final Person GRACE = new Person("grace", "violet lighthouse counts the tides",
            "DEMOGRACEAUTHKITTOTPSEED23456723");
    public static final Person MAX = new Person("max", "silver compass reads the old map",
            "DEMOMAXAUTHKITTOTPSEED2345672345");
    public static final Person ALICE = Person.of("alice", "tangerine kite under the bridge");
    public static final Person BOB = Person.of("bob", "copper meadow walks at noon");

    public static final String RP_ID = "demo-rp";
    public static final String RP_SECRET = "demo-rp-secret-change-me-0001";
    public static final String RP_REDIRECT = "http://127.0.0.1:8081/login/oauth2/code/authkit";
    public static final String PARTNER_ID = "partner-dashboard";
    public static final String PARTNER_SECRET = "demo-partner-secret-change-me-0003";
    public static final String PARTNER_REDIRECT = "http://127.0.0.1:8083/callback";
    public static final String API_ID = "authkit-demo-api";
    public static final String API_SECRET = "demo-api-secret-change-me-0002";
    public static final String SCOPE = "openid profile notes.read";

    private DemoAccounts() {
    }
}
