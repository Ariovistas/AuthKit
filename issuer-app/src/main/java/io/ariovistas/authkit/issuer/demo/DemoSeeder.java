package io.ariovistas.authkit.issuer.demo;

import io.ariovistas.authkit.core.Role;
import io.ariovistas.authkit.issuer.account.AccountRepository;
import io.ariovistas.authkit.issuer.account.AccountService;
import io.ariovistas.authkit.issuer.config.AuthKitProperties;
import io.ariovistas.authkit.issuer.mfa.TotpService;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/**
 * Test-only fixture path from the plan's first vertical slice: creates ACTIVE synthetic accounts
 * with known passwords (and, for privileged ones, known authenticator seeds). It exists only in
 * the {@code demo} profile and refuses to run unless the issuer is a loopback address, so it
 * cannot seed a reachable deployment.
 */
@Component
@Profile("demo")
@Order(10)
@EnableConfigurationProperties(DemoSeeder.DemoProperties.class)
public class DemoSeeder implements ApplicationRunner {

    @ConfigurationProperties("authkit.demo")
    public record DemoProperties(List<Fixture> accounts) {
        public DemoProperties {
            accounts = accounts == null ? List.of() : List.copyOf(accounts);
        }
    }

    public record Fixture(String login, String displayName, String password, @DefaultValue("USER") String role,
            String totpSecret) {
    }

    private static final Logger log = LoggerFactory.getLogger(DemoSeeder.class);

    private final AccountService accountService;
    private final AccountRepository accounts;
    private final TotpService totp;
    private final DemoProperties demo;
    private final AuthKitProperties properties;

    public DemoSeeder(AccountService accountService, AccountRepository accounts, TotpService totp,
            DemoProperties demo, AuthKitProperties properties) {
        this.accountService = accountService;
        this.accounts = accounts;
        this.totp = totp;
        this.demo = demo;
        this.properties = properties;
    }

    @Override
    public void run(ApplicationArguments args) {
        String host = properties.issuer().getHost();
        if (!"localhost".equals(host) && !"127.0.0.1".equals(host)) {
            throw new IllegalStateException("The demo profile only runs with a loopback issuer; refusing to seed "
                    + "fixture accounts for " + properties.issuer());
        }
        for (Fixture f : demo.accounts()) {
            Role role = Role.parse(f.role()).orElseThrow(() -> new IllegalStateException("Unknown role " + f.role()));
            accountService.createActiveFixture(f.login(), f.displayName(), f.password(), role);
            if (f.totpSecret() != null && !f.totpSecret().isBlank()) {
                accounts.findByLogin(f.login()).filter(a -> !totp.hasActive(a.id()))
                        .ifPresent(a -> totp.installFixtureSeed(a, f.totpSecret()));
            }
        }
        log.warn("DEMO MODE: {} synthetic fixture accounts are available. Never use the demo profile "
                + "outside your own machine.", demo.accounts().size());
    }
}
