package io.ariovistas.authkit.issuer.account;

import io.ariovistas.authkit.issuer.config.AuthKitProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/**
 * First-administrator bootstrap (plan C015): when no administrator exists and
 * {@code authkit.bootstrap-admin} names a login, an invitation is created and its one-time link is
 * printed to the operator's console. There is no default admin password.
 */
@Component
@Order(20)
public class BootstrapAdmin implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(BootstrapAdmin.class);

    private final AccountRepository accounts;
    private final AccountService accountService;
    private final AuthKitProperties properties;

    public BootstrapAdmin(AccountRepository accounts, AccountService accountService, AuthKitProperties properties) {
        this.accounts = accounts;
        this.accountService = accountService;
        this.properties = properties;
    }

    @Override
    public void run(ApplicationArguments args) {
        String login = properties.bootstrapAdmin();
        if (login == null || login.isBlank()) {
            if (!accounts.anyActiveAdmin()) {
                log.warn("No administrator exists. Set authkit.bootstrap-admin (or AUTHKIT_BOOTSTRAP_ADMIN) "
                        + "to print a one-time invitation link for the first administrator.");
            }
            return;
        }
        if (accounts.anyActiveAdmin()) {
            return;
        }
        AccountService.Invitation invitation = accountService.invite(login, "Administrator", true, "bootstrap");
        String base = properties.issuer().toString().replaceAll("/$", "");
        log.warn("\n\n  First administrator invitation for '{}' (valid until {}):\n  {}/invite?token={}\n",
                invitation.login(), invitation.expiresAt(), base, invitation.token());
    }
}
