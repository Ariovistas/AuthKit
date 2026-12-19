package io.ariovistas.authkit.issuer.account;

import java.util.stream.Collectors;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

/**
 * Loads accounts for the login form. Only ACTIVE accounts with a password can sign in; invited
 * and disabled accounts are reported as disabled (the login page shows one generic message).
 */
@Service
public class AccountUserDetailsService implements UserDetailsService {

    private final AccountRepository accounts;

    public AccountUserDetailsService(AccountRepository accounts) {
        this.accounts = accounts;
    }

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        String login = username == null ? "" : username.strip().toLowerCase(java.util.Locale.ROOT);
        Account account = accounts.findByLogin(login)
                .orElseThrow(() -> new UsernameNotFoundException("Unknown account"));
        boolean enabled = account.status().canAuthenticate() && account.passwordHash() != null;
        return User.withUsername(account.login())
                .password(account.passwordHash() == null ? "{noop}!" : account.passwordHash())
                .disabled(!enabled)
                .authorities(account.roles().stream().map(r -> new SimpleGrantedAuthority("ROLE_" + r))
                        .collect(Collectors.toList()))
                .build();
    }
}
