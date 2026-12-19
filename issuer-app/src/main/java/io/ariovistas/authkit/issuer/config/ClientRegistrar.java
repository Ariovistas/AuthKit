package io.ariovistas.authkit.issuer.config;

import io.ariovistas.authkit.issuer.clients.ClientAdminService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/** Registers (or updates) the clients listed in {@code authkit.clients} at startup. */
@Component
@Order(5)
public class ClientRegistrar implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(ClientRegistrar.class);

    private final ClientAdminService clients;
    private final AuthKitProperties properties;

    public ClientRegistrar(ClientAdminService clients, AuthKitProperties properties) {
        this.clients = clients;
        this.properties = properties;
    }

    @Override
    public void run(ApplicationArguments args) {
        for (AuthKitProperties.Client client : properties.clients()) {
            clients.syncFromConfig(client);
            log.info("Registered client '{}' ({})", client.clientId(),
                    client.isResourceServer() ? "resource server" : "web app");
        }
    }
}
