package io.ariovistas.authkit.issuer;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class AuthKitIssuerApplication {

    public static void main(String[] args) {
        SpringApplication.run(AuthKitIssuerApplication.class, args);
    }
}
