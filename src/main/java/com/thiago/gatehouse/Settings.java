package com.thiago.gatehouse;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("gatehouse")
public record Settings(String issuer, List<User> users, List<Client> clients) {
    public Settings {
        users = users == null ? List.of() : users;
        clients = clients == null ? List.of() : clients;
    }

    public record User(String username, String password, String name, String email) {}

    /** A client without a secret is a public client: PKCE is what protects it. */
    public record Client(String id, String name, String secret, List<String> redirectUris,
                         List<String> scopes, List<String> grantTypes) {}
}
