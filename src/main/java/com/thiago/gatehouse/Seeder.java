package com.thiago.gatehouse;

import java.util.UUID;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Component;

/** Users and clients come from configuration; there is deliberately no registration API. */
@Component
class Seeder implements ApplicationRunner {
    private final JdbcTemplate db;
    private final Settings settings;

    Seeder(JdbcTemplate db, Settings settings) {
        this.db = db;
        this.settings = settings;
    }

    @Override
    public void run(ApplicationArguments args) {
        var encoder = new BCryptPasswordEncoder();
        for (var u : settings.users()) {
            db.update("""
                    insert into users (id, username, password_hash, name, email) values (?, ?, ?, ?, ?)
                    on conflict (username) do nothing""",
                    UUID.randomUUID(), u.username(), encoder.encode(u.password()), u.name(), u.email());
        }
        for (var c : settings.clients()) {
            db.update("""
                    insert into clients (client_id, name, secret_hash, redirect_uris, scopes, grant_types)
                    values (?, ?, ?, ?, ?, ?)
                    on conflict (client_id) do update set name = excluded.name, secret_hash = excluded.secret_hash,
                        redirect_uris = excluded.redirect_uris, scopes = excluded.scopes,
                        grant_types = excluded.grant_types""",
                    c.id(), c.name(), c.secret() == null ? null : Secrets.hash(c.secret()),
                    c.redirectUris() == null ? "" : String.join("\n", c.redirectUris()),
                    String.join(" ", c.scopes()), String.join(" ", c.grantTypes()));
        }
    }
}
