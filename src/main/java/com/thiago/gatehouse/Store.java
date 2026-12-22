package com.thiago.gatehouse;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Repository;

/**
 * All the SQL. "Only once" rules are single conditional statements (update or delete with a WHERE that
 * the first caller makes false), so two requests arriving together cannot both win.
 */
@Repository
class Store {
    private final JdbcTemplate db;
    private final Clock clock;

    Store(JdbcTemplate db, Clock clock) {
        this.db = db;
        this.clock = clock;
    }

    record User(UUID id, String username, String passwordHash, String name, String email) {}

    record Session(String idHash, String csrf, UUID userId, Instant authTime) {}

    record AuthRequest(String id, String clientId, String redirectUri, String scope, String state, String nonce,
                       String codeChallenge) {}

    record Grant(UUID id, String clientId, UUID userId, String scope, Instant authTime, Instant expiresAt,
                 boolean revoked) {}

    record Code(Grant grant, String redirectUri, String codeChallenge, String nonce, boolean expired) {}

    record Token(Grant grant, String kind, String scope, Instant issuedAt, Instant expiresAt, boolean used) {}

    Instant now() {
        return clock.instant();
    }

    private Timestamp at(Duration fromNow) {
        return Timestamp.from(now().plus(fromNow));
    }

    private static <T> Optional<T> first(List<T> rows) {
        return rows.stream().findFirst();
    }

    private static Instant instant(ResultSet row, String column) throws SQLException {
        Timestamp value = row.getTimestamp(column);
        return value == null ? null : value.toInstant();
    }

    // clients and users

    Optional<Client> client(String id) {
        return first(db.query("select * from clients where client_id = ?", (r, n) -> new Client(
                r.getString("client_id"), r.getString("name"), r.getString("secret_hash"),
                r.getString("redirect_uris").lines().toList(),
                Client.words(r.getString("scopes")), Client.words(r.getString("grant_types"))), id));
    }

    private static final RowMapper<User> USER = (r, n) -> new User(r.getObject("id", UUID.class),
            r.getString("username"), r.getString("password_hash"), r.getString("name"), r.getString("email"));

    Optional<User> userByName(String username) {
        return first(db.query("select * from users where username = ?", USER, username));
    }

    Optional<User> user(UUID id) {
        return first(db.query("select * from users where id = ?", USER, id));
    }

    /**
     * Records the attempt first and counts afterwards. Counting first would let many parallel guesses
     * all read the same low number.
     */
    boolean allowLoginAttempt(String username, int limit, Duration window) {
        db.update("insert into login_attempts (username, at) values (?, ?)", username, at(Duration.ZERO));
        Integer count = db.queryForObject("select count(*) from login_attempts where username = ? and at > ?",
                Integer.class, username, at(window.negated()));
        return count != null && count <= limit;
    }

    void clearLoginAttempts(String username) {
        db.update("delete from login_attempts where username = ?", username);
    }

    // sessions

    /** Returns the value for the cookie; only its hash is stored. */
    String createSession(UUID userId, Duration lifetime) {
        String id = Secrets.random();
        db.update("insert into sessions (id_hash, csrf, user_id, auth_time, expires_at) values (?, ?, ?, ?, ?)",
                Secrets.hash(id), Secrets.random(), userId, userId == null ? null : at(Duration.ZERO), at(lifetime));
        return id;
    }

    Optional<Session> session(String id) {
        return first(db.query("select * from sessions where id_hash = ? and expires_at > ?",
                (r, n) -> new Session(r.getString("id_hash"), r.getString("csrf"),
                        r.getObject("user_id", UUID.class), instant(r, "auth_time")),
                Secrets.hash(id), at(Duration.ZERO)));
    }

    void deleteSession(String idHash) {
        db.update("delete from sessions where id_hash = ?", idHash);
    }

    // pending authorization requests

    String saveAuthRequest(String sessionHash, AuthRequest request, Duration lifetime) {
        String id = Secrets.random();
        db.update("""
                insert into auth_requests (id, session_hash, client_id, redirect_uri, scope, state, nonce,
                    code_challenge, expires_at) values (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                id, sessionHash, request.clientId(), request.redirectUri(), request.scope(), request.state(),
                request.nonce(), request.codeChallenge(), at(lifetime));
        return id;
    }

    private static final RowMapper<AuthRequest> AUTH_REQUEST = (r, n) -> new AuthRequest(r.getString("id"),
            r.getString("client_id"), r.getString("redirect_uri"), r.getString("scope"), r.getString("state"),
            r.getString("nonce"), r.getString("code_challenge"));

    /** Only the session that started a request can see it. */
    Optional<AuthRequest> authRequest(String id, String sessionHash) {
        return first(db.query("select * from auth_requests where id = ? and session_hash = ? and expires_at > ?",
                AUTH_REQUEST, id, sessionHash, at(Duration.ZERO)));
    }

    /** Takes the request out, so a consent form can be answered once. */
    Optional<AuthRequest> takeAuthRequest(String id, String sessionHash) {
        return first(db.query(
                "delete from auth_requests where id = ? and session_hash = ? and expires_at > ? returning *",
                AUTH_REQUEST, id, sessionHash, at(Duration.ZERO)));
    }

    void moveAuthRequest(String id, String newSessionHash) {
        db.update("update auth_requests set session_hash = ? where id = ?", newSessionHash, id);
    }

    // grants, codes, tokens

    Grant createGrant(String clientId, UUID userId, String scope, Instant authTime, Duration lifetime) {
        var grant = new Grant(UUID.randomUUID(), clientId, userId, scope, authTime, now().plus(lifetime), false);
        db.update("insert into grants (id, client_id, user_id, scope, auth_time, expires_at) values (?, ?, ?, ?, ?, ?)",
                grant.id(), clientId, userId, scope, authTime == null ? null : Timestamp.from(authTime),
                Timestamp.from(grant.expiresAt()));
        return grant;
    }

    void revokeGrant(UUID id) {
        db.update("update grants set revoked_at = ? where id = ? and revoked_at is null", at(Duration.ZERO), id);
    }

    private static Grant grant(ResultSet r) throws SQLException {
        return new Grant(r.getObject("grant_id", UUID.class), r.getString("client_id"),
                r.getObject("user_id", UUID.class), r.getString("grant_scope"), instant(r, "auth_time"),
                instant(r, "grant_expires_at"), r.getTimestamp("revoked_at") != null);
    }

    private static final String GRANT_COLUMNS = """
            g.id as grant_id, g.client_id, g.user_id, g.scope as grant_scope, g.auth_time,
            g.expires_at as grant_expires_at, g.revoked_at""";

    String createCode(Grant grant, String redirectUri, String challenge, String nonce, Duration lifetime) {
        String code = Secrets.random();
        db.update("""
                insert into codes (code_hash, grant_id, redirect_uri, code_challenge, nonce, expires_at)
                values (?, ?, ?, ?, ?, ?)""",
                Secrets.hash(code), grant.id(), redirectUri, challenge, nonce, at(lifetime));
        return code;
    }

    Optional<Code> code(String code) {
        return first(db.query("select c.*, c.expires_at as code_expires_at, " + GRANT_COLUMNS
                        + " from codes c join grants g on g.id = c.grant_id where c.code_hash = ?",
                (r, n) -> new Code(grant(r), r.getString("redirect_uri"), r.getString("code_challenge"),
                        r.getString("nonce"), !instant(r, "code_expires_at").isAfter(now())),
                Secrets.hash(code)));
    }

    /** True for exactly one caller. */
    boolean useCode(String code) {
        return db.update("update codes set used_at = ? where code_hash = ? and used_at is null",
                at(Duration.ZERO), Secrets.hash(code)) == 1;
    }

    /** A token never outlives its grant. */
    String createToken(Grant grant, String kind, String scope, Duration lifetime) {
        String token = Secrets.random();
        Instant expires = now().plus(lifetime);
        if (expires.isAfter(grant.expiresAt())) {
            expires = grant.expiresAt();
        }
        db.update("""
                insert into tokens (token_hash, grant_id, kind, scope, issued_at, expires_at)
                values (?, ?, ?, ?, ?, ?)""",
                Secrets.hash(token), grant.id(), kind, scope, at(Duration.ZERO), Timestamp.from(expires));
        return token;
    }

    Optional<Token> token(String token) {
        return first(db.query("select t.*, " + GRANT_COLUMNS
                        + " from tokens t join grants g on g.id = t.grant_id where t.token_hash = ?",
                (r, n) -> new Token(grant(r), r.getString("kind"), r.getString("scope"), instant(r, "issued_at"),
                        instant(r, "expires_at"), r.getTimestamp("used_at") != null),
                Secrets.hash(token)));
    }

    /** True for exactly one caller. */
    boolean useToken(String token) {
        return db.update("update tokens set used_at = ? where token_hash = ? and used_at is null",
                at(Duration.ZERO), Secrets.hash(token)) == 1;
    }

    void deleteToken(String token) {
        db.update("delete from tokens where token_hash = ?", Secrets.hash(token));
    }

    /** Expired rows are already ignored by every query; this only stops the tables from growing. */
    @Scheduled(fixedDelay = 3_600_000)
    void purge() {
        var now = at(Duration.ZERO);
        db.update("delete from sessions where expires_at <= ?", now);
        db.update("delete from auth_requests where expires_at <= ?", now);
        db.update("delete from grants where expires_at <= ?", now);
        db.update("delete from login_attempts where at <= ?", at(Duration.ofDays(-1)));
    }
}
