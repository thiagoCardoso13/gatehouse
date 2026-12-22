package com.thiago.gatehouse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.ObjectMapper;

/** A real server on a real port with a real PostgreSQL, spoken to only over HTTP. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT)
@Import(ServerTest.Time.class)
abstract class ServerTest {
    static final PostgreSQLContainer DATABASE = new PostgreSQLContainer("postgres:17-alpine");
    static final int PORT = freePort();
    static final String ISSUER = "http://localhost:" + PORT;
    static final String APP = "https://app.example/callback";
    static final String WEB = "https://web.example/callback?tenant=1";
    static final String PASSWORD = "correct-horse-battery";
    static final String SECRET = "test-secret-of-the-web-client";
    static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    static final String CHALLENGE = Secrets.hash(VERIFIER);

    static {
        DATABASE.start();
    }

    /** A clock the tests can push forward, so expiry is tested without sleeping. */
    static final class MovingClock extends Clock {
        volatile Duration offset = Duration.ZERO;

        @Override
        public Instant instant() {
            return Instant.now().plus(offset);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }
    }

    @TestConfiguration
    static class Time {
        @Bean
        @Primary
        MovingClock testClock() {
            return new MovingClock();
        }
    }

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", DATABASE::getJdbcUrl);
        registry.add("spring.datasource.username", DATABASE::getUsername);
        registry.add("spring.datasource.password", DATABASE::getPassword);
        registry.add("server.port", () -> PORT);
        registry.add("gatehouse.issuer", () -> ISSUER);
        user(registry, 0, "alice", "Alice Example");
        user(registry, 1, "mallory", "Mallory <script>alert(1)</script>");
        client(registry, 0, "app", "Phone app", null, APP);
        client(registry, 1, "web", "Web shop <img src=x onerror=alert(1)>", SECRET, WEB);
        client(registry, 2, "other", "Another app", null, "https://other.example/callback");
    }

    private static void user(DynamicPropertyRegistry r, int i, String username, String name) {
        String key = "gatehouse.users[" + i + "].";
        r.add(key + "username", () -> username);
        r.add(key + "password", () -> PASSWORD);
        r.add(key + "name", () -> name);
        r.add(key + "email", () -> username + "@example.com");
    }

    private static void client(DynamicPropertyRegistry r, int i, String id, String name, String secret, String uri) {
        String key = "gatehouse.clients[" + i + "].";
        r.add(key + "id", () -> id);
        r.add(key + "name", () -> name);
        if (secret != null) {
            r.add(key + "secret", () -> secret);
        }
        r.add(key + "redirect-uris[0]", () -> uri);
        r.add(key + "scopes", () -> "openid,profile,email,offline_access,orders:read");
        r.add(key + "grant-types", () -> secret == null
                ? "authorization_code,refresh_token"
                : "authorization_code,refresh_token,client_credentials");
    }

    private static int freePort() {
        try (var socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Autowired
    JdbcTemplate db;
    @Autowired
    MovingClock clock;

    final HttpClient http = HttpClient.newHttpClient();
    final ObjectMapper json = new ObjectMapper();

    @BeforeEach
    void reset() {
        clock.offset = Duration.ZERO;
        db.update("delete from login_attempts");
    }

    // HTTP

    static String form(Map<String, String> fields) {
        var parts = new ArrayList<String>();
        fields.forEach((k, v) -> {
            if (v != null) {
                parts.add(URLEncoder.encode(k, StandardCharsets.UTF_8) + "="
                        + URLEncoder.encode(v, StandardCharsets.UTF_8));
            }
        });
        return String.join("&", parts);
    }

    static Map<String, String> map(String... pairs) {
        var map = new LinkedHashMap<String, String>();
        for (int i = 0; i < pairs.length; i += 2) {
            map.put(pairs[i], pairs[i + 1]);
        }
        return map;
    }

    HttpResponse<String> send(HttpRequest.Builder request) {
        try {
            return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        } catch (IOException | InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }

    static HttpRequest.Builder to(String path) {
        return HttpRequest.newBuilder(URI.create(ISSUER + path)).timeout(Duration.ofSeconds(30));
    }

    HttpResponse<String> post(String path, String body, String... headers) {
        var request = to(path).header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body));
        if (headers.length > 0) {
            request.headers(headers);
        }
        return send(request);
    }

    static String basic(String id, String secret) {
        return "Basic " + Base64.getEncoder().encodeToString((id + ":" + secret).getBytes(StandardCharsets.UTF_8));
    }

    @SuppressWarnings("unchecked")
    Map<String, Object> body(HttpResponse<String> response) {
        return json.readValue(response.body(), Map.class);
    }

    static Map<String, String> query(HttpResponse<?> response) {
        var query = new LinkedHashMap<String, String>();
        String raw = URI.create(location(response)).getRawQuery();
        for (String pair : raw.split("&")) {
            String[] kv = pair.split("=", 2);
            query.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8),
                    URLDecoder.decode(kv[1], StandardCharsets.UTF_8));
        }
        return query;
    }

    static String location(HttpResponse<?> response) {
        return response.headers().firstValue("location").orElse("");
    }

    static String hidden(HttpResponse<String> page, String name) {
        var match = Pattern.compile("name=" + name + " value=\"([^\"]*)\"").matcher(page.body());
        assertTrue(match.find(), () -> "no field " + name + " in " + page.body());
        return match.group(1);
    }

    static String sessionCookie(HttpResponse<?> response) {
        return response.headers().firstValue("set-cookie").map(c -> c.substring(0, c.indexOf(';'))).orElse(null);
    }

    // the flow, step by step

    static Map<String, String> authorization(String client, String redirectUri) {
        return map("response_type", "code", "client_id", client, "redirect_uri", redirectUri,
                "scope", "openid profile email offline_access", "state", "xyz", "nonce", "n-1",
                "code_challenge", CHALLENGE, "code_challenge_method", "S256");
    }

    HttpResponse<String> authorize(Map<String, String> parameters, String cookie) {
        var request = to("/authorize?" + form(parameters));
        if (cookie != null) {
            request.header("Cookie", cookie);
        }
        return send(request);
    }

    /** One browser: its cookie and the last page it was shown. */
    record Visit(String cookie, HttpResponse<String> page) {
        String request() {
            return hidden(page, "request");
        }

        String csrf() {
            return hidden(page, "csrf");
        }
    }

    Visit open(String client, String redirectUri) {
        var page = authorize(authorization(client, redirectUri), null);
        assertEquals(200, page.statusCode(), page.body());
        return new Visit(sessionCookie(page), page);
    }

    HttpResponse<String> login(Visit visit, String username, String password) {
        return post("/login", form(map("request", visit.request(), "csrf", visit.csrf(), "username", username,
                "password", password)), "Cookie", visit.cookie());
    }

    Visit signIn(Visit visit, String username) {
        var consent = login(visit, username, PASSWORD);
        assertEquals(200, consent.statusCode(), consent.body());
        return new Visit(sessionCookie(consent), consent);
    }

    HttpResponse<String> decide(Visit visit, String decision) {
        return post("/consent", form(map("request", visit.request(), "csrf", visit.csrf(), "decision", decision)),
                "Cookie", visit.cookie());
    }

    String code(String client, String redirectUri) {
        var answer = decide(signIn(open(client, redirectUri), "alice"), "allow");
        assertEquals(303, answer.statusCode(), answer.body());
        return query(answer).get("code");
    }

    static Map<String, String> exchange(String code) {
        return map("grant_type", "authorization_code", "client_id", "app", "code", code, "redirect_uri", APP,
                "code_verifier", VERIFIER);
    }

    HttpResponse<String> token(Map<String, String> fields) {
        return post("/token", form(fields));
    }

    static Map<String, String> refresh(String token) {
        return map("grant_type", "refresh_token", "client_id", "app", "refresh_token", token);
    }

    Map<String, Object> tokens() {
        var response = token(exchange(code("app", APP)));
        assertEquals(200, response.statusCode(), response.body());
        return body(response);
    }

    int userinfo(Object accessToken) {
        return send(to("/userinfo").header("Authorization", "Bearer " + accessToken)).statusCode();
    }

    /** Releases all calls at the same moment. */
    static <T> List<T> together(int count, Callable<T> call) {
        var start = new CountDownLatch(1);
        try (var pool = Executors.newFixedThreadPool(count)) {
            var pending = new ArrayList<java.util.concurrent.Future<T>>();
            for (int i = 0; i < count; i++) {
                pending.add(pool.submit(() -> {
                    start.await();
                    return call.call();
                }));
            }
            start.countDown();
            var results = new ArrayList<T>();
            for (var f : pending) {
                results.add(f.get());
            }
            return results;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
