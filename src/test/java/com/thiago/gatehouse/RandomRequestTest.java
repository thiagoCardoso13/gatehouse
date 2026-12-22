package com.thiago.gatehouse;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;

/** Whatever arrives, the answer is a refusal and never a server error. */
class RandomRequestTest extends ServerTest {
    private static final List<String> NAMES = List.of("client_id", "redirect_uri", "response_type", "scope",
            "state", "nonce", "code_challenge", "code_challenge_method", "prompt", "max_age", "request", "csrf",
            "username", "password", "decision", "grant_type", "code", "code_verifier", "refresh_token", "token",
            "client_secret");
    private static final List<String> VALUES = List.of("", "app", "web", APP, "code", "openid", "S256", CHALLENGE,
            VERIFIER, "authorization_code", "refresh_token", "client_credentials", "none", "login", "0", "-1",
            "999999999", "99999999999999999999", "%00", "a%00b", "%0d%0aSet-Cookie:x=1", "%ff%fe", "%E2%80%AE",
            "%27%20or%201%3D1--", "%3Cscript%3E", "x".repeat(300), "%F0%9F%94%91".repeat(30), "allow", SECRET);

    private static String junk(Random random) {
        var parts = new ArrayList<String>();
        for (int i = random.nextInt(9); i > 0; i--) {
            String value = VALUES.get(random.nextInt(VALUES.size()));
            parts.add(NAMES.get(random.nextInt(NAMES.size())) + "="
                    + (value.contains("://") ? java.net.URLEncoder.encode(value, java.nio.charset.StandardCharsets.UTF_8)
                            : value));
        }
        return String.join("&", parts);
    }

    @Test
    void junkIsRefusedWithoutServerErrors() {
        int requests = Integer.getInteger("junk", 3000);
        var random = new Random(1);
        var visit = signIn(open("app", APP), "alice");
        List<String> paths = List.of("/authorize", "/login", "/consent", "/token", "/revoke", "/introspect",
                "/userinfo");
        for (int i = 0; i < requests; i++) {
            String path = paths.get(random.nextInt(paths.size()));
            String body = junk(random);
            // half the requests get past the first checks, to reach deeper code
            if (random.nextBoolean()) {
                if (path.equals("/authorize")) {
                    body = form(authorization("app", APP)).replaceAll("&(scope|state|nonce)=[^&]*", "") + "&" + body;
                } else if (path.equals("/token")) {
                    body = "client_id=app&grant_type=" + (random.nextBoolean() ? "authorization_code" : "refresh_token")
                            + "&" + body;
                } else if (path.equals("/login") || path.equals("/consent")) {
                    body = "csrf=" + visit.csrf() + "&" + body;
                }
            }
            var request = path.equals("/authorize")
                    ? send(to(path + "?" + body).header("Cookie", visit.cookie()))
                    : post(path, body, "Cookie", visit.cookie());
            String sent = path + " " + body;
            assertTrue(request.statusCode() < 500, () -> request.statusCode() + " for " + sent);
            if (path.equals("/token")) {
                assertTrue(request.statusCode() != 200 || body.contains("client_credentials"), sent);
            }
        }
    }
}
