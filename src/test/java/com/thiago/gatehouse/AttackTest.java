package com.thiago.gatehouse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** Each test is something an attacker tries. It passes when the attack fails. */
class AttackTest extends ServerTest {

    private void refused(HttpResponse<String> response, String error) {
        assertTrue(response.statusCode() >= 400, () -> response.statusCode() + " " + response.body());
        assertEquals(error, body(response).get("error"), response.body());
    }

    private void refusedOnTheSpot(HttpResponse<String> response) {
        assertEquals(400, response.statusCode(), () -> location(response));
        assertEquals("", location(response), "must not redirect anywhere");
    }

    // a stolen or replayed code

    @Test
    @DisplayName("Replay an authorization code")
    void replayedCode() {
        String code = code("app", APP);
        var tokens = body(token(exchange(code)));
        refused(token(exchange(code)), "invalid_grant");
        assertEquals(401, userinfo(tokens.get("access_token")), "tokens from that code must be revoked");
        refused(token(refresh((String) tokens.get("refresh_token"))), "invalid_grant");
    }

    @Test
    @DisplayName("Redeem one code from many requests at once")
    void concurrentCodeRedemption() {
        for (int round = 0; round < 5; round++) {
            String code = code("app", APP);
            var responses = together(12, () -> token(exchange(code)));
            assertEquals(1, responses.stream().filter(r -> r.statusCode() == 200).count());
        }
    }

    @Test
    @DisplayName("Use an intercepted code without the PKCE verifier")
    void interceptedCode() {
        String code = code("app", APP);
        var fields = exchange(code);
        fields.put("code_verifier", "A".repeat(43));
        refused(token(fields), "invalid_grant");
        fields.remove("code_verifier");
        refused(token(fields), "invalid_request");
        // the failed tries must not have spent the code of the honest client
        assertEquals(200, token(exchange(code)).statusCode());
    }

    @Test
    @DisplayName("Revoke a user's tokens by replaying a leaked code")
    void revocationByLeakedCode() {
        String code = code("app", APP);
        var tokens = body(token(exchange(code)));
        var fields = exchange(code);
        fields.put("code_verifier", "A".repeat(43));
        refused(token(fields), "invalid_grant");
        assertEquals(200, userinfo(tokens.get("access_token")));
    }

    @Test
    @DisplayName("Downgrade PKCE: no challenge, or method plain")
    void pkceDowngrade() {
        for (String method : new String[] {null, "plain", "s256"}) {
            var parameters = authorization("app", APP);
            parameters.put("code_challenge", VERIFIER);
            parameters.put("code_challenge_method", method);
            assertEquals("invalid_request", query(authorize(parameters, null)).get("error"), "method " + method);
        }
        var parameters = authorization("app", APP);
        parameters.remove("code_challenge");
        assertEquals("invalid_request", query(authorize(parameters, null)).get("error"));
    }

    @Test
    @DisplayName("Redeem another client's code")
    void codeOfAnotherClient() {
        var fields = exchange(code("app", APP));
        fields.put("client_id", "other");
        refused(token(fields), "invalid_grant");
    }

    @Test
    @DisplayName("Change the redirect URI between the two steps")
    void redirectUriChangedAtTheTokenEndpoint() {
        var fields = exchange(code("app", APP));
        fields.put("redirect_uri", APP + "/elsewhere");
        refused(token(fields), "invalid_grant");
    }

    @Test
    @DisplayName("Use a code after its 60 seconds")
    void expiredCode() {
        String code = code("app", APP);
        clock.offset = Duration.ofSeconds(61);
        refused(token(exchange(code)), "invalid_grant");
    }

    // sending the user, and the code, somewhere else

    @Test
    @DisplayName("Point redirect_uri at a look-alike address")
    void lookAlikeRedirectUris() {
        for (String uri : List.of("https://app.example/callback/", "https://app.example/callback/../evil",
                "https://app.example/callback?next=https://evil.example", "https://app.example.evil.example/callback",
                "https://app.example@evil.example/callback", "http://app.example/callback",
                "https://APP.example/callback", "https://app.example/callbac", "https://evil.example/")) {
            refusedOnTheSpot(authorize(authorization("app", uri), null));
        }
        refusedOnTheSpot(authorize(authorization("app", null), null));
    }

    @Test
    @DisplayName("Use the error response as an open redirect")
    void openRedirectThroughErrors() {
        var parameters = authorization("nobody", "https://evil.example/");
        parameters.put("response_type", "nonsense");
        refusedOnTheSpot(authorize(parameters, null));
        parameters.put("client_id", "app");
        refusedOnTheSpot(authorize(parameters, null));
    }

    @Test
    @DisplayName("Send redirect_uri twice")
    void repeatedParameter() {
        var twice = send(to("/authorize?" + form(authorization("app", APP)) + "&redirect_uri=https://evil.example/"));
        refusedOnTheSpot(twice);
        refused(post("/token", form(exchange("x")) + "&client_id=web"), "invalid_request");
    }

    // tokens

    @Test
    @DisplayName("Use a stolen refresh token after its owner did")
    void reusedRefreshToken() {
        var first = tokens();
        var second = body(token(refresh((String) first.get("refresh_token"))));
        refused(token(refresh((String) first.get("refresh_token"))), "invalid_grant");
        refused(token(refresh((String) second.get("refresh_token"))), "invalid_grant");
        assertEquals(401, userinfo(second.get("access_token")));
    }

    @Test
    @DisplayName("Use one refresh token from many requests at once")
    void concurrentRefresh() {
        for (int round = 0; round < 5; round++) {
            String refreshToken = (String) tokens().get("refresh_token");
            var responses = together(12, () -> token(refresh(refreshToken)));
            var winners = responses.stream().filter(r -> r.statusCode() == 200).toList();
            assertEquals(1, winners.size());
            assertEquals(401, userinfo(body(winners.getFirst()).get("access_token")), "the family is revoked");
        }
    }

    @Test
    @DisplayName("Refresh another client's token")
    void refreshTokenOfAnotherClient() {
        var tokens = tokens();
        var fields = refresh((String) tokens.get("refresh_token"));
        fields.put("client_id", "other");
        refused(token(fields), "invalid_grant");
        assertEquals(200, userinfo(tokens.get("access_token")));
    }

    @Test
    @DisplayName("Ask for more scope while refreshing")
    void scopeEscalation() {
        var fields = refresh((String) tokens().get("refresh_token"));
        fields.put("scope", "openid orders:read");
        refused(token(fields), "invalid_scope");
    }

    @Test
    @DisplayName("Keep refreshing forever")
    void refreshNeverExtendsTheGrant() {
        String refreshToken = (String) tokens().get("refresh_token");
        clock.offset = Duration.ofDays(20);
        refreshToken = (String) body(token(refresh(refreshToken))).get("refresh_token");
        clock.offset = Duration.ofDays(31);
        refused(token(refresh(refreshToken)), "invalid_grant");
    }

    @Test
    @DisplayName("Use an access token after it expired or was revoked")
    void deadAccessToken() {
        var tokens = tokens();
        clock.offset = Duration.ofMinutes(11);
        assertEquals(401, userinfo(tokens.get("access_token")));
        clock.offset = Duration.ZERO;
        post("/revoke", form(map("client_id", "app", "token", (String) tokens.get("refresh_token"))));
        assertEquals(401, userinfo(tokens.get("access_token")));
        refused(token(refresh((String) tokens.get("refresh_token"))), "invalid_grant");
    }

    @Test
    @DisplayName("Revoke or inspect another client's token")
    void othersTokens() {
        var tokens = tokens();
        String access = (String) tokens.get("access_token");
        assertEquals(200, post("/revoke", form(map("client_id", "other", "token", access))).statusCode());
        assertEquals(200, userinfo(access));
        var seen = body(post("/introspect", form(map("token", access)), "Authorization", basic("web", SECRET)));
        assertEquals(1, seen.size());
        assertEquals(false, seen.get("active"));
        refused(post("/introspect", form(map("token", access, "client_id", "app"))), "invalid_client");
    }

    @Test
    @DisplayName("Read usable tokens out of a database dump")
    void databaseDump() {
        var visit = signIn(open("app", APP), "alice");
        var answer = decide(visit, "allow");
        String code = query(answer).get("code");
        var tokens = body(token(exchange(code)));
        var dump = new StringBuilder();
        for (String table : List.of("users", "clients", "sessions", "grants", "codes", "tokens")) {
            dump.append(db.queryForList("select * from " + table));
        }
        String cookie = visit.cookie().substring(visit.cookie().indexOf('=') + 1);
        for (String secret : List.of(code, (String) tokens.get("access_token"),
                (String) tokens.get("refresh_token"), cookie, PASSWORD, SECRET)) {
            assertFalse(dump.toString().contains(secret), "found in clear: " + secret);
        }
    }

    // client authentication

    @Test
    @DisplayName("Act as a confidential client without its secret")
    void clientWithoutSecret() {
        var credentials = map("grant_type", "client_credentials");
        refused(post("/token", form(credentials), "Authorization", basic("web", "guess")), "invalid_client");
        credentials.put("client_id", "web");
        refused(token(credentials), "invalid_client");
        credentials.put("client_id", "app");
        refused(token(credentials), "unauthorized_client");
        credentials.put("client_secret", "anything");
        refused(token(credentials), "invalid_client");
    }

    @Test
    @DisplayName("Put the client secret in the URL")
    void secretInTheUrl() {
        refused(post("/token?client_id=web&client_secret=" + SECRET, "grant_type=client_credentials"),
                "invalid_request");
    }

    // the browser

    @Test
    @DisplayName("Approve a consent form from another site (CSRF)")
    void forgedConsent() {
        var visit = signIn(open("app", APP), "alice");
        for (String csrf : new String[] {null, "", "guess", open("app", APP).csrf()}) {
            var answer = post("/consent", form(map("request", visit.request(), "csrf", csrf, "decision", "allow")),
                    "Cookie", visit.cookie());
            assertNotEquals(303, answer.statusCode(), "csrf " + csrf);
        }
        var noCookie = post("/consent", form(map("request", visit.request(), "csrf", visit.csrf(),
                "decision", "allow")));
        assertEquals(403, noCookie.statusCode());
    }

    @Test
    @DisplayName("Sign the victim in to the attacker's pending request")
    void requestFromAnotherSession() {
        var attacker = open("app", APP);
        var victim = signIn(open("app", APP), "alice");
        var answer = post("/consent", form(map("request", attacker.request(), "csrf", victim.csrf(),
                "decision", "allow")), "Cookie", victim.cookie());
        assertEquals(400, answer.statusCode());
        assertEquals("", location(answer));
    }

    @Test
    @DisplayName("Plant a session id before the victim signs in")
    void sessionFixation() {
        var planted = open("app", APP);
        var victim = signIn(planted, "alice");
        assertNotEquals(planted.cookie(), victim.cookie());
        var page = authorize(authorization("app", APP), planted.cookie());
        assertTrue(page.body().contains("action=/login"), "the planted id must not be signed in");
    }

    @Test
    @DisplayName("Answer the same consent form twice")
    void consentTwice() {
        var visit = signIn(open("app", APP), "alice");
        assertEquals(303, decide(visit, "allow").statusCode());
        assertEquals(400, decide(visit, "allow").statusCode());
    }

    @Test
    @DisplayName("Guess a password")
    void passwordGuessing() {
        var visit = open("app", APP);
        for (int i = 0; i < 5; i++) {
            assertEquals(200, login(visit, "alice", "guess-" + i).statusCode());
        }
        assertEquals(429, login(visit, "alice", PASSWORD).statusCode(), "even the right one, for a while");
        clock.offset = Duration.ofMinutes(6);
        assertTrue(login(open("app", APP), "alice", PASSWORD).body().contains("Allow access?"));
    }

    @Test
    @DisplayName("Guess many passwords in parallel to get past the limit")
    void parallelPasswordGuessing() {
        var visit = open("app", APP);
        var responses = together(30, () -> login(visit, "alice", "guess"));
        long checked = responses.stream().filter(r -> r.statusCode() == 200).count();
        assertTrue(checked <= 5, "passwords checked: " + checked);
    }

    @Test
    @DisplayName("Break sign-in with an enormous username")
    void enormousUsername() {
        var random = new java.util.Random(7);
        var name = new StringBuilder();
        random.ints(20_000, 'a', 'z' + 1).forEach(c -> name.append((char) c));
        var response = login(open("app", APP), name.toString(), "x");
        assertEquals(400, response.statusCode(), response.body());
    }

    @Test
    @DisplayName("Find out which usernames exist")
    void userEnumeration() {
        var known = login(open("app", APP), "alice", "wrong");
        var unknown = login(open("app", APP), "nobody", "wrong");
        assertEquals(known.statusCode(), unknown.statusCode());
        assertEquals(message(known), message(unknown));
    }

    private static String message(HttpResponse<String> page) {
        return page.body().replaceAll("value=\"[^\"]*\"", "");
    }

    @Test
    @DisplayName("Inject script into the sign-in and consent pages")
    void crossSiteScripting() {
        var failed = login(open("app", APP), "\"><script>alert(1)</script>", "x");
        assertFalse(failed.body().contains("<script"), failed.body());
        var consent = signIn(open("web", WEB), "alice").page();
        assertFalse(consent.body().contains("<img"), consent.body());
        assertTrue(consent.body().contains("&lt;img"));
    }

    @Test
    @DisplayName("Frame the consent page (clickjacking)")
    void clickjacking() {
        var page = signIn(open("app", APP), "alice").page();
        assertEquals("DENY", page.headers().firstValue("x-frame-options").orElse(null));
        assertTrue(page.headers().firstValue("content-security-policy").orElse("").contains("frame-ancestors 'none'"));
    }

    @Test
    @DisplayName("Read the session cookie from script or send it cross-site")
    void cookieFlags() {
        String cookie = authorize(authorization("app", APP), null).headers().firstValue("set-cookie").orElse("");
        assertTrue(cookie.contains("HttpOnly"), cookie);
        assertTrue(cookie.contains("SameSite=Lax"), cookie);
    }

    @Test
    @DisplayName("Mix up two identity providers")
    void issuerInEveryAnswer() {
        var answer = decide(signIn(open("app", APP), "alice"), "allow");
        assertEquals(ISSUER, query(answer).get("iss"));
        var parameters = authorization("app", APP);
        parameters.put("scope", "admin");
        var error = query(authorize(parameters, null));
        assertEquals("invalid_scope", error.get("error"));
        assertEquals(ISSUER, error.get("iss"));
        assertNull(error.get("code"));
    }
}
