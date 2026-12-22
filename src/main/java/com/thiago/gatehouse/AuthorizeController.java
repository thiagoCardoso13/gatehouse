package com.thiago.gatehouse;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/** The part of the flow that happens in the user's browser. */
@RestController
class AuthorizeController {
    static final Duration SESSION = Duration.ofHours(1);
    static final Duration PENDING = Duration.ofMinutes(10);
    static final Duration CODE = Duration.ofSeconds(60);
    static final int LOGIN_LIMIT = 5;
    static final Duration LOGIN_WINDOW = Duration.ofMinutes(5);
    private static final Pattern CHALLENGE = Pattern.compile("[A-Za-z0-9_-]{43}");

    private final Store store;
    private final Settings settings;
    private final BCryptPasswordEncoder passwords = new BCryptPasswordEncoder();
    /** Checked when the user does not exist, so that both cases take the same time. */
    private final String dummyHash = passwords.encode(Secrets.random());

    AuthorizeController(Store store, Settings settings) {
        this.store = store;
        this.settings = settings;
    }

    @GetMapping("/authorize")
    ResponseEntity<String> authorize(HttpServletRequest request, HttpServletResponse response) {
        // Until both the client and the redirect URI are known to be good, errors stay on this server:
        // redirecting them would make this an open redirector.
        Client client;
        String redirectUri;
        try {
            client = store.client(Params.require(request, "client_id"))
                    .orElseThrow(() -> OAuthException.invalidRequest("unknown client"));
            redirectUri = Params.require(request, "redirect_uri");
            if (!client.redirectUris().contains(redirectUri)) {
                throw OAuthException.invalidRequest("redirect_uri is not registered for this client");
            }
        } catch (OAuthException e) {
            return Pages.error(400, e.getMessage());
        }

        String state = null;
        try {
            state = Params.get(request, "state");
            if (Params.get(request, "request") != null) {
                throw new OAuthException(400, "request_not_supported", "request objects are not supported");
            }
            if (Params.get(request, "request_uri") != null) {
                throw new OAuthException(400, "request_uri_not_supported", "request_uri is not supported");
            }
            if (!client.grantTypes().contains("authorization_code")) {
                throw new OAuthException(400, "unauthorized_client", "this client may not use the code flow");
            }
            if (!"code".equals(Params.require(request, "response_type"))) {
                throw new OAuthException(400, "unsupported_response_type", "only response_type=code");
            }
            Set<String> scopes = Client.words(Params.require(request, "scope"));
            if (scopes.isEmpty() || !client.scopes().containsAll(scopes)) {
                throw OAuthException.invalidScope("scope not allowed for this client");
            }
            // PKCE is required of every client, and "plain" (the default when the method is missing) is not
            // accepted: it would put the secret itself in the URL.
            String challenge = Params.require(request, "code_challenge");
            if (!"S256".equals(Params.get(request, "code_challenge_method"))) {
                throw OAuthException.invalidRequest("code_challenge_method must be S256");
            }
            if (!CHALLENGE.matcher(challenge).matches()) {
                throw OAuthException.invalidRequest("malformed code_challenge");
            }
            String nonce = Params.get(request, "nonce");
            Set<String> prompt = Client.words(Params.get(request, "prompt"));
            String maxAge = Params.get(request, "max_age");

            String cookie = cookie(request);
            Optional<Store.Session> session = cookie == null ? Optional.empty() : store.session(cookie);
            boolean signedIn = session.map(s -> s.userId() != null && !prompt.contains("login")
                    && fresh(s, maxAge)).orElse(false);
            if (prompt.contains("none")) {
                // No screen may be shown, and consent is always asked, so this can only report why.
                throw new OAuthException(400, signedIn ? "consent_required" : "login_required", "user action needed");
            }
            if (session.isEmpty()) {
                cookie = startSession(response, store.createSession(null, SESSION));
                session = store.session(cookie);
            }
            var pending = new Store.AuthRequest(null, client.id(), redirectUri, String.join(" ", scopes), state,
                    nonce, challenge);
            String id = store.saveAuthRequest(session.get().idHash(), pending, PENDING);
            if (signedIn) {
                Store.User user = store.user(session.get().userId()).orElseThrow();
                return Pages.consent(id, session.get().csrf(), client, user, pending.scope(), redirectUri);
            }
            return Pages.login(200, id, session.get().csrf(), "", null, redirectUri);
        } catch (OAuthException e) {
            return redirect(redirectUri, "error", e.error, "error_description", e.getMessage(), "state", state);
        }
    }

    private boolean fresh(Store.Session session, String maxAge) {
        if (maxAge == null) {
            return true;
        }
        if (!maxAge.matches("[0-9]{1,9}")) {
            throw OAuthException.invalidRequest("max_age must be a number of seconds");
        }
        return session.authTime().plusSeconds(Long.parseLong(maxAge)).isAfter(store.now());
    }

    @PostMapping("/login")
    ResponseEntity<String> login(HttpServletRequest request, HttpServletResponse response) {
        Store.Session session = checkedSession(request);
        String id = Params.require(request, "request");
        Store.AuthRequest pending = store.authRequest(id, session.idHash())
                .orElseThrow(() -> OAuthException.invalidRequest("this sign-in request is no longer valid"));
        String username = Params.require(request, "username");
        String password = Params.require(request, "password");
        // It is stored in an indexed column to count attempts, and PostgreSQL limits the size of those.
        if (username.length() > 100) {
            throw OAuthException.invalidRequest("username too long");
        }

        if (!store.allowLoginAttempt(username, LOGIN_LIMIT, LOGIN_WINDOW)) {
            return Pages.login(429, id, session.csrf(), username, "Too many attempts. Try again in a few minutes.",
                    pending.redirectUri());
        }
        Optional<Store.User> user = store.userByName(username);
        // bcrypt only reads the first 72 bytes and the library rejects more.
        boolean matches = password.getBytes(StandardCharsets.UTF_8).length <= 72
                && passwords.matches(password, user.map(Store.User::passwordHash).orElse(dummyHash));
        if (user.isEmpty() || !matches) {
            return Pages.login(200, id, session.csrf(), username, "Wrong username or password.",
                    pending.redirectUri());
        }
        store.clearLoginAttempts(username);

        // A new session id at sign-in: an id planted in the browser beforehand is worth nothing afterwards.
        String cookie = startSession(response, store.createSession(user.get().id(), SESSION));
        Store.Session signedIn = store.session(cookie).orElseThrow();
        store.moveAuthRequest(id, signedIn.idHash());
        store.deleteSession(session.idHash());
        Client client = store.client(pending.clientId()).orElseThrow();
        return Pages.consent(id, signedIn.csrf(), client, user.get(), pending.scope(), pending.redirectUri());
    }

    @PostMapping("/consent")
    ResponseEntity<String> consent(HttpServletRequest request) {
        Store.Session session = checkedSession(request);
        if (session.userId() == null) {
            return Pages.error(403, "sign in first");
        }
        String decision = Params.require(request, "decision");
        Store.AuthRequest pending = store.takeAuthRequest(Params.require(request, "request"), session.idHash())
                .orElseThrow(() -> OAuthException.invalidRequest("this request was already answered or expired"));
        if (!"allow".equals(decision)) {
            return redirect(pending.redirectUri(), "error", "access_denied", "state", pending.state());
        }
        Store.Grant grant = store.createGrant(pending.clientId(), session.userId(), pending.scope(),
                session.authTime(), TokenController.REFRESH);
        String code = store.createCode(grant, pending.redirectUri(), pending.codeChallenge(), pending.nonce(), CODE);
        return redirect(pending.redirectUri(), "code", code, "state", pending.state());
    }

    /** Both forms need the session cookie and the token that was printed into the form for that session. */
    private Store.Session checkedSession(HttpServletRequest request) {
        String cookie = cookie(request);
        Store.Session session = (cookie == null ? Optional.<Store.Session>empty() : store.session(cookie))
                .orElseThrow(() -> new OAuthException(403, "access_denied", "no session"));
        if (!Secrets.same(session.csrf(), Params.get(request, "csrf"))) {
            throw new OAuthException(403, "access_denied", "bad form token");
        }
        return session;
    }

    private boolean https() {
        return settings.issuer().startsWith("https://");
    }

    /** The __Host- prefix stops a sibling subdomain from setting this cookie; browsers require https for it. */
    private String cookieName() {
        return https() ? "__Host-gatehouse" : "gatehouse";
    }

    private String cookie(HttpServletRequest request) {
        if (request.getCookies() == null) {
            return null;
        }
        for (Cookie c : request.getCookies()) {
            if (c.getName().equals(cookieName())) {
                return c.getValue();
            }
        }
        return null;
    }

    private String startSession(HttpServletResponse response, String value) {
        response.addHeader("Set-Cookie", ResponseCookie.from(cookieName(), value)
                .httpOnly(true).secure(https()).sameSite("Lax").path("/").build().toString());
        return value;
    }

    /** Adds parameters, and always the issuer (RFC 9207), to a registered redirect URI. */
    private ResponseEntity<String> redirect(String redirectUri, String... pairs) {
        var url = new StringBuilder(redirectUri);
        char separator = redirectUri.indexOf('?') < 0 ? '?' : '&';
        for (int i = 0; i < pairs.length; i += 2) {
            if (pairs[i + 1] != null) {
                url.append(separator).append(pairs[i]).append('=').append(encode(pairs[i + 1]));
                separator = '&';
            }
        }
        url.append(separator).append("iss=").append(encode(settings.issuer()));
        // 303 makes the browser use GET, so a posted password is never sent on to the client.
        return ResponseEntity.status(303).location(URI.create(url.toString())).build();
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
