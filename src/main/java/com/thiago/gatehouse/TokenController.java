package com.thiago.gatehouse;

import com.nimbusds.jwt.JWTClaimsSet;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Duration;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
class TokenController {
    static final Duration ACCESS = Duration.ofMinutes(10);
    static final Duration REFRESH = Duration.ofDays(30);
    private static final Pattern VERIFIER = Pattern.compile("[A-Za-z0-9._~-]{43,128}");

    private final Store store;
    private final ClientAuth clientAuth;
    private final SigningKey key;
    private final Settings settings;

    TokenController(Store store, ClientAuth clientAuth, SigningKey key, Settings settings) {
        this.store = store;
        this.clientAuth = clientAuth;
        this.key = key;
        this.settings = settings;
    }

    /*
     * Deliberately not transactional: when a replay is detected the revocation must be committed even
     * though the request itself fails.
     */
    @PostMapping("/token")
    Map<String, Object> token(HttpServletRequest request) {
        noQueryString(request);
        Client client = clientAuth.authenticate(request);
        String grantType = Params.require(request, "grant_type");
        if (!Set.of("authorization_code", "refresh_token", "client_credentials").contains(grantType)) {
            throw new OAuthException(400, "unsupported_grant_type", "unsupported grant_type");
        }
        if (!client.grantTypes().contains(grantType)) {
            throw new OAuthException(400, "unauthorized_client", "this client may not use " + grantType);
        }
        return switch (grantType) {
            case "authorization_code" -> fromCode(request, client);
            case "refresh_token" -> fromRefreshToken(request, client);
            default -> forClientItself(request, client);
        };
    }

    private Map<String, Object> fromCode(HttpServletRequest request, Client client) {
        String code = Params.require(request, "code");
        String redirectUri = Params.require(request, "redirect_uri");
        String verifier = Params.require(request, "code_verifier");
        Store.Code found = store.code(code).orElseThrow(() -> OAuthException.invalidGrant("unknown code"));
        Store.Grant grant = found.grant();

        // Every binding is checked before the code is spent, so that holding a leaked code is not enough
        // to spend it, or to get the real user's tokens revoked.
        if (!grant.clientId().equals(client.id())) {
            throw OAuthException.invalidGrant("code was issued to another client");
        }
        if (!found.redirectUri().equals(redirectUri)) {
            throw OAuthException.invalidGrant("redirect_uri does not match");
        }
        if (!VERIFIER.matcher(verifier).matches() || !Secrets.same(found.codeChallenge(), Secrets.hash(verifier))) {
            throw OAuthException.invalidGrant("code_verifier does not match");
        }
        if (found.expired() || grant.revoked()) {
            throw OAuthException.invalidGrant("code expired or revoked");
        }
        if (!store.useCode(code)) {
            store.revokeGrant(grant.id());
            throw OAuthException.invalidGrant("code already used");
        }

        Set<String> scopes = Client.words(grant.scope());
        Map<String, Object> response = accessToken(grant, grant.scope());
        if (scopes.contains("offline_access") && client.grantTypes().contains("refresh_token")) {
            response.put("refresh_token", store.createToken(grant, "refresh", grant.scope(), REFRESH));
        }
        if (scopes.contains("openid")) {
            response.put("id_token", idToken(grant, found.nonce()));
        }
        return response;
    }

    private Map<String, Object> fromRefreshToken(HttpServletRequest request, Client client) {
        String value = Params.require(request, "refresh_token");
        Store.Token token = store.token(value).filter(t -> t.kind().equals("refresh"))
                .orElseThrow(() -> OAuthException.invalidGrant("unknown refresh token"));
        Store.Grant grant = token.grant();
        if (!grant.clientId().equals(client.id())) {
            throw OAuthException.invalidGrant("refresh token was issued to another client");
        }
        if (grant.revoked() || !token.expiresAt().isAfter(store.now())) {
            throw OAuthException.invalidGrant("refresh token expired or revoked");
        }
        String requested = Params.get(request, "scope");
        String scope = token.scope();
        if (requested != null) {
            Set<String> wanted = Client.words(requested);
            if (wanted.isEmpty() || !Client.words(token.scope()).containsAll(wanted)) {
                throw OAuthException.invalidScope("scope was not granted");
            }
            scope = String.join(" ", wanted);
        }
        // Rotation: each refresh token works once. A second use means two parties hold it, and we cannot
        // tell which one is the thief, so the whole family goes.
        if (!store.useToken(value)) {
            store.revokeGrant(grant.id());
            throw OAuthException.invalidGrant("refresh token already used");
        }
        Map<String, Object> response = accessToken(grant, scope);
        response.put("refresh_token", store.createToken(grant, "refresh", token.scope(), REFRESH));
        return response;
    }

    private Map<String, Object> forClientItself(HttpServletRequest request, Client client) {
        if (client.isPublic()) {
            throw new OAuthException(400, "unauthorized_client", "a public client cannot authenticate itself");
        }
        String requested = Params.get(request, "scope");
        Set<String> wanted = Client.words(requested);
        if (requested == null) {
            wanted.addAll(client.scopes());
            wanted.removeAll(Set.of("openid", "offline_access"));
        }
        if (!client.scopes().containsAll(wanted) || wanted.contains("openid") || wanted.contains("offline_access")) {
            throw OAuthException.invalidScope("scope not allowed");
        }
        String scope = String.join(" ", wanted);
        return accessToken(store.createGrant(client.id(), null, scope, null, ACCESS), scope);
    }

    private Map<String, Object> accessToken(Store.Grant grant, String scope) {
        var response = new LinkedHashMap<String, Object>();
        response.put("access_token", store.createToken(grant, "access", scope, ACCESS));
        response.put("token_type", "Bearer");
        response.put("expires_in", ACCESS.toSeconds());
        response.put("scope", scope);
        return response;
    }

    private String idToken(Store.Grant grant, String nonce) {
        var now = store.now();
        var claims = new JWTClaimsSet.Builder()
                .issuer(settings.issuer())
                .subject(grant.userId().toString())
                .audience(grant.clientId())
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plus(ACCESS)))
                .claim("auth_time", grant.authTime().getEpochSecond());
        if (nonce != null) {
            claims.claim("nonce", nonce);
        }
        return key.sign(claims.build());
    }

    /** RFC 7009. Unknown tokens and other clients' tokens get the same empty success. */
    @PostMapping("/revoke")
    ResponseEntity<Void> revoke(HttpServletRequest request) {
        noQueryString(request);
        Client client = clientAuth.authenticate(request);
        String value = Params.require(request, "token");
        store.token(value).filter(t -> t.grant().clientId().equals(client.id())).ifPresent(t -> {
            if (t.kind().equals("refresh")) {
                store.revokeGrant(t.grant().id());
            } else {
                store.deleteToken(value);
            }
        });
        return ResponseEntity.ok().build();
    }

    /** RFC 7662. A confidential client may ask about its own tokens only. */
    @PostMapping("/introspect")
    Map<String, Object> introspect(HttpServletRequest request) {
        noQueryString(request);
        Client client = clientAuth.authenticate(request);
        if (client.isPublic()) {
            throw OAuthException.invalidClient();
        }
        String value = Params.require(request, "token");
        var active = store.token(value)
                .filter(t -> t.grant().clientId().equals(client.id()))
                .filter(t -> !t.grant().revoked() && !t.used() && t.expiresAt().isAfter(store.now()));
        if (active.isEmpty()) {
            return Map.of("active", false);
        }
        var t = active.get();
        var response = new LinkedHashMap<String, Object>();
        response.put("active", true);
        response.put("client_id", client.id());
        response.put("scope", t.scope());
        response.put("iss", settings.issuer());
        response.put("iat", t.issuedAt().getEpochSecond());
        response.put("exp", t.expiresAt().getEpochSecond());
        if (t.kind().equals("access")) {
            response.put("token_type", "Bearer");
        }
        if (t.grant().userId() != null) {
            response.put("sub", t.grant().userId().toString());
        }
        return response;
    }

    /** URLs end up in logs, so secrets are only accepted in the body. */
    private static void noQueryString(HttpServletRequest request) {
        if (request.getQueryString() != null) {
            throw OAuthException.invalidRequest("parameters must be sent in the request body");
        }
    }
}
