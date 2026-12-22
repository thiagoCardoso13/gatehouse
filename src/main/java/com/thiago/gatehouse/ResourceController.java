package com.thiago.gatehouse;

import jakarta.servlet.http.HttpServletRequest;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;

/** Userinfo, keys and discovery. */
@RestController
class ResourceController {
    private final Store store;
    private final SigningKey key;
    private final Settings settings;

    ResourceController(Store store, SigningKey key, Settings settings) {
        this.store = store;
        this.key = key;
        this.settings = settings;
    }

    @RequestMapping(path = "/userinfo", method = {RequestMethod.GET, RequestMethod.POST})
    ResponseEntity<Map<String, Object>> userinfo(HttpServletRequest request) {
        String header = request.getHeader("Authorization");
        var token = header != null && header.regionMatches(true, 0, "Bearer ", 0, 7)
                ? store.token(header.substring(7).trim())
                        .filter(t -> t.kind().equals("access") && !t.grant().revoked()
                                && t.expiresAt().isAfter(store.now())
                                && t.grant().userId() != null
                                && Client.words(t.scope()).contains("openid"))
                : java.util.Optional.<Store.Token>empty();
        if (token.isEmpty()) {
            return ResponseEntity.status(401).header("WWW-Authenticate", "Bearer error=\"invalid_token\"").build();
        }
        Store.User user = store.user(token.get().grant().userId()).orElseThrow();
        Set<String> scopes = Client.words(token.get().scope());
        var claims = new LinkedHashMap<String, Object>();
        claims.put("sub", user.id().toString());
        if (scopes.contains("profile")) {
            claims.put("name", user.name());
            claims.put("preferred_username", user.username());
        }
        if (scopes.contains("email")) {
            claims.put("email", user.email());
        }
        return ResponseEntity.ok(claims);
    }

    @GetMapping("/jwks.json")
    Map<String, Object> keys() {
        return key.publicKeys();
    }

    @GetMapping({"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"})
    Map<String, Object> discovery() {
        String issuer = settings.issuer();
        var doc = new LinkedHashMap<String, Object>();
        doc.put("issuer", issuer);
        doc.put("authorization_endpoint", issuer + "/authorize");
        doc.put("token_endpoint", issuer + "/token");
        doc.put("userinfo_endpoint", issuer + "/userinfo");
        doc.put("jwks_uri", issuer + "/jwks.json");
        doc.put("revocation_endpoint", issuer + "/revoke");
        doc.put("introspection_endpoint", issuer + "/introspect");
        doc.put("scopes_supported", new String[] {"openid", "profile", "email", "offline_access"});
        doc.put("response_types_supported", new String[] {"code"});
        doc.put("response_modes_supported", new String[] {"query"});
        doc.put("grant_types_supported",
                new String[] {"authorization_code", "refresh_token", "client_credentials"});
        doc.put("subject_types_supported", new String[] {"public"});
        doc.put("id_token_signing_alg_values_supported", new String[] {"RS256"});
        doc.put("code_challenge_methods_supported", new String[] {"S256"});
        doc.put("token_endpoint_auth_methods_supported",
                new String[] {"client_secret_basic", "client_secret_post", "none"});
        doc.put("request_parameter_supported", false);
        doc.put("request_uri_parameter_supported", false);
        doc.put("authorization_response_iss_parameter_supported", true);
        return doc;
    }
}
