package com.thiago.gatehouse;

import jakarta.servlet.http.HttpServletRequest;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.springframework.stereotype.Component;

/** client_secret_basic, client_secret_post, or nothing for a public client. */
@Component
class ClientAuth {
    private final Store store;

    ClientAuth(Store store) {
        this.store = store;
    }

    Client authenticate(HttpServletRequest request) {
        String id = Params.get(request, "client_id");
        String secret = Params.get(request, "client_secret");
        String header = request.getHeader("Authorization");
        if (header != null) {
            if (!header.regionMatches(true, 0, "Basic ", 0, 6) || secret != null) {
                throw OAuthException.invalidClient();
            }
            String[] parts = decodeBasic(header.substring(6).trim());
            if (id != null && !id.equals(parts[0])) {
                throw OAuthException.invalidClient();
            }
            id = parts[0];
            secret = parts[1];
        }
        if (id == null || id.indexOf('\0') >= 0) {
            throw OAuthException.invalidClient();
        }
        Client client = store.client(id).orElseThrow(OAuthException::invalidClient);
        boolean ok = client.isPublic()
                ? secret == null
                : secret != null && Secrets.same(client.secretHash(), Secrets.hash(secret));
        if (!ok) {
            throw OAuthException.invalidClient();
        }
        return client;
    }

    /** Both halves are form-encoded before base64 (RFC 6749 section 2.3.1). */
    private static String[] decodeBasic(String value) {
        try {
            String text = new String(Base64.getDecoder().decode(value), StandardCharsets.UTF_8);
            int colon = text.indexOf(':');
            if (colon < 0) {
                throw OAuthException.invalidClient();
            }
            return new String[] {
                    URLDecoder.decode(text.substring(0, colon), StandardCharsets.UTF_8),
                    URLDecoder.decode(text.substring(colon + 1), StandardCharsets.UTF_8)};
        } catch (IllegalArgumentException e) {
            throw OAuthException.invalidClient();
        }
    }
}
