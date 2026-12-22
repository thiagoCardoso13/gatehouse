package com.thiago.gatehouse;

import java.net.URI;
import java.util.Map;
import java.util.stream.Collectors;
import org.springframework.http.ResponseEntity;
import org.springframework.web.util.HtmlUtils;

/** The three pages a browser sees. No scripts; every variable goes through {@link #text}. */
final class Pages {
    private static final Map<String, String> SCOPES = Map.of(
            "openid", "Know who you are",
            "profile", "Read your name and username",
            "email", "Read your e-mail address",
            "offline_access", "Keep access while you are away");

    private Pages() {}

    private static String text(String value) {
        return HtmlUtils.htmlEscape(value, "UTF-8");
    }

    /**
     * Browsers apply form-action to the redirect that follows a submit too, so the client's origin has to
     * be listed or the answer to the consent form would be blocked.
     */
    private static ResponseEntity<String> page(int status, String title, String body, String redirectUri) {
        String formAction = "'self'" + (redirectUri == null ? "" : " " + source(redirectUri));
        return ResponseEntity.status(status)
                .header("Content-Type", "text/html;charset=UTF-8")
                .header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; "
                        + "frame-ancestors 'none'; form-action " + formAction)
                .body("""
                        <!doctype html><html lang="en"><head><meta charset="utf-8">
                        <meta name="viewport" content="width=device-width,initial-scale=1"><title>%s · gatehouse</title>
                        <style>body{font:16px/1.5 system-ui,sans-serif;max-width:22rem;margin:10vh auto;padding:0 1rem}
                        input,button{font:inherit;padding:.5rem;box-sizing:border-box}input:not([type=hidden]){width:100%%}
                        button{margin:1rem .5rem 0 0}.error{color:#b00020}</style></head>
                        <body><h1>%s</h1>%s</body></html>""".formatted(text(title), text(title), body));
    }

    private static String source(String redirectUri) {
        URI uri = URI.create(redirectUri);
        String source = uri.getRawAuthority() == null ? uri.getScheme() + ":"
                : uri.getScheme() + "://" + uri.getRawAuthority();
        return source.replaceAll("[;,\\s]", "");
    }

    static ResponseEntity<String> error(int status, String message) {
        return page(status, "Request refused", "<p class=error>" + text(message) + "</p>", null);
    }

    private static String hidden(String name, String value) {
        return "<input type=hidden name=" + name + " value=\"" + text(value) + "\">";
    }

    static ResponseEntity<String> login(int status, String requestId, String csrf, String username, String message,
                                        String redirectUri) {
        return page(status, "Sign in",
                (message == null ? "" : "<p class=error>" + text(message) + "</p>")
                        + "<form method=post action=/login>" + hidden("request", requestId) + hidden("csrf", csrf)
                        + "<label>Username<input name=username autocomplete=username required value=\""
                        + text(username) + "\"></label>"
                        + "<label>Password<input name=password type=password autocomplete=current-password required>"
                        + "</label><button>Sign in</button></form>", redirectUri);
    }

    static ResponseEntity<String> consent(String requestId, String csrf, Client client, Store.User user, String scope,
                                          String redirectUri) {
        String list = Client.words(scope).stream()
                .map(s -> "<li>" + text(SCOPES.getOrDefault(s, s)) + "</li>").collect(Collectors.joining());
        return page(200, "Allow access?",
                "<p><strong>" + text(client.name()) + "</strong> asks to:</p><ul>" + list + "</ul>"
                        + "<p>You are signed in as " + text(user.username()) + ". You will return to <code>"
                        + text(source(redirectUri)) + "</code>.</p>"
                        + "<form method=post action=/consent>" + hidden("request", requestId) + hidden("csrf", csrf)
                        + "<button name=decision value=allow>Allow</button>"
                        + "<button name=decision value=deny>Deny</button></form>", redirectUri);
    }
}
