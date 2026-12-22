package com.thiago.gatehouse;

import jakarta.servlet.http.HttpServletRequest;

final class Params {
    private Params() {}

    /**
     * One value or none. A repeated parameter is refused (two layers could each read a different copy),
     * and so are control characters, which PostgreSQL text cannot hold in the case of NUL.
     * An empty value counts as absent (RFC 6749 section 3.1).
     */
    static String get(HttpServletRequest request, String name) {
        String[] values = request.getParameterValues(name);
        if (values == null) {
            return null;
        }
        if (values.length > 1) {
            throw OAuthException.invalidRequest("repeated parameter: " + name);
        }
        String value = values[0];
        if (value.chars().anyMatch(Character::isISOControl)) {
            throw OAuthException.invalidRequest("control character in parameter: " + name);
        }
        return value.isEmpty() ? null : value;
    }

    static String require(HttpServletRequest request, String name) {
        String value = get(request, name);
        if (value == null) {
            throw OAuthException.invalidRequest("missing parameter: " + name);
        }
        return value;
    }
}
