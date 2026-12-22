package com.thiago.gatehouse;

/** An error in the shape of RFC 6749 section 5.2. */
class OAuthException extends RuntimeException {
    final int status;
    final String error;

    OAuthException(int status, String error, String description) {
        super(description);
        this.status = status;
        this.error = error;
    }

    static OAuthException invalidRequest(String description) {
        return new OAuthException(400, "invalid_request", description);
    }

    static OAuthException invalidGrant(String description) {
        return new OAuthException(400, "invalid_grant", description);
    }

    static OAuthException invalidScope(String description) {
        return new OAuthException(400, "invalid_scope", description);
    }

    static OAuthException invalidClient() {
        return new OAuthException(401, "invalid_client", "client authentication failed");
    }
}
