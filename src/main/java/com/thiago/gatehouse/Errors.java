package com.thiago.gatehouse;

import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;
import java.util.Set;
import org.apache.tomcat.util.http.InvalidParameterException;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
class Errors {
    private static final Set<String> BROWSER = Set.of("/authorize", "/login", "/consent");

    @ExceptionHandler(OAuthException.class)
    ResponseEntity<?> handle(OAuthException e, HttpServletRequest request) {
        if (BROWSER.contains(request.getServletPath())) {
            return Pages.error(e.status, e.getMessage());
        }
        var response = ResponseEntity.status(e.status);
        if (e.status == 401) {
            response.header("WWW-Authenticate", "Basic realm=\"gatehouse\"");
        }
        return response.body(Map.of("error", e.error, "error_description", e.getMessage()));
    }

    /** Broken percent-encoding and the like: the caller's mistake, so no stack trace in the log. */
    @ExceptionHandler(InvalidParameterException.class)
    ResponseEntity<?> malformed(HttpServletRequest request) {
        return handle(OAuthException.invalidRequest("malformed parameters"), request);
    }
}
