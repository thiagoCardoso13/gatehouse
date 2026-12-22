# Plan

## Goal
An OAuth 2.1 / OpenID Connect authorization server, small enough to read, and an attack suite that shows
what each defence is for. A study project: in production, use an established identity provider.

## Stack
Java 21, Spring Boot (web, JDBC, Flyway), PostgreSQL, Nimbus JOSE for signing, JUnit 5, Testcontainers.

## Scope
- Authorization code + PKCE (S256 only), refresh token rotation with reuse detection, client credentials
- Login and consent pages, CSRF, session rotation, login throttling
- Discovery, JWKS, userinfo, revocation, introspection, `iss` in the authorization response (RFC 9207)
- Codes, tokens, sessions and client secrets stored only as hashes

Not in scope: dynamic client registration, key rotation, MFA, passkeys, admin UI.

## How it is checked
1. Attack tests over real HTTP against a real PostgreSQL, including two concurrency races.
2. An independent client library (Nimbus OAuth 2.0 SDK) runs the whole flow and validates the ID token.
3. A script removes one defence at a time and records which tests notice.
4. A static report on GitHub Pages built from those results.
