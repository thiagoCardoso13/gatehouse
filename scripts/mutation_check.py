#!/usr/bin/env python3
"""Removes one defence at a time, runs the whole suite and records which tests notice.

Writes docs/report.json. Sources are edited in place and always restored. Needs a JDK and Docker.
Usage: scripts/mutation_check.py [name ...]
"""
import json
import pathlib
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
MAIN = "src/main/java/com/thiago/gatehouse/"
AUTHZ, TOKEN, STORE = MAIN + "AuthorizeController.java", MAIN + "TokenController.java", MAIN + "Store.java"
PARAMS, PAGES, AUTH = MAIN + "Params.java", MAIN + "Pages.java", MAIN + "ClientAuth.java"
HEADERS = MAIN + "SecurityHeaders.java"

# name, what the mistake is, [(file, text to find, replacement), ...]
MUTATIONS = [
    ("code_reusable", "An authorization code can be used more than once",
     [(TOKEN, "if (!store.useCode(code)) {", "if (!store.useCode(code) && false) {")]),
    ("code_replay_keeps_tokens", "A replayed code is refused but its tokens stay valid",
     [(TOKEN, 'store.revokeGrant(grant.id());\n            throw OAuthException.invalidGrant("code already used");',
       'throw OAuthException.invalidGrant("code already used");')]),
    ("code_check_then_act", "Code spent with a read followed by a write",
     [(STORE, 'return db.update("update codes set used_at = ? where code_hash = ? and used_at is null",\n'
              '                at(Duration.ZERO), Secrets.hash(code)) == 1;',
       'Integer unused = db.queryForObject("select count(*) from codes where code_hash = ? and used_at is null",\n'
       '                Integer.class, Secrets.hash(code));\n'
       '        db.queryForList("select pg_sleep(0.02)");\n'
       '        db.update("update codes set used_at = ? where code_hash = ?", at(Duration.ZERO), Secrets.hash(code));\n'
       '        return unused == 1;')]),
    ("pkce_not_verified", "The PKCE verifier is not compared with the challenge",
     [(TOKEN, "!VERIFIER.matcher(verifier).matches() || !Secrets.same(found.codeChallenge(), Secrets.hash(verifier))",
       "!VERIFIER.matcher(verifier).matches()")]),
    ("pkce_plain_accepted", "Any code_challenge_method is accepted",
     [(AUTHZ, 'if (!"S256".equals(Params.get(request, "code_challenge_method"))) {', "if (false) {")]),
    ("code_not_bound_to_client", "Any client can redeem any code",
     [(TOKEN, 'if (!grant.clientId().equals(client.id())) {\n            throw OAuthException.invalidGrant("code was',
       'if (false) {\n            throw OAuthException.invalidGrant("code was')]),
    ("redirect_not_rechecked", "redirect_uri is not compared at the token endpoint",
     [(TOKEN, "if (!found.redirectUri().equals(redirectUri)) {", "if (false) {")]),
    ("code_never_expires", "Code expiry is ignored",
     [(TOKEN, "if (found.expired() || grant.revoked()) {", "if (grant.revoked()) {")]),
    ("redirect_prefix_match", "redirect_uri is matched by prefix",
     [(AUTHZ, "if (!client.redirectUris().contains(redirectUri)) {",
       "if (client.redirectUris().stream().noneMatch(redirectUri::startsWith)) {")]),
    ("errors_redirect_anywhere", "Errors are redirected before redirect_uri is validated",
     [(AUTHZ, "return Pages.error(400, e.getMessage());",
       'return request.getParameterValues("redirect_uri") == null ? Pages.error(400, e.getMessage())\n'
       '                    : redirect(request.getParameterValues("redirect_uri")[0], "error", e.error);')]),
    ("repeated_params_accepted", "A repeated parameter is accepted, first value wins",
     [(PARAMS, "if (values.length > 1) {", "if (false) {")]),
    ("refresh_reuse_keeps_family", "A reused refresh token is refused but the family survives",
     [(TOKEN, 'store.revokeGrant(grant.id());\n            throw OAuthException.invalidGrant("refresh token already',
       'throw OAuthException.invalidGrant("refresh token already')]),
    ("refresh_check_then_act", "Refresh token spent with a read followed by a write",
     [(STORE, 'return db.update("update tokens set used_at = ? where token_hash = ? and used_at is null",\n'
              '                at(Duration.ZERO), Secrets.hash(token)) == 1;',
       'Integer unused = db.queryForObject("select count(*) from tokens where token_hash = ? and used_at is null",\n'
       '                Integer.class, Secrets.hash(token));\n'
       '        db.queryForList("select pg_sleep(0.02)");\n'
       '        db.update("update tokens set used_at = ? where token_hash = ?", at(Duration.ZERO), Secrets.hash(token));\n'
       '        return unused == 1;')]),
    ("refresh_not_bound_to_client", "Any client can use any refresh token",
     [(TOKEN, 'if (!grant.clientId().equals(client.id())) {\n            throw OAuthException.invalidGrant("refresh',
       'if (false) {\n            throw OAuthException.invalidGrant("refresh')]),
    ("refresh_scope_unchecked", "A refresh may ask for any scope",
     [(TOKEN, "if (wanted.isEmpty() || !Client.words(token.scope()).containsAll(wanted)) {",
       "if (wanted.isEmpty()) {")]),
    ("refresh_extends_grant", "Each rotation gets a full lifetime again",
     [(STORE, "if (expires.isAfter(grant.expiresAt())) {", "if (false) {")]),
    ("userinfo_ignores_revocation", "userinfo accepts tokens of a revoked grant",
     [(MAIN + "ResourceController.java", '.filter(t -> t.kind().equals("access") && !t.grant().revoked()',
       '.filter(t -> t.kind().equals("access")')]),
    ("secret_not_checked", "Any client secret is accepted",
     [(AUTH, ": secret != null && Secrets.same(client.secretHash(), Secrets.hash(secret));", ": secret != null;")]),
    ("secret_in_url_accepted", "Token endpoint accepts parameters in the URL",
     [(TOKEN, "if (request.getQueryString() != null) {", "if (false) {")]),
    ("others_tokens_revocable", "A client can revoke another client's token",
     [(TOKEN, "store.token(value).filter(t -> t.grant().clientId().equals(client.id())).ifPresent",
       "store.token(value).ifPresent")]),
    ("no_csrf_check", "The form token is not checked",
     [(AUTHZ, 'if (!Secrets.same(session.csrf(), Params.get(request, "csrf"))) {', "if (false) {")]),
    ("request_not_bound_to_session", "Any session can answer any pending request",
     [(STORE, '"delete from auth_requests where id = ? and session_hash = ? and expires_at > ? returning *",\n'
              '                AUTH_REQUEST, id, sessionHash, at(Duration.ZERO)));',
       '"delete from auth_requests where id = ? and ?::text is not null and expires_at > ? returning *",\n'
       '                AUTH_REQUEST, id, sessionHash, at(Duration.ZERO)));')]),
    ("session_kept_at_sign_in", "The session id is not changed at sign-in",
     [(AUTHZ, "String cookie = startSession(response, store.createSession(user.get().id(), SESSION));\n"
              "        Store.Session signedIn = store.session(cookie).orElseThrow();\n"
              "        store.moveAuthRequest(id, signedIn.idHash());\n"
              "        store.deleteSession(session.idHash());",
       "store.signInPlace(session.idHash(), user.get().id());\n"
       "        Store.Session signedIn = store.session(cookie(request)).orElseThrow();\n"
       "        startSession(response, cookie(request));"),
      (STORE, "    void deleteSession(String idHash) {",
       '    void signInPlace(String idHash, UUID userId) {\n'
       '        db.update("update sessions set user_id = ?, auth_time = ? where id_hash = ?", userId,\n'
       "                at(Duration.ZERO), idHash);\n    }\n\n    void deleteSession(String idHash) {")]),
    ("consent_replayable", "A consent form can be submitted again",
     [(STORE, '"delete from auth_requests where id = ? and session_hash = ? and expires_at > ? returning *",',
       '"select * from auth_requests where id = ? and session_hash = ? and expires_at > ?",')]),
    ("no_login_limit", "Password guesses are unlimited",
     [(AUTHZ, "if (!store.allowLoginAttempt(username, LOGIN_LIMIT, LOGIN_WINDOW)) {",
       "if (!store.allowLoginAttempt(username, Integer.MAX_VALUE, LOGIN_WINDOW)) {")]),
    ("limit_counts_before_recording", "Attempts are counted before being recorded",
     [(STORE, 'db.update("insert into login_attempts (username, at) values (?, ?)", username, at(Duration.ZERO));\n'
              '        Integer count = db.queryForObject("select count(*) from login_attempts where username = ? '
              'and at > ?",\n                Integer.class, username, at(window.negated()));\n'
              "        return count != null && count <= limit;",
       'Integer count = db.queryForObject("select count(*) from login_attempts where username = ? and at > ?",\n'
       "                Integer.class, username, at(window.negated()));\n"
       '        db.queryForList("select pg_sleep(0.02)");\n'
       '        db.update("insert into login_attempts (username, at) values (?, ?)", username, at(Duration.ZERO));\n'
       "        return count != null && count < limit;")]),
    ("unknown_user_says_so", "The error tells whether the username exists",
     [(AUTHZ, '"Wrong username or password.",',
       'user.isEmpty() ? "No such user." : "Wrong password.",')]),
    ("html_not_escaped", "Values are put in the pages unescaped",
     [(PAGES, 'return HtmlUtils.htmlEscape(value, "UTF-8");', "return value;")]),
    ("frameable_pages", "Pages may be framed",
     [(HEADERS, 'response.setHeader("X-Frame-Options", "DENY");', ""),
      (PAGES, "\"frame-ancestors 'none'; form-action \"", '"form-action "')]),
    ("cookie_readable_by_script", "The session cookie is not HttpOnly",
     [(AUTHZ, ".httpOnly(true)", ".httpOnly(false)")]),
    ("tokens_stored_in_clear", "Tokens are stored as they are",
     [(STORE, "Secrets.hash(token), grant.id(), kind", "token, grant.id(), kind"),
      (STORE, 'instant(r, "expires_at"), r.getTimestamp("used_at") != null),\n                Secrets.hash(token)));',
       'instant(r, "expires_at"), r.getTimestamp("used_at") != null),\n                token));'),
      (STORE, "at(Duration.ZERO), Secrets.hash(token)) == 1;", "at(Duration.ZERO), token) == 1;"),
      (STORE, 'db.update("delete from tokens where token_hash = ?", Secrets.hash(token));',
       'db.update("delete from tokens where token_hash = ?", token);')]),
    ("no_issuer_in_response", "The authorization response does not name the issuer",
     [(AUTHZ, 'url.append(separator).append("iss=").append(encode(settings.issuer()));', "")]),
    ("form_action_blocks_client", "CSP form-action leaves out the client, so browsers block the answer",
     [(PAGES, "String formAction = \"'self'\" + (redirectUri == null ? \"\" : \" \" + source(redirectUri));",
       "String formAction = \"'self'\";")]),
    ("username_length_unchecked", "An enormous username reaches the database index",
     [(AUTHZ, "if (username.length() > 100) {", "if (false) {")]),
]


def attacks():
    source = (ROOT / "src/test/java/com/thiago/gatehouse/AttackTest.java").read_text()
    found = re.findall(r'@DisplayName\("([^"]+)"\)\s+void (\w+)\(', source)
    return [{"test": method, "name": name} for name, method in found]


def run_suite():
    """Returns the failing test methods as Class.method, or None if the run did not get to the tests."""
    reports = ROOT / "target/surefire-reports"
    for old in reports.glob("*.xml"):
        old.unlink()
    result = subprocess.run(["./mvnw", "-B", "-q", "test"], cwd=ROOT, capture_output=True, text=True,
                            stdin=subprocess.DEVNULL, timeout=600)
    failed, total = [], 0
    for report in reports.glob("*.xml"):
        for case in ET.parse(report).getroot().iter("testcase"):
            total += 1
            if case.find("failure") is not None or case.find("error") is not None:
                failed.append(case.get("classname").rsplit(".", 1)[-1] + "." + case.get("name"))
    if total < 30 or (result.returncode != 0 and not failed):
        print(result.stdout[-4000:])
        return None, total
    return sorted(failed), total


def apply(edits):
    originals = {}
    for path, old, new in edits:
        file = ROOT / path
        text = file.read_text()
        originals.setdefault(file, text)
        if text.count(old) != 1:
            restore(originals)
            raise SystemExit(f"text found {text.count(old)} times in {path}: {old[:60]!r}")
        file.write_text(text.replace(old, new))
    return originals


def restore(originals):
    for file, text in originals.items():
        file.write_text(text)


def main(only):
    # every patch must match before anything slow starts
    for _name, _desc, edits in MUTATIONS:
        restore(apply(edits))
    failed, total = run_suite()
    if failed != []:
        raise SystemExit(f"the suite must pass before mutating: {failed}")
    results = []
    for name, description, edits in MUTATIONS:
        if only and name not in only:
            continue
        originals = apply(edits)
        try:
            caught, _ = run_suite()
        finally:
            restore(originals)
        if caught is None:
            raise SystemExit(f"{name}: the mutated code did not run")
        print(f"{name:32} {'caught' if caught else 'MISSED'}  {', '.join(caught)}", flush=True)
        results.append({"name": name, "description": description, "caughtBy": caught})
    if not only:
        report = {"tests": total, "attacks": attacks(), "mutations": results}
        (ROOT / "docs/report.json").write_text(json.dumps(report, indent=1) + "\n")
    subprocess.run(["./mvnw", "-B", "-q", "clean", "compile"], cwd=ROOT, check=True, stdin=subprocess.DEVNULL)


if __name__ == "__main__":
    main(sys.argv[1:])
