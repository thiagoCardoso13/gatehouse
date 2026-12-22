#!/usr/bin/env python3
"""A tiny public client for trying the server by hand (the "demo" profile). Standard library only.

It prints the sign-in address, waits for the browser to come back to 127.0.0.1:9999, exchanges the code and
then tries to use the refresh token twice.
"""
import base64
import hashlib
import http.server
import json
import os
import secrets
import urllib.error
import urllib.parse
import urllib.request

ISSUER = os.environ.get("ISSUER", "http://localhost:8080")
REDIRECT = "http://127.0.0.1:9999/callback"


def post(path, **fields):
    data = urllib.parse.urlencode(fields).encode()
    try:
        with urllib.request.urlopen(ISSUER + path, data) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, json.load(error)


class Callback(http.server.BaseHTTPRequestHandler):
    answer = None

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/callback":
            Callback.answer = dict(urllib.parse.parse_qsl(url.query))
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"Done. Go back to the terminal.")

    def log_message(self, *args):
        pass


def main():
    verifier = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(16)
    query = urllib.parse.urlencode({
        "response_type": "code", "client_id": "demo-cli", "redirect_uri": REDIRECT,
        "scope": "openid profile email offline_access", "state": state, "nonce": secrets.token_urlsafe(16),
        "code_challenge": challenge, "code_challenge_method": "S256"})
    with http.server.HTTPServer(("127.0.0.1", 9999), Callback) as server:
        print(f"Open this in a browser and sign in (alice / demo-only-password):\n\n{ISSUER}/authorize?{query}\n",
              flush=True)
        while Callback.answer is None:
            server.handle_request()
    answer = Callback.answer
    if answer.get("state") != state or answer.get("iss") != ISSUER:
        raise SystemExit("state or issuer does not match: not an answer to our request")
    if "code" not in answer:
        raise SystemExit(f"refused: {answer.get('error')}")

    status, tokens = post("/token", grant_type="authorization_code", client_id="demo-cli", code=answer["code"],
                          redirect_uri=REDIRECT, code_verifier=verifier)
    print("code for tokens:", status, sorted(tokens))
    request = urllib.request.Request(ISSUER + "/userinfo",
                                     headers={"Authorization": "Bearer " + tokens["access_token"]})
    with urllib.request.urlopen(request) as response:
        print("userinfo:", json.load(response))
    for attempt in ("first", "second"):
        status, body = post("/token", grant_type="refresh_token", client_id="demo-cli",
                            refresh_token=tokens["refresh_token"])
        print(f"{attempt} use of the refresh token:", status, body.get("error_description", "new tokens"))


if __name__ == "__main__":
    main()
