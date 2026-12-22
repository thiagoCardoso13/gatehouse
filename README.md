# gatehouse

An OAuth 2.1 / OpenID Connect authorization server in Java, and a suite of attacks against it.

**[Test report](https://thiagocardoso13.github.io/gatehouse/)**: every attack, and what starts to succeed when a
defence is removed.

![Attacks refused, then one succeeding after its defence is removed](docs/demo.gif)

> A study project. In production, use an established identity provider.

## What it does

- Authorization code flow with PKCE (S256 required for every client), refresh token rotation with reuse
  detection, client credentials
- Sign-in and consent pages with no JavaScript
- Discovery, JWKS, userinfo, revocation (RFC 7009), introspection (RFC 7662), issuer identification (RFC 9207)
- Codes, tokens, session ids and client secrets are stored only as SHA-256 hashes; passwords as bcrypt

## How it is checked

- **Attack tests** over real HTTP against a real PostgreSQL (Testcontainers), including three races: one code, one
  refresh token and many password guesses arriving at once.
- **An independent client library** (Nimbus OAuth 2.0 SDK) discovers the server, runs the flow, validates the ID
  token against the published keys and calls userinfo.
- **Random requests** (20,000 in CI) must never produce a server error.
- **Mutation check:** `scripts/mutation_check.py` removes one defence at a time and fails CI if no test notices.

One bug the tests had not found came out of reading the code: a 20,000 character username did not fit in the
index used to count sign-in attempts, and `/login` answered 500.

## Run it

Needs JDK 21 and Docker.

```bash
./mvnw test
```

To try it by hand, with a made-up user from `application-demo.yml`:

```bash
docker compose up -d
```

```bash
./mvnw spring-boot:run -Dspring-boot.run.profiles=demo
```

```bash
python3 scripts/demo_client.py
```

## Decisions and their price

| Decision | Price |
|---|---|
| Access tokens are random strings, not JWTs, so revocation is immediate | A resource server has to call `/introspect` |
| A reused refresh token revokes the whole family | A client that sends two refreshes at once signs its user out |
| Five sign-in attempts per username in five minutes | Someone who knows a username can lock it for a while |
| Consent is asked every time | One more click; there is no stored consent to get wrong |
| The signing key is made at start-up and never written to disk | ID tokens stop verifying after a restart; one instance only |
| Only a client may introspect or revoke its own tokens | A separate resource server would need a permission for this |

## Not included

Key rotation, MFA, passkeys, client registration, logout endpoints, per-address rate limits (anyone can create
anonymous sessions until they expire) and an audit log.

## Layout

| Path | What |
|---|---|
| `AuthorizeController` | the browser half: `/authorize`, `/login`, `/consent` |
| `TokenController` | `/token`, `/revoke`, `/introspect` |
| `Store` | all the SQL; "only once" rules are single conditional statements |
| `src/test/.../AttackTest` | the attacks |

Set `ISSUER` to an `https` address behind a TLS proxy and the session cookie becomes `__Host-` and `Secure`.

MIT licence.
