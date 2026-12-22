-- Nothing that could be replayed is stored in the clear: *_hash columns are SHA-256 of the value,
-- passwords are bcrypt.
create table users (
    id            uuid primary key,
    username      text not null unique,
    password_hash text not null,
    name          text not null,
    email         text not null
);

create table clients (
    client_id     text primary key,
    name          text not null,
    secret_hash   text,               -- null for public clients
    redirect_uris text not null,      -- one per line, compared as exact strings
    scopes        text not null,      -- space separated
    grant_types   text not null       -- space separated
);

create table sessions (
    id_hash    text primary key,
    csrf       text not null,
    user_id    uuid references users,
    auth_time  timestamptz,
    expires_at timestamptz not null
);

-- A validated /authorize request, waiting for the user. The forms carry only its id.
create table auth_requests (
    id             text primary key,
    session_hash   text not null references sessions on delete cascade,
    client_id      text not null references clients on delete cascade,
    redirect_uri   text not null,
    scope          text not null,
    state          text,
    nonce          text,
    code_challenge text not null,
    expires_at     timestamptz not null
);

-- One per approval. Every token descends from a grant, so revoking it kills the whole family.
create table grants (
    id         uuid primary key,
    client_id  text not null references clients on delete cascade,
    user_id    uuid references users,  -- null for client_credentials
    scope      text not null,
    auth_time  timestamptz,
    expires_at timestamptz not null,
    revoked_at timestamptz
);

create table codes (
    code_hash      text primary key,
    grant_id       uuid not null references grants on delete cascade,
    redirect_uri   text not null,
    code_challenge text not null,
    nonce          text,
    expires_at     timestamptz not null,
    used_at        timestamptz
);

create table tokens (
    token_hash text primary key,
    grant_id   uuid not null references grants on delete cascade,
    kind       text not null check (kind in ('access', 'refresh')),
    scope      text not null,
    issued_at  timestamptz not null,
    expires_at timestamptz not null,
    used_at    timestamptz
);

create table login_attempts (
    username text not null,
    at       timestamptz not null
);
create index login_attempts_by_user on login_attempts (username, at);
