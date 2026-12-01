ALTER TABLE sessions ADD COLUMN kind TEXT NOT NULL DEFAULT '';
CREATE TABLE app_grants (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL,
    session_id TEXT NOT NULL,
    status     TEXT NOT NULL,
    challenge  TEXT NOT NULL DEFAULT '',
    secret     TEXT NOT NULL DEFAULT '',
    number     TEXT NOT NULL DEFAULT '',
    device     TEXT NOT NULL DEFAULT '',
    ip         TEXT NOT NULL DEFAULT '',
    expires_at INTEGER NOT NULL
);
CREATE INDEX app_grants_expires ON app_grants(expires_at);
CREATE INDEX app_grants_secret ON app_grants(secret);
