CREATE TABLE forward_apps (
    id         TEXT PRIMARY KEY,
    host       TEXT NOT NULL UNIQUE,
    name       TEXT NOT NULL,
    policy_id  TEXT NOT NULL DEFAULT '',
    hidden     INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
ALTER TABLE oidc_clients ADD COLUMN hidden INTEGER NOT NULL DEFAULT 0;
CREATE TABLE app_access (
    user_id TEXT NOT NULL,
    app_key TEXT NOT NULL,
    last_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, app_key)
);
CREATE INDEX app_access_app ON app_access(app_key);
CREATE TABLE key_requests (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL,
    app_key    TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE (user_id, app_key)
);
CREATE TABLE invite_policies (
    invite_id TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    PRIMARY KEY (invite_id, policy_id)
);
