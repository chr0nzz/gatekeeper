CREATE TABLE app_opens (
    user_id TEXT NOT NULL,
    app_key TEXT NOT NULL,
    slot    INTEGER NOT NULL,
    at      INTEGER NOT NULL,
    PRIMARY KEY (user_id, app_key, slot)
);
CREATE INDEX app_opens_at ON app_opens(at);
INSERT INTO app_opens (user_id, app_key, slot, at) SELECT user_id, app_key, last_at/900, last_at FROM app_access WHERE app_key LIKE 'fa:%';
ALTER TABLE oidc_tokens ADD COLUMN auth_time INTEGER NOT NULL DEFAULT 0;
DELETE FROM oidc_tokens;
DELETE FROM admin_sessions;
UPDATE notifications SET error='' WHERE error LIKE '%://%';
