ALTER TABLE users ADD COLUMN username TEXT;
CREATE UNIQUE INDEX idx_users_username ON users(username COLLATE NOCASE) WHERE username IS NOT NULL;
CREATE TABLE released_usernames (
    username    TEXT PRIMARY KEY COLLATE NOCASE,
    user_id     TEXT NOT NULL,
    released_at INTEGER NOT NULL
);
ALTER TABLE oidc_clients ADD COLUMN username_claim TEXT NOT NULL DEFAULT 'email';
