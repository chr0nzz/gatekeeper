ALTER TABLE qr_login_tokens ADD COLUMN session_id TEXT NOT NULL DEFAULT '';
ALTER TABLE qr_login_tokens ADD COLUMN device TEXT NOT NULL DEFAULT '';
ALTER TABLE qr_login_tokens ADD COLUMN ip TEXT NOT NULL DEFAULT '';
DELETE FROM qr_login_tokens;
