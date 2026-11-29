ALTER TABLE admin_users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;
UPDATE admin_users SET totp_secret=NULL, totp_enabled=0;
DELETE FROM totp_recovery_codes WHERE user_id LIKE 'admin:%';
DELETE FROM otp_lockouts WHERE user_id LIKE 'admin:%';
DELETE FROM admin_pending_totp;
