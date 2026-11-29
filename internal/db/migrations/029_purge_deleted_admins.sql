DELETE FROM admin_sessions WHERE admin_id NOT IN (SELECT id FROM admin_users);
DELETE FROM passkeys WHERE user_id LIKE 'admin:%' AND substr(user_id, 7) NOT IN (SELECT id FROM admin_users);
