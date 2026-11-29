INSERT INTO policies (id, name, description, created_at)
    SELECT DISTINCT policy_id, 'recovered-' || policy_id, 'Deleted while an app still used it', strftime('%s','now')
    FROM oidc_clients WHERE policy_id!='' AND policy_id NOT IN (SELECT id FROM policies);
DELETE FROM policy_members WHERE policy_id NOT IN (SELECT id FROM policies);
