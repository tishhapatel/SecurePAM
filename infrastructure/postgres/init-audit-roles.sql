-- SecurePAM Audit Log Immutability & Role Separation
-- Run by the migration-owner role (`securepam`).
-- Creates a least-privilege runtime role (`securepam_app`) that can INSERT and SELECT audit_logs
-- but CANNOT UPDATE, DELETE, or TRUNCATE historical audit records, reinforced by a DB trigger.

CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is append-only: % operations on historical audit rows are forbidden', TG_OP;
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
BEFORE UPDATE OR DELETE ON audit_logs
FOR EACH ROW
EXECUTE FUNCTION prevent_audit_log_mutation();

-- Optional restricted runtime role (configure password via ALTER ROLE in deployment bootstrap)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'securepam_app') THEN
        CREATE ROLE securepam_app LOGIN;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO securepam_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO securepam_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO securepam_app;

-- Explicitly revoke UPDATE/DELETE/TRUNCATE on audit_logs from the runtime role
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs FROM securepam_app;
GRANT SELECT, INSERT ON TABLE audit_logs TO securepam_app;
