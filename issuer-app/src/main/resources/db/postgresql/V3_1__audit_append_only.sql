-- PostgreSQL only (plan C017): the audit table is append-only for the application. UPDATE is always
-- refused; DELETE only works for the retention job, which sets authkit.audit_retention = 'on' for
-- its own transaction and removes rows older than the retention period.
-- A database administrator can still drop the trigger: this is not tamper-proof logging.

CREATE OR REPLACE FUNCTION authkit_audit_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'audit_event is append-only';
    END IF;
    IF TG_OP = 'DELETE' AND coalesce(current_setting('authkit.audit_retention', true), '') <> 'on' THEN
        RAISE EXCEPTION 'audit_event rows are removed only by the retention job';
    END IF;
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_event_append_only
    BEFORE UPDATE OR DELETE ON audit_event
    FOR EACH ROW EXECUTE FUNCTION authkit_audit_guard();
