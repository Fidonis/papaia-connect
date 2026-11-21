-- Outbox of the audit rows (papaia.audit/1), as the platform kit defines it:
-- a row is written in the transaction of what it records and removed once the
-- audit service acknowledged it. The counter row makes the numbers gap-free.
CREATE TABLE IF NOT EXISTS audit_outbox_state ( id smallint PRIMARY KEY CHECK (id = 1), last_source_seq bigint NOT NULL CHECK (last_source_seq >= 0));
INSERT INTO audit_outbox_state (id, last_source_seq) VALUES (1, 0) ON CONFLICT (id) DO NOTHING;
CREATE TABLE IF NOT EXISTS audit_outbox ( source_seq bigint PRIMARY KEY CHECK (source_seq >= 1), created_at text NOT NULL, body text NOT NULL);

-- The service adds rows and removes acknowledged ones; it never changes one,
-- and the counter only moves forward, so a number is never given twice.
CREATE FUNCTION audit_outbox_forward() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP <> 'UPDATE' OR NEW.id <> OLD.id OR NEW.last_source_seq < OLD.last_source_seq THEN
        RAISE EXCEPTION 'the counter of the audit outbox only moves forward';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER audit_outbox_forward BEFORE UPDATE OR DELETE ON audit_outbox_state
    FOR EACH ROW EXECUTE FUNCTION audit_outbox_forward();
GRANT SELECT, INSERT, DELETE ON audit_outbox TO connections_app;
GRANT SELECT, UPDATE ON audit_outbox_state TO connections_app;
