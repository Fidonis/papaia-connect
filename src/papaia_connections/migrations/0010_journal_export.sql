-- Copies of the journal on write-once storage outside the host: per target
-- the last entry copied. The position only moves forward and is never removed,
-- so an export cannot be made to repeat or skip entries unnoticed.
CREATE TABLE journal_exports (
    target text        PRIMARY KEY,
    seq    bigint      NOT NULL CHECK (seq > 0),
    digest text        NOT NULL,
    name   text        NOT NULL,
    at     timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION journal_export_forward() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION 'an export position is never removed';
    END IF;
    IF NEW.target <> OLD.target OR NEW.seq <= OLD.seq THEN
        RAISE EXCEPTION 'the export position only moves forward';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER journal_export_forward BEFORE UPDATE OR DELETE ON journal_exports
    FOR EACH ROW EXECUTE FUNCTION journal_export_forward();
CREATE TRIGGER journal_export_no_truncate BEFORE TRUNCATE ON journal_exports
    FOR EACH STATEMENT EXECUTE FUNCTION journal_export_forward();

GRANT SELECT, INSERT, UPDATE ON journal_exports TO connections_app;
