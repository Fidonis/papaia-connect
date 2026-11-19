-- Journal entries of version 2: the hashed time as text, a keyed mark.
ALTER TABLE journal ADD COLUMN at_text text NOT NULL DEFAULT '';
ALTER TABLE journal ADD COLUMN mac text NOT NULL DEFAULT '';
ALTER TABLE journal ADD COLUMN v smallint NOT NULL DEFAULT 1;

-- Append-only, also against TRUNCATE (the rules of 0001 silently ignored
-- UPDATE and DELETE and did not cover TRUNCATE).
DROP RULE journal_no_update ON journal;
DROP RULE journal_no_delete ON journal;
CREATE FUNCTION journal_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'the journal is append-only';
END;
$$;
CREATE TRIGGER journal_no_change BEFORE UPDATE OR DELETE ON journal
    FOR EACH ROW EXECUTE FUNCTION journal_append_only();
CREATE TRIGGER journal_no_truncate BEFORE TRUNCATE ON journal
    FOR EACH STATEMENT EXECUTE FUNCTION journal_append_only();

-- The service runs as a member of connections_app: data rights only, the
-- journal for reading and appending. Migrations run as the owner
-- (CONNECTIONS_MIGRATE_DB_URL), so the running service cannot drop the
-- triggers above.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'connections_app') THEN
        CREATE ROLE connections_app NOLOGIN;
    END IF;
END
$$;
GRANT USAGE ON SCHEMA public TO connections_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON targets, accounts, credentials, persons
    TO connections_app;
GRANT SELECT, INSERT ON journal TO connections_app;
GRANT SELECT ON schema_migrations TO connections_app;
