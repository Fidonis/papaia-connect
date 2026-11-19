-- Settings the database enforces itself; written by the owner at each start.
CREATE TABLE settings (
    id        boolean PRIMARY KEY DEFAULT true CHECK (id),
    four_eyes boolean NOT NULL DEFAULT false
);
INSERT INTO settings (id, four_eyes) VALUES (true, false);

-- With four eyes on, nobody approves a target they proposed, also not by a
-- direct write to the table.
CREATE FUNCTION targets_four_eyes() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state = 'approved' AND NEW.approved_by = NEW.proposed_by
       AND (SELECT four_eyes FROM settings WHERE id) THEN
        RAISE EXCEPTION 'four eyes: the proposer cannot approve';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER targets_four_eyes BEFORE INSERT OR UPDATE ON targets
    FOR EACH ROW EXECUTE FUNCTION targets_four_eyes();

GRANT SELECT ON settings TO connections_app;
