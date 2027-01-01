-- The rule "tenant and client id never change once a key version of the application was
-- active" is kept by the database, not only by the registry, and the two sides run one after
-- the other: a step that puts a key version into a state that forbids the change first takes
-- the row of its application (FOR UPDATE), and a change of the ids takes that row by its
-- UPDATE and then looks at the keys. Whichever comes second waits for the first to commit and
-- then sees its result.
--
-- To undo this migration:
--   DROP TRIGGER m365_ids_guard ON m365_applications;
--   DROP TRIGGER assertion_keys_lock_application ON assertion_keys;
--   DROP FUNCTION m365_ids_guard();
--   DROP FUNCTION assertion_keys_lock_application();

CREATE FUNCTION assertion_keys_lock_application() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state IN ('active', 'previous', 'retired', 'lost')
       AND (TG_OP = 'INSERT' OR OLD.state IS DISTINCT FROM NEW.state) THEN
        PERFORM 1 FROM m365_applications WHERE id = NEW.application FOR UPDATE;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER assertion_keys_lock_application
    BEFORE INSERT OR UPDATE OF state ON assertion_keys
    FOR EACH ROW EXECUTE FUNCTION assertion_keys_lock_application();

CREATE FUNCTION m365_ids_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.client_id IS DISTINCT FROM OLD.client_id)
       AND EXISTS (
           SELECT 1 FROM assertion_keys k
           WHERE k.application = OLD.id AND k.state IN ('active', 'previous', 'retired', 'lost')
       ) THEN
        RAISE EXCEPTION 'a key of the application was in use' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER m365_ids_guard
    BEFORE UPDATE OF tenant_id, client_id ON m365_applications
    FOR EACH ROW EXECUTE FUNCTION m365_ids_guard();
