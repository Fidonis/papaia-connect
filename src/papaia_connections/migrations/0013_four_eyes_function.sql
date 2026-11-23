-- The service follows the platform's four-eyes setting without the owner's
-- login: one function, owned by the owner of the schema, sets
-- settings.four_eyes and nothing else. connections_app may call it and still
-- cannot write the table itself, nor change a trigger. A fixed search_path
-- and qualified names keep a caller's objects out of it.
CREATE FUNCTION set_four_eyes(wanted boolean) RETURNS boolean
    LANGUAGE plpgsql
    SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    old boolean;
BEGIN
    IF wanted IS NULL THEN
        RAISE EXCEPTION 'four eyes: on or off, not null';
    END IF;
    SELECT s.four_eyes INTO old FROM public.settings AS s WHERE s.id FOR UPDATE;
    IF old IS NOT DISTINCT FROM wanted THEN
        RETURN false;
    END IF;
    UPDATE public.settings SET four_eyes = wanted WHERE id;
    RETURN true;
END;
$$;
REVOKE ALL ON FUNCTION set_four_eyes(boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION set_four_eyes(boolean) TO connections_app;
