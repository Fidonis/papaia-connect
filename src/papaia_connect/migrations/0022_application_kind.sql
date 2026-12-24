-- An application of the target m365 is of one kind, fixed when it is made: `team` is the
-- application of the accounts of services (its assertion is handed to the owning service),
-- `person` the application a person signs in with (delegated permissions; its assertion
-- is never handed to anybody). Existing applications are team applications. The column is
-- written by the INSERT only: the grants of 0019 and 0020 name the updatable columns, and
-- `kind` is not one of them.
--
-- To undo this migration:
--   ALTER TABLE m365_applications DROP COLUMN kind;
ALTER TABLE m365_applications
    ADD COLUMN kind text NOT NULL DEFAULT 'team' CHECK (kind IN ('team', 'person'));
