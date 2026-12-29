-- A connection of a person looks up whether the operator removed the service it hangs on
-- (`remove-service`) after the registry started. It reads only the few `service-removed`
-- entries, never the whole journal.
--
-- To undo this migration:
--   DROP INDEX journal_service_removed;

CREATE INDEX journal_service_removed ON journal ((facts->>'service'), seq)
    WHERE kind = 'service-removed';
