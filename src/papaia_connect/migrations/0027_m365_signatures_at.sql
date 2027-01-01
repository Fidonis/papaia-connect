-- The purge of counted attempts looks at their time alone.
--
-- Rollout: the index is built while the table is locked for writes, and the table holds
-- only the attempts of the last two hours, so the lock is short; a deployment under a heavy
-- load of signatures still plans the migration for a quiet moment.
--
-- To undo this migration:
--   DROP INDEX m365_signatures_at;

CREATE INDEX m365_signatures_at ON m365_signatures (at);
