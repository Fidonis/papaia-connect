-- A mandate the person ended stays ended: renewal skips it, and only choosing
-- the service again (removing it and choosing it anew) gives a new mandate.
ALTER TABLE mandates ADD COLUMN ended_at timestamptz;

-- Mandates ended before this column existed: the journal holds the person's
-- decision. A mandate counts as ended when its last `mandate.ended` entry was
-- not followed by a change of services that removed the service (which
-- dropped the row; a row there now is then a new choice). Renewal may have
-- moved such a mandate into the future again; it ends at the recorded time.
WITH last_end AS (
    SELECT DISTINCT ON (facts->>'account', facts->>'service')
           facts->>'account' AS account_id, facts->>'service' AS service, seq, at
    FROM journal
    WHERE kind = 'mandate.ended'
    ORDER BY facts->>'account', facts->>'service', seq DESC
)
UPDATE mandates m
SET ended_at = e.at, expires_at = e.at
FROM last_end e
WHERE m.account_id = e.account_id
  AND m.service = e.service
  AND NOT EXISTS (
      SELECT 1 FROM journal r
      WHERE r.kind = 'account.services'
        AND r.seq > e.seq
        AND r.facts->>'account' = m.account_id
        AND NOT m.service = ANY (string_to_array(r.facts->>'services', ','))
  );
