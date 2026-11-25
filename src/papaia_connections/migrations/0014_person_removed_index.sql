-- A service asking for a person the registry does not know makes it look up
-- whether the operator removed that person (`remove-person`). The lookup reads
-- only the few `person-removed` entries, never the whole journal.
CREATE INDEX journal_person_removed ON journal ((facts->>'subject'))
    WHERE kind = 'person-removed';
