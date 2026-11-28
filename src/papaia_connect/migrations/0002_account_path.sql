-- Path of a collection on the target (a CalDAV calendar).
ALTER TABLE accounts ADD COLUMN path text NOT NULL DEFAULT '';
