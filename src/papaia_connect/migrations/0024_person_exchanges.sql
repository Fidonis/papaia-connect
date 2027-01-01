-- The exchanges of a person's connections within the last hour, counted in the database so
-- that the limit per person is the same on every replica and survives a restart.
--
-- To undo this migration:
--   DROP TABLE m365_person_exchanges;

CREATE TABLE m365_person_exchanges (
    person text             NOT NULL,
    at     double precision NOT NULL
);
CREATE INDEX m365_person_exchanges_person ON m365_person_exchanges (person, at);
GRANT SELECT, INSERT, DELETE ON m365_person_exchanges TO connect_app;
