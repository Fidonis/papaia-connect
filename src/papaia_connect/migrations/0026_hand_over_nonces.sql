-- The nonce a client names for a hand-over is used once: the registry keeps a digest of it for
-- a day, in the database so that every replica knows it and a restart keeps it.
--
-- To undo this migration:
--   DROP TABLE hand_over_nonces;

CREATE TABLE hand_over_nonces (
    digest text             PRIMARY KEY,
    at     double precision NOT NULL
);
CREATE INDEX hand_over_nonces_at ON hand_over_nonces (at);
GRANT SELECT, INSERT, UPDATE, DELETE ON hand_over_nonces TO connect_app;
