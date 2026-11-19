-- Mandates: a service may use an account without the person's token only
-- while a mandate runs. Choosing a service for an account creates one; with
-- the person's own token (exchanged by the service's gate) none is needed.
CREATE TABLE mandates (
    account_id text        NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    service    text        NOT NULL,
    expires_at timestamptz,
    PRIMARY KEY (account_id, service)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON mandates TO connections_app;

-- Existing choices keep working: mandates without an end.
INSERT INTO mandates (account_id, service)
SELECT id, unnest(services) FROM accounts;
