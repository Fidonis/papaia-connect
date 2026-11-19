-- One administrator may set up a target; whether a second one must approve
-- is a setting of the registry (CONNECTIONS_FOUR_EYES), no longer a rule of
-- the table. An approved target still names its approver.
ALTER TABLE targets DROP CONSTRAINT targets_check;
ALTER TABLE targets ADD CONSTRAINT targets_approved_by
    CHECK (state <> 'approved' OR approved_by <> '');

-- Credentials as Fernet tokens instead of the hand-made envelopes. No
-- installation holds accounts of the earlier format (never released); the
-- development data is dropped and entered again.
DROP TABLE envelopes;
DELETE FROM accounts;
CREATE TABLE credentials (
    account_id text  PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    kid        text  NOT NULL,
    token      bytea NOT NULL
);
