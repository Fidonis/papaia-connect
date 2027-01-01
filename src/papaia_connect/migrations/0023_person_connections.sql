-- Connections of persons to Microsoft 365: the process of a connection that has not ended
-- (`m365_person_pending`), the connection itself (`m365_person_grants`; its refresh token is
-- the sealed envelope of the account, in `credentials`) and the operator's lock.
--
-- The times are seconds since the epoch of the registry's clock, so a lease and an expiry
-- mean the same on every replica and a test can set them.
--
-- To undo this migration:
--   DROP TABLE m365_person_lock, m365_person_grants, m365_person_pending;

CREATE TABLE m365_person_pending (
    id            text             PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
    person        text             NOT NULL,
    application   text             NOT NULL REFERENCES m365_applications (id),
    classes       text[]           NOT NULL,
    mode          text             NOT NULL DEFAULT 'person',
    phase         text             NOT NULL CHECK (phase IN ('ticket', 'session', 'checking', 'microsoft')),
    -- Only hashes of what a browser presents; the verifiers are sealed like a credential.
    ticket_hash   text             NOT NULL,
    ticket_expires double precision NOT NULL,
    bind_hash     text             NOT NULL DEFAULT '',
    state2_hash   text             NOT NULL DEFAULT '',
    nonce2_hash   text             NOT NULL DEFAULT '',
    state_hash    text             NOT NULL DEFAULT '',
    nonce_hash    text             NOT NULL DEFAULT '',
    kid           text,
    wrapped       bytea,
    nonce         bytea,
    ciphertext    bytea,
    alg           text,
    expires_at    double precision NOT NULL,
    -- A new start replaces the old process of the same person and application.
    UNIQUE (person, application)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON m365_person_pending TO connect_app;

CREATE TABLE m365_person_grants (
    account_id   text             PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    application  text             NOT NULL REFERENCES m365_applications (id),
    person       text             NOT NULL,
    tid          text             NOT NULL,
    oid          text             NOT NULL,
    classes      text[]           NOT NULL,
    state        text             NOT NULL CHECK (state IN ('pending-confirm', 'active', 'reconnect', 'locked')),
    confirmed    boolean          NOT NULL,
    display      text             NOT NULL DEFAULT '',
    mode         text             NOT NULL DEFAULT 'person',
    generation   integer          NOT NULL DEFAULT 1 CHECK (generation >= 1),
    lease_id     text,
    lease_until  double precision,
    connected_at double precision NOT NULL,
    last_ok_at   double precision NOT NULL,
    UNIQUE (person, application),
    -- A Microsoft account belongs to one person.
    UNIQUE (tid, oid)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON m365_person_grants TO connect_app;

-- One row. While `locked`, no connection is made or renewed, until the operator releases.
-- Only the owner's login writes it (the command `m365-persons`).
CREATE TABLE m365_person_lock (
    id       boolean          PRIMARY KEY DEFAULT true CHECK (id),
    locked   boolean          NOT NULL DEFAULT false,
    at       double precision NOT NULL DEFAULT 0,
    operator text             NOT NULL DEFAULT '',
    reason   text             NOT NULL DEFAULT ''
);
INSERT INTO m365_person_lock (id) VALUES (true);
GRANT SELECT ON m365_person_lock TO connect_app;
