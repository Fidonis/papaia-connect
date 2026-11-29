-- Approved targets, accounts with sealed credentials, and the journal.
CREATE TABLE targets (
    id          text    PRIMARY KEY,
    protocol    text    NOT NULL,
    host        text    NOT NULL,
    port        integer NOT NULL CHECK (port > 0 AND port < 65536),
    max_class   text    NOT NULL,
    groups      text[]  NOT NULL,
    tls         boolean NOT NULL DEFAULT true,
    state       text    NOT NULL CHECK (state IN ('proposed', 'approved', 'rejected', 'withdrawn')),
    proposed_by text    NOT NULL,
    approved_by text    NOT NULL DEFAULT '',
    -- Four eyes, also against a direct write.
    CHECK (state <> 'approved' OR (approved_by <> '' AND approved_by <> proposed_by))
);

CREATE TABLE accounts (
    id         text   PRIMARY KEY,
    target_id  text   NOT NULL REFERENCES targets (id),
    owner      text   NOT NULL CHECK (owner ~ '^(person|group):.+$'),
    label      text   NOT NULL,
    username   text   NOT NULL,
    services   text[] NOT NULL,
    created_by text   NOT NULL
);
CREATE INDEX accounts_owner ON accounts (owner);

-- Credentials, sealed with a data key per account; the data key wrapped by
-- the master key `kid`, which lives outside the database.
CREATE TABLE envelopes (
    account_id  text  PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    kid         text  NOT NULL,
    wrapped_key bytea NOT NULL,
    nonce       bytea NOT NULL,
    ciphertext  bytea NOT NULL
);

-- A chain: every entry names the digest of the one before it.
CREATE TABLE journal (
    seq    bigint      PRIMARY KEY,
    kind   text        NOT NULL,
    actor  text        NOT NULL,
    facts  jsonb       NOT NULL,
    prev   text        NOT NULL,
    digest text        NOT NULL UNIQUE,
    at     timestamptz NOT NULL DEFAULT now()
);
CREATE RULE journal_no_update AS ON UPDATE TO journal DO INSTEAD NOTHING;
CREATE RULE journal_no_delete AS ON DELETE TO journal DO INSTEAD NOTHING;
