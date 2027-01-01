-- Versions of the signing keys of an application of the target `m365`: label,
-- state and the public certificate. No key material: the keys live in the key
-- service. Only the ceremony command (the owner's login) writes; the service
-- reads. `application` is the id of the Microsoft application; the table of
-- the applications and the foreign key to it come with the target itself.
CREATE TABLE assertion_keys (
    application       text        NOT NULL CHECK (application ~ '^[a-z0-9][a-z0-9-]{0,39}$'),
    version           integer     NOT NULL CHECK (version > 0),
    label             text        NOT NULL CHECK (label ~ '^[a-z0-9][a-z0-9_-]{0,63}$'),
    provider          text        NOT NULL CHECK (provider IN ('openbao', 'pkcs11')),
    -- successor: made, signs, not yet the one in use; active: the one in use;
    -- previous: replaced but still signs (rollback); retired: gone, never signs.
    state             text        NOT NULL CHECK (state IN ('successor', 'active', 'previous', 'retired')),
    certificate       text        NOT NULL CHECK (certificate LIKE '-----BEGIN CERTIFICATE-----%'),
    thumbprint_sha256 text        NOT NULL,
    thumbprint_sha1   text        NOT NULL,
    not_after         timestamptz NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (application, version)
);
CREATE UNIQUE INDEX assertion_keys_one_active ON assertion_keys (application)
    WHERE state = 'active';
CREATE UNIQUE INDEX assertion_keys_one_successor ON assertion_keys (application)
    WHERE state = 'successor';
GRANT SELECT ON assertion_keys TO connect_app;
