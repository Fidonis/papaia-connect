-- A key service that lost its key needs a new key under a new label. `version`
-- stays the number of the application (never reused); `key_version` is the
-- version inside the key service under `label`, `generation` counts the labels.
-- `lost`: the key service no longer holds the version; it never signs.
ALTER TABLE assertion_keys ADD COLUMN generation integer NOT NULL DEFAULT 1 CHECK (generation > 0);
ALTER TABLE assertion_keys ADD COLUMN key_version integer;
UPDATE assertion_keys SET key_version = version;
ALTER TABLE assertion_keys ALTER COLUMN key_version SET NOT NULL;
ALTER TABLE assertion_keys ADD CONSTRAINT assertion_keys_key_version_check CHECK (key_version > 0);
ALTER TABLE assertion_keys DROP CONSTRAINT assertion_keys_state_check;
ALTER TABLE assertion_keys ADD CONSTRAINT assertion_keys_state_check
    CHECK (state IN ('successor', 'active', 'previous', 'retired', 'lost'));
CREATE UNIQUE INDEX assertion_keys_label_version ON assertion_keys (label, key_version);
