-- Credentials as AES-256-GCM envelopes with a wrapped data key per account
-- (key provider: files, OpenBao Transit or an HSM). The Fernet tokens of 0003
-- were never released; development data is dropped and entered again.
DROP TABLE credentials;
DELETE FROM accounts;
CREATE TABLE credentials (
    account_id text  PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    kid        text  NOT NULL,
    wrapped    bytea NOT NULL,
    nonce      bytea NOT NULL,
    ciphertext bytea NOT NULL,
    alg        text  NOT NULL
);
CREATE INDEX credentials_kid ON credentials (kid);
