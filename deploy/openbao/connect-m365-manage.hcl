# Policy of the token of the manager (the key ceremony `m365-key`) for the
# signing key of ONE application of the target m365
# (docs/betrieb/signaturschluessel.md). The registry never holds this token.
#
# The key name is written out: no glob. Make one policy per application:
#
#   sed 's/m365-example/m365-acme/g' connect-m365-manage.hcl \
#     | bao policy write connect-m365-manage-acme -
#
# The protection against a key that is made exportable is this policy, not the
# flag: `exportable` can be switched from false to true by anyone who may write
# the configuration, and never back. `denied_parameters` with an EMPTY list
# refuses the parameter in every value; a list such as ["true"] would be
# bypassed with JSON true or "1". The key is created without the two
# parameters; false is the default.
#
# Nothing here allows `export`, `backup`, `restore`, `import`, `import_version`,
# `csr`, `delete` or `sudo`. Whoever writes policies, holds a root token or
# `sudo` can still make a key exportable: that is outside this policy.

# Create the key (first version) and read it back.
path "transit/keys/m365-example" {
  capabilities = ["create", "update", "read"]
  allowed_parameters = {
    "type" = ["rsa-2048"]
  }
  denied_parameters = {
    "exportable"             = []
    "allow_plaintext_backup" = []
  }
}

# Block a retired version: only the two floors, which `trim` needs both.
path "transit/keys/m365-example/config" {
  capabilities = ["update"]
  allowed_parameters = {
    "min_decryption_version" = []
    "min_encryption_version" = []
  }
  denied_parameters = {
    "exportable"             = []
    "allow_plaintext_backup" = []
    "deletion_allowed"       = []
  }
}

# A new version.
path "transit/keys/m365-example/rotate" {
  capabilities = ["update"]
}

# Remove a retired version from the key.
path "transit/keys/m365-example/trim" {
  capabilities = ["update"]
  allowed_parameters = {
    "min_available_version" = []
  }
}

# The self-signed certificate of a version is signed by the key itself
# (PKCS#1 v1.5, SHA-256), with the same limits as the signing of the service.
path "transit/sign/m365-example" {
  capabilities = ["update"]
  allowed_parameters = {
    "input"               = []
    "hash_algorithm"      = ["sha2-256"]
    "signature_algorithm" = ["pss", "pkcs1v15"]
    "salt_length"         = ["hash"]
    "key_version"         = []
  }
}
