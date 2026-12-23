# Policy of the token of the running registry for the signing key of ONE
# application of the target m365 (docs/betrieb/signaturschluessel.md).
#
# The key name is written out: no glob, because a glob over key names also
# covers `.../config`, `.../export` and the like. Make one policy per
# application: replace `m365-example` by `m365-<application>` and load it:
#
#   sed 's/m365-example/m365-acme/g' connect-m365-sign.hcl \
#     | bao policy write connect-m365-sign-acme -
#
# The token may sign with the key and read its public part. Nothing else: no
# `config`, `export`, `backup`, `rotate`, `trim`, `delete`, `import`, `csr`.

# `signature_algorithm` and `salt_length` are not forced by the policy, the
# registry sets them in every call (without them Transit signs PSS with the
# largest salt). `batch_input` and every other hash are not allowed: one call,
# one signature, SHA-256 only. `context`, `prehashed` and `marshaling_algorithm`
# are not allowed either, and neither is the hash in the path.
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

path "transit/keys/m365-example" {
  capabilities = ["read"]
}

# The token is periodic and the registry renews it itself, before it lapses. The
# tokens are made without the default policy, so this one path is allowed here;
# `lookup-self` and the rest of the default policy are not needed.
path "auth/token/renew-self" {
  capabilities = ["update"]
}
