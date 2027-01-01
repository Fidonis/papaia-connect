# 0004: Target `m365`: signed client assertions for Microsoft 365

Status: proposed (amends ADR 0003 sections 2 and 6)
Date: 2026-12-23

## Context

The Microsoft 365 add-on (`m365-connect`, an add-on installed from a catalog)
is to work in a customer's Microsoft 365 for the whole company: read mail of mailboxes the
customer released and prepare drafts. It is no person's work and no person
has to be present. It signs in to Microsoft Entra ID as an application of
its own, one per customer, with a certificate instead of a secret. At the
token endpoint the application proves itself with a short-lived signed token,
a client assertion (RFC 7523). Whoever holds the private key of the
certificate can sign in as the application, at any time and from anywhere.
Whoever holds an assertion can do the same, for as long as the assertion
lasts, and what a sign-in yields lasts much longer than the assertion
(decision 11). The identity platform does not limit an assertion to one
sign-in (Addendum on the measured behaviour).

The registry is the one place for saved credentials of the platform, and it
never sees the content a service works on (ADR 0003). This ADR keeps it free
of content and of outbound connections of this kind: the add-on may hold an
assertion for a moment, the key it must never hold. **Nothing below exists
yet unless it says it does.** What the code has today:

- Credentials are stored as encrypted values and handed to a service sealed
  for one call (`hand-over/v3`, `sealing.py`). The values are a
  `dict[str, str]`; a new account takes at most 8 fields of 4 KiB (`api.py`),
  from a closed list of names (`SECRET_FIELDS`, `registry.py`). The sealed
  claims live 60 seconds (`LIFETIME_S`); a sealed answer is refused when it is
  larger than 64 KiB (`SEALED_MAX_BYTES`, checked on opening, `sealing.py`).
- The three key providers (`CONNECT_KEY_PROVIDER` = `file`, `openbao`,
  `pkcs11`; `keys_from_env`, `main.py`) do two jobs. They wrap the data keys
  of the accounts with an AES key (`KeyProvider`: `active`, `wrap`, `unwrap`
  in `crypto.py`; `OpenBaoTransit` in `crypto.py`, `Pkcs11Keys` in `hsm.py`),
  and they compute the HMAC-SHA384 marks of the journal (`Signer`;
  `OpenBaoSigner` in `journal.py`, `Pkcs11Signer` in `hsm.py`). None of them
  creates an RSA key, signs with RSA, builds a certificate or exports one.
- `PROTOCOLS` (`model.py`) has no entry for Microsoft 365.
- A service account owns accounts and fetches them with `POST /api/v1/use/own`
  (ADR 0003). That path has no brake per person (`use_own`, `registry.py`).
  The only limit on it is the rate per service, a token bucket per process
  (`USE_RATE`, `Bucket`, `api.py`). A service-owned account cannot be changed:
  a change is a new account with a new id (ADR 0003, Consequences).
- A service is held only by the brake against mass retrieval of persons
  (`_brake`, the one caller of `put_hold`, `registry.py`). An administrator
  can list held services and release one (`release_service`, `api.py`); no
  route holds one. A held service gets nothing (`use_own`).
- The one service account that owns accounts today is `svc-rag-ingest`, the
  client of the document ingester, which the installation maps to its service
  (`CONNECT_SERVICE_CLIENTS`). The kit's register of names lists it with owner
  `papaia-rag`, the module name of the core profile of the ingester, which has
  no repository (`contract/names.md`, `papaia_kit/names/_data.py`,
  `_SERVICE_ACCOUNTS`, kit 0.5.0; kit 0.6.0 is the same here). The register lists no
  account for Microsoft 365; accounts of add-ons come from the installation register
  that Connect 0.3.0 and later reads.

What a test of OpenBao 2.4.4 and SoftHSM 2.6.1 showed, and this ADR relies on:

- A Transit key created with `exportable=false` can be switched to `true` by
  anyone who may write its `config`, and never back (the switch back answers
  200 and changes nothing). Such a key has to be replaced. The protection is
  the policy of the tokens, not the flag.
- A policy with `denied_parameters` holds against `exportable=true` only with
  an empty list of values; a list such as `["true"]` is bypassed with JSON
  `true` or `"1"`. A glob over key names also covers `.../config`.
- Without parameters Transit signs PSS with the largest salt (222 bytes for
  RSA-2048 and SHA-256). Salt equal to the hash length needs `salt_length`
  set. `batch_input` signs many messages in one call unless a policy with
  `allowed_parameters` forbids it.
- A PKCS#11 key made in the token carries `SENSITIVE`, `NEVER_EXTRACTABLE`,
  `ALWAYS_SENSITIVE` and `LOCAL`. A key that was extractable once shows
  `EXTRACTABLE=false` after a switch but keeps `NEVER_EXTRACTABLE=false`.
- Transit can make a certificate request from its key but no self-signed
  certificate; the registry can build one with the provider signing.
- Whether Entra redeems an assertion with PS256, `x5t#S256` and that salt was
  not tried at first; it was measured on 2026-12-31 and it does (Addendum on
  the measured behaviour).

## Decision

1. **Target protocol `m365`.** `m365` joins `PROTOCOLS`, the three enums of
   the catalog entry (`deploy/catalog/exposes.yaml`) and the enum of the exit
   export (`schemas/connect-export-1.json`). The target names the token
   endpoint host, which is `login.microsoftonline.com` and nothing else in
   this version; the other clouds are excluded, and so the `cloud` value is
   `worldwide`. The registry never connects to the target, so its `tls` flag
   is a record that the add-on has to use TLS; it is true for this protocol
   in every profile. `max_class` is set by the administrator like for any
   target, and the operator guide recommends the highest class. No request
   names a host: the audience of an assertion comes from the approved target
   (decision 5).

2. **The application is the unit of the key.** A new record, the Microsoft
   application, holds `tenant_id`, `client_id`, `cloud` and the assertion
   format (decision 5). They are not secret and are stored as plain columns,
   so an administrator can read them. The key pairs belong to the
   application, not to an account (decision 3). An application is unique by
   tenant and client id; another client id or tenant is another application
   and needs its own key and certificate, as it must.

3. **The service-owned account of ADR 0003 points to an application** and
   adds `resources`: a JSON text naming the mailboxes the customer released.
   It is not a secret either, and stays in the registry as a plain column,
   bounded by the request body (16 KiB, `BODY_MAX`), not by a field of 4 KiB.
   The registry stores it and hands it over and does not interpret it. For
   this target the account has no secret fields and no envelope: `client_secret`
   and `private_key` are refused. This amends ADR 0003 section 2: the fields
   of an account depend on the protocol.
   - **Creating the account.** Today the creation of a service-owned
     account takes a secret with at least one field (`_secret`, `api.py`).
     For this target `POST /api/v1/service-owned/accounts` takes instead the
     id of an application, `resources` and the label, and no `secret`;
     a secret is refused. The target must be an approved `m365` target.
   - **Creating the application.** `POST /api/v1/m365/applications`
     (`connect-admin`, effect `write`, journalled and audited) takes
     `tenant_id`, `client_id`, the target and the assertion format and
     creates the record without a key. A key comes only from the ceremony
     (decision 4). The same route family lists applications with their
     public data: thumbprints, key versions and their states.
   - **Getting the certificate to upload.** The ceremony command prints the
     public certificate (PEM) and its thumbprints; the list route returns the
     same public data. Nothing secret is in either.
   - **Changing non-secret fields.** Today a change of a service-owned
     account is a new account. For `m365` there is a route to change
     `resources` and the label of an account in place
     (`PATCH /api/v1/service-owned/accounts/{id}`, role `connect-admin`,
     effect `write`, journalled and audited). The assertion format belongs to
     the application, because the thumbprint header belongs to its
     certificate; it is changed on the application
     (`PATCH /api/v1/m365/applications/{id}`), not on the account. In both
     cases the id and the key stay, so the customer uploads no new
     certificate. Changing tenant or client id is not a change but a new
     application.

4. **The key: RSA, in the key provider, protected by who may do what.**
   New. A second interface next to `KeyProvider` (called `AssertionKeys`)
   has two parts with different holders.
   - **The service part** (`public(label, version)`,
     `sign(label, version, algorithm, message)`) is used by the running
     registry. It needs the right to sign and to read the public key and
     nothing else.
   - **The ceremony part** (create a key pair, create the certificate,
     activate, retire, delete) is not part of the running service. It is a
     command of the operator (`python -m papaia_connect.main m365-key ...`),
     with the arguments `--operator NAME` and `--reason TEXT` and a dry run
     without `--confirm`, as `remove-person` has them (`REMOVE_USAGE`,
     `main.py`). Which database login it takes is decided by what it
     writes: the two existing commands differ (`remove-person` uses the
     owner's login `CONNECT_MIGRATE_DB_URL`, `rotate-keys` uses
     `CONNECT_DB_URL`), and this command follows `remove-person`, because it
     writes journal entries and key tables the service may not change. It
     needs a manager's credentials for the provider that the service never
     holds. A command on a host has no signed-in person, so the actor of its
     journal entries is the operator name it was given. Each step writes a
     journal entry with facts that name no account: application id, key
     label, version and the SHA-256 thumbprint of the certificate, which is
     public. The command, not a route, is the only place keys are made or
     removed.
   - **OpenBao.** The service uses its own token, not the one of the AES and
     HMAC path (`CONNECT_OPENBAO_TOKEN_FILE`), set in a new variable. Its
     policy allows `update` on `transit/sign/<key>` and `read` on
     `transit/keys/<key>` and nothing on `config`, `export`, `backup`,
     `rotate`, `delete`, `import` or `csr`, with no glob over key names, and
     with `allowed_parameters` that permit only `input`, `hash_algorithm`
     `sha2-256`, `signature_algorithm` `pss` or `pkcs1v15`, `salt_length`
     `hash` and `key_version`; `batch_input` and other hashes are refused.
     The manager's policy has `denied_parameters` with empty lists for
     `exportable` and `allow_plaintext_backup`, no globs, and no `export`,
     `backup`, `import`, `import_version` or `restore`. The key is created
     with `exportable=false`.
   - **Limits of that protection, said plainly.** Whoever writes policies,
     holds a root token or `sudo` in OpenBao, or can reach the manager's
     credentials, can still make a key exportable, and nothing in the
     registry notices; a key switched once is burned and has to be replaced
     with a new certificate at the customer. Transit protects by policy,
     PKCS#11 by attributes of the object: that is the reason the profile
     `kritis` allows PKCS#11 only.
   - **PKCS#11.** The key pair is generated in the token with `SENSITIVE`,
     `EXTRACTABLE=false` and the mechanisms for signing only. The registry
     refuses to start with a key that lacks `NEVER_EXTRACTABLE`,
     `ALWAYS_SENSITIVE` or `LOCAL`, and checks at start that the token offers
     `SHA256_RSA_PKCS` and `SHA256_RSA_PKCS_PSS` (the held-key check of
     `hsm.py` works for secret keys only and gets a variant for RSA). Whether
     a hardware module signs PSS with the salt below is shown on that
     hardware, not assumed.
   - **Provider `file` is refused** for this target (`CONNECT-KEYS`): a file
     can be read, and `file` is the default provider. A standard installation
     needs OpenBao or PKCS#11 for Microsoft 365. The signing keys use the
     provider of `CONNECT_KEY_PROVIDER`, so the profile `kritis`, which allows
     OpenBao for the AES keys today (`keys_from_env`), needs `pkcs11` for the
     whole registry as soon as it holds an `m365` target. The creation of an
     application is refused while the provider is refused (decision 19).
   - **Fail closed.** If the key service is not reachable, the call fails with
     `CONNECT-KEYS` (503). There is no local fallback, timeouts and repeats
     are bounded, the error text holds no token, assertion or key value, and
     the failure is counted for an alarm. Only public data is cached: the
     certificate, its thumbprint and the public key.
   - **Size.** RSA-2048, which the test used. A larger key is an assumption
     until it is tested in both providers.
   - **Certificate.** The registry builds a self-signed certificate over the
     key with the provider signing, one per key version, valid for 12
     months. A certificate request is possible through the ceremony. The
     certificate is public and is kept in the database.
   - **Retiring a version.** A Transit key version is retired by raising
     `min_decryption_version` and `min_encryption_version` together and then
     removing it with `trim`. The test showed that `trim` answers 400 as long as
     only `min_decryption_version` is set; it works once
     `min_encryption_version` is set as well, and the version is gone from the
     key afterwards. Transit blocks by a floor, so only the lowest version can
     be retired this way, and only while a higher one stays. For a version it
     cannot retire, the exit is to retire it **in the database only**, once
     its certificate is removed at Microsoft: the version stays signable in
     the key service, the registry never uses it again, and only the removal of
     the certificate invalidates what it signs. The step names itself in the
     journal (`db_only`, `removed: false`) and the operating guide says so. A
     PKCS#11 token destroys the pair and has no such exit. Calls that write to
     the key service are never repeated automatically; a version that exists
     there and not in the database is adopted or retired by an explicit step.
   - **Rotation** uses two keys at once: a new version is made and its
     certificate uploaded by the customer; then the ceremony activates it and
     later retires the old one. The overlap has to outlast the time a new
     certificate needs to take effect at Entra, not only the two minutes of an
     assertion, and removing the old certificate does not end access tokens
     already issued. The key version is fixed per certificate and passed
     explicitly with every signature; never "latest".
   - No private key leaves by backup or by exit export. A restore needs the
     same provider with its keys; otherwise the ceremony makes a new version.

5. **The assertion.** It is built per call and never stored.
   - Claims: `iss` and `sub` are the `client_id` of the application, `aud` is
     `https://<host of the target>/<tenant_id>/oauth2/v2.0/token`, `jti` is
     128 random bits, `iat` and `nbf` are the time of the call minus five
     seconds (a clock that runs ahead should not make Entra refuse it), `exp`
     is `nbf` plus 120 seconds. No other claim. `aud`, `iss` and `sub` come
     from the application and the target, never from the request, whose body
     holds only `account`, `public_key` and `client_nonce` (`api.py`, `_json`
     refuses any other field).
   - **Two formats**, chosen per application from a closed list: `PS256` with
     `x5t#S256`, the default, and `RS256` with `x5t` as the fallback. No other
     algorithm or header can be set; `none` and `HS*` do not exist for this
     target. Microsoft's documentation names `PS256` and `x5t#S256`; it
     announces no end for the other and does not guarantee it. Both were
     redeemed in the tests of 2026-12-30 and 2026-12-31 (Addendum on the
     measured behaviour).
   - **PSS with explicit parameters, always.** The registry sends
     `signature_algorithm`, `hash_algorithm` `sha2-256` and `salt_length`
     `hash` itself and never the defaults (RFC 7518 section 3.5: the salt is
     as long as the hash). `RS256` sends `pkcs1v15`.
   - **Entra's behaviour, as measured.** For the client-credentials grant
     Entra accepts PS256 with `x5t#S256` and that salt, and RS256 with
     `x5t`; it refuses an assertion with no thumbprint header; it does not
     refuse a repeated `jti`; and it enforces neither the lifetime of 120
     seconds nor the exact `aud`. The details are in the Addendum on the
     measured behaviour. The registry does not rely on any `jti` check of
     Entra; it only creates the `jti` and records it, and the short lifetime
     and the strict `aud` are its own discipline. A third combination
     (`PS256` with `x5t`) was accepted but is not needed, so it stays out of
     the closed list.

6. **Hand-over.** The operation `use_own_account` (`POST /api/v1/use/own`)
   serves the target; its route, body and answer do not change. The client of
   this package works unchanged: it opens the sealed values by name and does
   not check the protocol (`client.py`, `secret`, `AccountInfo.of`). The
   sealed `values` hold `client_assertion`, `client_id`, `tenant_id`, `cloud`
   and `resources`. The assertion is signed after every check of ADR 0003
   section 5 and decisions 8 and 9 passed, immediately before sealing. It is
   valid for two minutes, the sealed claims for one, so the add-on redeems it
   at once. For an account of this target the registry takes each client nonce once, so a
   request put again is refused before a key is used; the catalog entry keeps
   `retry: safe` for the other targets and says so for `m365`. A caller that
   wants another answer asks with a new key and a new nonce.

7. **The team account is owned by the service.** The add-on is called
   `m365-connect`, and its names follow
   from that: the service is `m365-connect`, the team account is
   `svc-m365-connect-graph`, the audience of the add-on is `mcp-m365-connect`. The
   type of the target stays `m365`. *Amended 2026-12-29 (earlier text: service
   `m365`, account `svc-m365-graph`, an entry in the kit's register with owner
   `papaia-m365`); reason: the add-on brings its names with it, so no entry in the
   kit's register, no release of the kit and no change of the core's snapshot are
   needed.*

   How the names reach the registry: the core records the names of an installed
   add-on in its installation register (`names-installation.json`, mounted
   read-only at `/etc/papaia/names`) and the registry reads it once at start
   (ADR 0003, addendum of 2026-12-24). The loader of the kit accepts an entry only
   in a namespace that fits its owner: `svc-<namespace>-<purpose>` for a service
   account, `mcp-<namespace>` for an audience, never a name or module of the
   platform. The spelling alone does not bind the registry: it relies on the owner
   of the entry. The registry then accepts the service account of an installed add-on
   only for the service that bears the add-on's name (`belongs_to`,
   `service_accounts.py`): `svc-m365-connect-graph` belongs to `m365-connect` and to
   no other service, and no account of another add-on or of the platform can be
   mapped to it. The installation sets `CONNECT_SERVICE_CLIENTS` to contain
   `svc-m365-connect-graph=m365-connect`, and `CONNECT_PERSON_TOKEN_SERVICES`
   contains `m365-connect`, so the service never receives the account of a person
   (the setting ADR 0003 names). The registry needs no new mechanism for this (only
   the name constant and the certificate subject changed); the add-on declares the
   account in its manifest.

   What this needs from the core, as the core stands on 2026-12-29: a release of the
   registry that contains this target has to be part of the core release that installs
   the add-on (the installation register exists from 0.3.0), and the core
   has to let the add-on's service account obtain a token for the audience of this
   registry. Today the core keeps no audience outside its own namespace for the
   service account of an add-on, so the account does not reach this registry until
   the core changes (an exception for this registry, a pairing the operator
   confirms, or an account of the core's own). This repository cannot supply that.

   What the registry checks is who asks (the token of that service account,
   `owning`, `api.py`), whose account it is, that the target is approved,
   that the service is not held and that the quota is not used up. It does not
   know mailboxes, workflows or persons. Which workflow may use which mailbox
   is decided in the add-on by its bindings, so the registry trusts the
   add-on up to the limits of decisions 8 and 9 and nothing beyond them.

8. **Quota, counted in the database, new.** The registry counts signatures
   per account in the database, in the transaction of the hand-over, so the
   count holds across replicas and restarts. It counts signatures, not
   requests: one request is one signature because the policy forbids
   `batch_input`, and a call that reached the key service counts even if it
   failed. The check comes before the key is used, so a refused call signs
   nothing. There are two levels:
   - the rate: beyond it a call is refused with `CONNECT-RATE` and
     `Retry-After` (an existing code, 429);
   - the ceiling, a larger count in a longer window: beyond it the registry
     holds the service **by itself** (`service.held` in the journal, the
     reason names the ceiling), and only a `connect-admin` releases it.
   Security goes before availability here, and the consequence is this: a hold
   of the service `m365-connect` stops signatures for every application of the
   installation. One installation serves one customer, so that is the whole
   Microsoft 365 connection of that customer, and it stays down until a person
   releases it by hand. If personal accounts are later fetched through the
   same service, the same hold stops those too. The add-on can get no new access token, so reading and
   drafting stop when its cached tokens run out, events stop, and delta state
   keeps and catches up after the release. A fault in the add-on that asks in
   a loop causes the outage until a person releases it. The ceiling is
   therefore set well above the rate, refusals by the rate are counted and
   alarmed before it, and the operator guide says who releases. The values
   are variables of the installation; the defaults follow from the add-on's
   real use, which asks once per access token and caches it. The profile
   `kritis` has narrower defaults and a maximum the operator cannot exceed.

   **What the quota is.** It is a means to detect and to stop a service that
   asks too often. It does not limit the damage of one assertion, which buys
   tokens for their whole lifetime (decision 11). It is not containment.

9. **Stopping the service by hand, new.** A held service gets no assertion
   (`use_own` checks the hold first). What is missing is the stop by hand: a
   route `POST /api/v1/services/{service}/hold`, role `connect-admin`, effect
   `write`, which sets the hold with the reason code `operator` and writes the
   journal entry `service.held`. Release stays as it is. The hold lives in
   the database (`service_holds`, `db.py`), so it lasts across a restart and
   every replica refuses. It does not recall an assertion already handed
   over, which stays redeemable, as often as its holder likes, until its
   `exp`, and it is not a revocation at Microsoft (ADR 0001 of
   the add-on). This amends ADR 0003 section 6: a hold is set by the
   brake, by the ceiling and by hand. Who calls the route for the operator's
   lock command, with which identity, is open (Open questions).

10. **Journal and audit per signature, with registry ids only.** Every
    hand-over of the target writes the `account.used` entry of ADR 0003
    section 6 (actor: the service account, `by: owner`). For this target it
    carries three more facts: `jti`, the key label with the key version, and
    the algorithm. The version is chosen by the registry, not by the caller,
    and belongs in the entry. It holds no assertion, no tenant, client or
    mailbox, no workflow and no person, and no free text. The audit row
    `use_own_account` is as before and carries the correlation id. The reason
    is that chained entries are never removed one by one, only in sections
    after their retention (`docs/betrieb/journal-aufbewahrung.md`), so an
    entry cannot be erased on request; what is in it must not identify a
    person. Here that holds by construction: the request has no field that
    could carry one. The ceremony's entries name the operator name given to
    the command as the actor.
    The registry also tests that an assertion appears in no log line, error
    envelope, audit row or metric.

11. **What an assertion is worth to a thief.** It is a bearer token without
    a binding to a key or a sender. Whoever holds it within its two minutes (by the clock of the registry's
    host, plus the platform's tolerance; see the Addendum on the measured
    behaviour),
    for instance from a memory dump, a log or an audit device of the key
    service that writes values unhashed (`log_raw`), redeems it from anywhere,
    for any resource the application may reach, and gets an access token for
    that token's whole lifetime: typically about an hour, up to 24 hours when
    continuous access evaluation is on (Microsoft's documentation; the access
    token of the client-credentials test had `expires_in` 3599 seconds). Entra
    does not take a `jti` only once, so the holder can redeem the same
    assertion as often as it likes until its `exp`, and each redemption yields
    a token of its own. The exposure of one assertion is that, not two
    minutes and not one sign-in. Against it stand
    nothing in the registry; only a conditional-access policy of the customer
    for workload identities with a named location (a licence, planned under
    `kritis`) stops redeeming from elsewhere. The operator guide says: no
    `log_raw` on the audit devices of the key service.

12. **The audit of bindings is not in the registry.** A binding (a mailbox
    for a workflow in a version) is a decision of the add-on. The registry
    cannot audit it: the hand-over request has no field for it, and the
    registry would have to hold workflow and mailbox identifiers to do so.
    The add-on keeps the audit of bindings and of every use of one in its
    own tamper-evident store and delivers it to the platform audit in the
    format `papaia.audit/1`. The two trails meet at two keys: the
    correlation id the add-on sends with `use_own`
    (`X-Papaia-Correlation-Id`, `api.py`; `correlation_id` of the client) and
    the `jti`. A compromised add-on can suppress its own audit, so the trail
    that does not depend on it is the registry's journal. The add-on compares
    them regularly: every `jti` in the journal for its account has a binding
    decision in its audit. For that the owning service may read the `jti`
    and time of the signatures of its own account, and nothing else, through a
    new read operation (`POST /api/v1/use/own/signatures`, effect `read`).

13. **The manager can mint an assertion, for every application.** The
    manager's token may sign (it signs the certificate), and Entra checks an
    assertion against the certificate it has, not against who asked the key
    service. So whoever holds the manager's token or its PKCS#11 PIN can sign
    an assertion of any application whose key it can reach, with a claim set of
    its own choosing, and the registry does not see it. The platform sets no
    short maximum on the lifetime of an assertion (an assertion of 25 hours
    was accepted, Addendum on the measured behaviour) and takes a `jti` more
    than once, so such an assertion can be redeemed again and again for as
    long as its signer chose (25 hours were accepted; Microsoft's
    documentation names no limit); only the removal of the certificate at
    Microsoft ends it. This is true for `RS256` and `PS256` alike: the manager is restricted to `pkcs1v15`
    (`RS256`) only to keep it from forging the PSS form the service signs, and
    that narrows nothing about what Entra accepts. It is not a gap of one
    format. What stands against it: the manager's token is short-lived and
    issued for a ceremony, not kept in the service or on the host; the
    ceremony steps are journalled with the operator's name; and the audit
    device of the key service, which has to be on, records every signature the
    manager makes directly. The journal of the registry does **not** record such
    a direct signature, only the steps of the ceremony. The operator guide says
    both. Removing the gap is open question 4.

14. **Key generations and a lost key.** The label of a key in the key service
    is `m365-<application>` for the first generation and `m365-<application>-g2`
    and so on afterwards. A version of an application has two numbers: `version`
    (the number of the application, never reused) and `key_version` (the number
    inside the key service, which restarts with a new generation). When the key
    service itself says that versions are gone (a new or reset instance, a
    removed key), the step `m365-key lost APPLICATION` marks them `lost`
    (never used, never reused), writes `m365.key.lost` to the journal, and the
    next `create` makes a key under the next generation; the customer uploads
    a new certificate. A step refuses to call a version lost when the key service
    is merely unreachable, or when the active version still exists. A new label
    needs its own lines in the policies of the key service. There is no foreign
    key from `assertion_keys` to the application, so the ceremony can run before
    the application exists in a test installation; the label and the application
    id are validated by pattern.

15. **How the quota is counted, as built.** Every attempt that reaches the key
    service adds a row to `m365_signatures` (service, application, caller, time)
    in a transaction of its own, committed **before** the key service is asked,
    under an advisory lock, with the hold checked again inside. This amends
    decision 8 ("in the transaction of the hand-over"): a count in the
    transaction of the hand-over would be rolled back with a failed call, and
    the failed call is the one that has to count. A call that fails after the
    count (key service down) uses quota, which is what is meant.
    **Working assumption (not yet
    confirmed): a call refused by the rate is not counted.** The rate is checked
    inside the same lock before the row is written; a refused call writes no
    row, so it does not count against the hourly ceiling. Only attempts that
    reach the key service count against the ceiling that holds the service. A
    caller that ignores `Retry-After` and loops gets `CONNECT-RATE` without
    holding the whole connection of the customer; the refusals are visible in
    their own metric (`connect_m365_rate_refusals_total`) and an alert rule. The
    consequence is accepted: the registry no longer counts how often a looping
    caller asked, only how often it was let through; the metric and the
    journal entry of decision 16 show the rest. The rate is per application
    and per calling service account (defaults 30 and 60 in 60 seconds), the
    ceiling per application and per caller in an hour (defaults 600 and 1200);
    `kritis` has 10, 20, 200 and 400 as defaults and maximum. A release deletes
    the counted rows of the service, so the window starts again (journal fact
    `quota_reset`). A call refused before the key service is asked (not the
    owner, held, halted, no active key, invalid recipient key) counts nothing.
    A reading error of the key service is refused without a signature and also
    counts nothing. No signature is made that a hold would discard afterwards,
    as far as that can be avoided: the hold is read again immediately before
    the signature. A hold set during the signature itself is caught after it;
    that assertion is discarded and the journal entry names its `jti`. A hold
    made by the ceiling writes one `service.held` entry, also when calls race.

16. **Refusals of the hand-over are journalled once for each window.** The
    entry `m365.assertion.refused` carries the code, the account, the calling
    service account and, where known, the application, the `jti`, the key label
    and version. It carries no free text and no assertion. A request that names
    an account the registry does not know is not journalled. For an account, a
    caller and a code the entry is written **once in each window of 60 seconds**;
    the refusals left out are counted in the `suppressed` fact of the next entry
    for that account, caller and code, and in between only the metric counts
    them. A foreign service that knows an account id therefore writes one entry
    for each window, not one for each call. A refusal after a signature (a hold
    set while it signed) is always written, because it names a `jti`. The
    windows are kept in the memory of each process, so with several replicas
    each writes at most one entry in a window, and a restart starts them anew.
    The number left out is also written when its window closes without a later
    refusal (checked every 30 seconds) and at an orderly end of the service. Only
    a crash or a kill loses the count of the open windows; the metric keeps it
    until then.

17. **The platform halt.** While the platform halt of the core is on, the
    registry hands out no assertion: the call is refused with `PK-HALT-001`
    (503) and journalled. A missing or unreadable halt folder counts as a halt.
    The state folder (`PAPAIA_HALT_DIR`) is read only on the `m365` path, so a
    standard installation does not need it. A halt does not recall an assertion
    already handed over, which stays redeemable until its `exp`.

18. **Only the active version signs, and the database decides.** The registry
    takes the version to sign with from its own table: the active one, whose
    provider is the provider of the service and whose certificate has not
    expired. A version retired only in the database is never used even though
    the key service would still sign with it. The key is checked before use and
    the answer is kept for five minutes (a failure for ten seconds). A key that
    fails the check is refused; the failure is counted.

19. **Start, renewal and alarm.** The service builds the signing part only when
    an application exists in the database (an installation without the target
    does not read its variables and does not call the provider factory). At
    start it refuses the manager's credentials and exits; a key that fails its
    check does not stop the start, it is refused at every use and checked again
    every five minutes. A provider that cannot hold signing keys (`file`, or
    OpenBao under `kritis`) does not stop the start either: the registry runs,
    logs the reason and refuses every hand-over for `m365` with `CONNECT-KEYS`,
    and the creation of an application is refused with the same code while the
    provider is such a one, so no application can be made that could not be signed
    for. *Amended 2027-01-01 (earlier text: the start exits on the provider
    `file`); reason: the default provider is `file`, an application cannot be
    deleted, and the start would not have come back after the first one. Nothing
    signs with a file key in either version. For OpenBao under `kritis` the
    promise that the profile takes `pkcs11` only holds because nothing is signed
    and nothing can be created, and a change of profile must not take the other
    accounts of the registry down. The state shows in `connect_m365_applications`
    next to `connect_m365_signing_configured 0` (alert
    `ConnectM365SigningNotConfigured`), and its refusals are counted.* An application made at run
    time gets its signing on the first use. The token of the service is renewed
    at the key service (`auth/token/renew-self`, allowed by the service policy,
    at half its lifetime, at most every six hours; a failure is counted and tried
    again after a minute), which needs a periodic token. Metrics:
    `connect_m365_signing_configured`, `_assertions_handed_total`,
    `_refusals_total{code}`, `_key_service_failures_total`,
    `_key_check_failures_total`, `_key_check_ok`, `_token_renew_failures_total`,
    `_token_ttl_seconds`, `_certificate_days_left{application}`. A certificate with
    thirty days left or fewer is logged as a warning every five minutes.
    *Amended 2026-12-29:* the metrics carry neither content nor addresses, only counts
    and registry ids (a test holds this). The registry does not authenticate
    `/metrics` and serves it on the port of the API, which also carries the routes a
    browser uses; keeping `/metrics` inside the internal network is therefore a duty of
    the installation: the proxy must not forward it to the outside. Reason: the
    figures serve the operation and must not become a second place where mailboxes
    or persons can be read.
    `deploy/alerts/m365.rules.yaml` holds example alert rules.

20. **Hold route and caller.** The route is as in decision 9. The method does
    not fix who calls it: the route decides from a list of permitted callers,
    `CONNECT_HOLD_CALLERS` (comma separated). `admin` is a person with the role
    `connect-admin` (the default). `service:<service account>=<service>` lets a
    service account hold **that one service and no other**: a service account
    without an entry holds nothing, and one with an entry cannot hold another
    service, because a hold needs no proof and only a person releases it, so an
    unbound entry would be a means to deny service to every other service. The
    token of a service account named in the list must carry the registry as its
    only audience. An entry with an unknown service account (in neither the
    kit's register nor the installation register of an add-on), an unknown
    service, or a service the account does not belong to (the owner of its
    register entry is another module) stops the start with a message. The journal
    names the service account as the actor. A release stays a person's act with
    the role `connect-admin`.

    *Amended 2026-12-29:* the add-on's own service account,
    `svc-m365-connect-graph`, may hold the service `m365-connect` once the
    installation lists it in `CONNECT_HOLD_CALLERS` (entry
    `service:svc-m365-connect-graph=m365-connect`, next to `admin`; the default stays
    `admin` alone, and without the entry the account holds nothing); only a person with
    `connect-admin` releases it, and there is no new kind of caller. Reason: a hold
    needs no proof and a release does, so the account that notices a misuse may stop
    it at once and cannot undo that. This answers open question 3.

21. **What the handover returns.** `POST /api/v1/use/own` with the token of the
    service account: body `account`, `public_key`, `client_nonce` and nothing
    else (any other field, for instance `aud`, `exp`, `alg`, is refused with
    422). The answer is the sealed handover of ADR 0003. The refusals and their
    status codes are pinned by `test_the_table_of_refusals_codes_and_statuses`:
    401 `CONNECT-UNAUTHENTICATED`, 403 `CONNECT-FORBIDDEN` (a person),
    403 `CONNECT-NOT-ALLOWED` (not the owner, unknown account), 422
    `CONNECT-INVALID`, 429 `CONNECT-RATE` (with `Retry-After`), 429
    `CONNECT-SERVICE-HELD`, 503 `CONNECT-KEYS`, 503 `PK-HALT-001`.

22. **Tenant and client id may be corrected before a key was ever active.** The
    customer learns the client id only after the application exists in their
    tenant, and it is created there with the certificate the ceremony makes, so
    the registry cannot ask for the client id first without a loop. Two ways
    were open: an "incomplete" state without a client id, or a correction of
    both ids. The correction was chosen: it needs no second state, no
    exception in the hand-over (an application is always complete, an unused one
    simply has no active key and signs nothing, `CONNECT-KEYS`, not counted) and
    no new route. `PATCH /api/v1/m365/applications/{id}` takes `client_id` and
    `tenant_id` with the `assertion_format`, for the same role as the creation
    (`connect-admin`; the registry has no other rule for creation). It is allowed
    only while no key version of the application is or was `active`, `previous`,
    `retired` or `lost`; a `successor` is no use. The test is made in the same
    SQL statement as the change. After that the change is refused with
    `CONNECT-STATE`: an assertion may have been signed, and another client id is
    another application with its own key. The certificate does not depend on the
    ids: its subject is the application of the registry (`common_name`), and the
    ceremony test shows the certificate unchanged by a correction. The journal
    entry `m365.application.changed` names the fields (`fields`), not the
    identifiers. The pair stays unique. Migration 0020 gives the service role the
    two columns. The rule is also kept by the database (migration 0021, reversible:
    its header lists the `DROP` statements) and the two sides run one after the
    other: every step that puts a key version into one of those states (activate,
    retire, lost, an adopted active version) first takes the row of its
    application `FOR UPDATE` in a trigger, and the change of the ids is refused by
    a trigger when such a key exists. Whichever comes second waits for the first
    to commit and then sees its result. The hand-over reads the ids after the
    state of the key, so it never sees old ids with an active key.

## Open questions

1. **Does Entra redeem the assertions as built?** Answered for this ADR
   (Addendum on the measured behaviour): PS256 with `x5t#S256` and RS256 with
   `x5t` are accepted and a repeated `jti` is not refused. The refresh grant
   is a question of ADR 0005 and ADR 0010. The test stays as a recurring
   contract test for the client-credentials grant.
2. **Does the key service sign as assumed on the target hardware?** In
   particular PSS with the explicit salt in a hardware module, and RSA keys
   larger than 2048 bits in both providers.
3. **How does a tool of the add-on on the host call the hold route?**
   *Answered 2026-12-29:* with the token of the add-on's own service account,
   `svc-m365-connect-graph`, which decision 20 allows to hold its one service once the
   installation has listed it in `CONNECT_HOLD_CALLERS` (without the entry nobody but a
   person holds); only a
   person releases, and there is no new kind of caller. Reason: a hold needs no
   proof and a release does. Earlier text: the route needs the role `connect-admin`,
   which a person has; a tool on the host has no person's token, and which identity
   it uses was open. The add-on's own ADR on the lock pointed here.
4. **Manager only with a CSR endpoint?** Decision 13 shows that the manager's
   ability to sign is a gap for every application. A way to close it is a
   manager that can only produce a certificate request, with the certificate
   made from an issuer key that is then discarded, so that the manager token
   holds no signing right at all. Whether Entra accepts such a certificate, and
   what the ceremony then looks like on both providers, is for the test against
   a test tenant. Nothing is built for it; the code keeps both answers open.

## Alternatives considered

- **The key in the add-on.** The simplest. A compromise of the add-on would
  then expose a key that signs for a year, from any place. Rejected: with
  assertions the add-on never holds a key; the assertions it obtains are
  bounded by quota and hold, and each is redeemable only until its `exp`.
- **The registry redeems the assertion and hands over the access token.** The
  add-on would never see a key or an assertion. But the registry would need a
  connection to Microsoft, a cache for tokens that live up to 24 hours, and a
  place in every Graph call, and it would sit between the add-on and the
  customer's data. Rejected: it keeps the registry out of that traffic.
- **A client secret, or federated credentials.** A secret is a value that can
  be read and copied. Federated credentials need an issuer that Microsoft's
  side can reach, which an installation inside a customer network does not
  offer. Rejected.
- **A route of its own for assertions** instead of `use/own`. The ownership
  rules of ADR 0003 section 5 are the same, and a second route would repeat
  them. Rejected; the cost is that the answer to `use_own_account` depends on
  the target.
- **The key per account (the first draft).** A change of `resources` or of
  the format would be a new account, a new key and a new upload of the
  certificate by the customer. Rejected for the key per application.
- **Key creation and removal in the running service.** It would give the
  service the rights that must stay off its token, so the key could be made
  exportable by the service itself. Rejected for the ceremony.
- **The quota per process.** Cheap, but it multiplies by replicas and resets
  at a restart, and the ceiling would depend on it. Rejected for the database.
- **A new journal kind for signatures** instead of extra facts of
  `account.used`. A consumer that lists the uses of an account would have to
  read both. Rejected.
- **`resources` outside the registry, in the add-on only.** Possible, but
  then the customer's release of mailboxes is not part of what the account
  hands over, and each add-on instance would have to be configured apart.
  Kept in the registry, changeable without a new key.

## Consequences

- **What has to be built:** the `m365` protocol; tables for the application,
  its key versions (label, version, state, certificate and thumbprint; no key
  material) and the signature counters, with a migration; `AssertionKeys`
  for OpenBao and PKCS#11, with the policies above; the ceremony command; the
  assertion and the certificate; the quota and the automatic hold; the
  operations of decisions 3, 9 and 12 in the catalog entry (which the tests
  compare with the routes), that is: creating and listing applications, the
  two `PATCH` operations, the changed creation of an `m365` account (an
  application reference and `resources` instead of a secret, which today is
  required), and the four enums; the German operator pages next
  to `konten-fuer-dienste.md`, including who releases a held service; a
  recurring contract test of the client-credentials grant against a test tenant
  (Open question 1).
- **Before this ADR is accepted:** the answer to Open question 2 and the
  recurring contract test for the client-credentials grant. The refresh grant
  belongs to ADR 0005 and ADR 0010 and does not hold this ADR back.
- **Outside this repository:** a core release that ships this version of the
  registry, and the change in the core that lets the add-on's service account obtain
  a token for the audience of the registry (decision 7). The operator variables
  (`CONNECT_SERVICE_CLIENTS`, `CONNECT_PERSON_TOKEN_SERVICES`, `CONNECT_HOLD_CALLERS`)
  belong to the installation guide of the add-on. The add-on has its own ADR 0001.
- **A compromised add-on** can obtain assertions for its application, up to
  the ceiling, and each buys tokens for their lifetime. What it can reach with
  them is limited by the customer's side of Microsoft, not by the registry.
  The hold ends further signatures; assertions already handed over stay
  redeemable until their `exp`, and tokens already redeemed live on.
- A lost key in the provider means a new version and a new upload of the
  certificate by the customer; the registry keeps no copy to restore.
- A key service that is down stops every sign-in of the add-on; its
  availability becomes the availability of Microsoft 365 for the platform.
- **Tests the change has to bring:** with the service's token, export,
  backup and `config` of the key are refused, and with the manager's token
  `exportable=true` is refused, and the key shows `exportable=false` and
  `allow_plaintext_backup=false`; the content of both policies is checked
  (empty `denied_parameters`, no glob, `batch_input` refused); for PKCS#11 the
  four attributes; the key is never returned or logged; a request naming
  another audience is refused; the claims, the closed list of formats and the
  explicit PSS parameters; the quota counts signatures across two registry
  processes and a restart; the ceiling holds the service; the hold by hand and
  across a restart; the journal entry holds only the facts above and an
  assertion is in no log, envelope, audit row or metric; `file` is refused;
  `kritis` takes `pkcs11` only; an unreachable key service fails closed; a
  change of `resources` keeps the key.

## Addendum: version 1 of `resources`

Decision 3 said the registry stores `resources` and hands it over without
interpreting it. That changes for the file areas: the registry now
reads the text, so that the hand-over holds exactly what the customer
released and the add-on can refuse everything else. Status of this ADR
unchanged.

- **Format.** A JSON object `{"version": 1, "mailboxes": [...], "areas": [...]}`.
  An area is `site`, `drive`, optional `folder` and `effects` (`read`,
  `write`; no implication between them). Identifiers are those of Microsoft
  Graph v1.0 and immutable ones, not paths or display names: the site id
  `{hostname},{site collection GUID},{site GUID}` (resource `site`, property
  `id`), the `id` of a `drive` (`b!...`) and the `id` of a `driveItem`.
  The host is exact (`<tenant>.sharepoint.com`, no `-my` and no `-admin`
  host) and must fit the `cloud` of the application of the account: only
  `worldwide` is known, so only `sharepoint.com`; a further cloud is one row of a
  table in the code (`sharepoint.us`, `sharepoint-mil.us`, `sharepoint.cn`). No
  non-ASCII character is folded or stripped, it is refused. No
  wildcard, so a later step can derive the egress hosts from the
  site ids. A mailbox is a lower-case SMTP address or the object id of the
  user. Unknown keys, duplicates, wildcards, malformed or overlong values and
  more than 100 mailboxes or 50 areas are `CONNECT-INVALID`; the 15 KiB bound of
  the text stays.
- **Canonical form.** Sorted lists, lower case where Microsoft does not
  distinguish, compact JSON, sorted keys, ASCII. The registry stores this text
  and hands it over unchanged, so "exactly the released resources" is a string
  comparison. Canonicalising twice changes nothing and never adds an entry or
  an effect.
- **The older text is read, not migrated.** A migration in SQL could not
  validate or normalise the text and cannot be undone; reading both forms
  keeps the stored text as written, lets a deployment be rolled back, and
  changes nothing for existing accounts. The older text (no `version`) is
  mapped to version 1 with its valid mailboxes and no areas, so it can only
  release less than before, never more; what cannot be read releases nothing.
  The bounds of version 1 hold when reading as well: an older text with more than
  100 distinct mailboxes cannot be read, so its hand-over is refused and nothing
  is cut. The host command `m365-resources` finds such accounts and lifts the
  older texts that version 1 names without loss. Writes accept version 1 only.
- **Journal and audit** keep no identifiers: `account.added` and
  `account.changed` carry the counts of mailboxes and areas.
- **What stays with the add-on:** the refusal of a site, library or folder that
  is not listed, including the check that an item lies below a released
  `folder` (the registry knows ids, not the tree).
- **Several entries add up.** The effects of the entries that apply to an item
  are united; `write` does not imply `read`, so a write-only entry releases no
  reading. An entry for a folder that adds no effect to the entry of its
  library is refused when it is written (it has no effect, and is most likely a
  slip). Two entries with the same site, library and folder are a duplicate.
- **An account whose text cannot be read is refused, not emptied.** The
  hand-over answers 409 `CONNECT-STATE` (kit class `conflict`, not retryable):
  the state of the account conflicts with the use, while `CONNECT-INVALID`
  would blame the caller's input and `CONNECT-KEYS` is a failure of the
  service that is retried. Nothing is signed and no quota is used. A counter
  without label and an alert rule make such accounts visible; the log warns
  once an hour for each account. The operator mends it by changing `resources`.

## Addendum (2026-12-30 and 2026-12-31): measured behaviour of the identity platform

Until now this ADR rested on Microsoft's documentation for what the identity
platform does with an assertion. The behaviour below was measured against a
test tenant, for the client-credentials grant at the v2.0 token endpoint, with
an application that has a certificate credential. On 2026-12-30 hand-built
assertions with the seven claims `aud`, `iss`, `sub`, `jti`, `iat`, `nbf` and
`exp`, with `exp - iat` of 120 seconds and `aud` the v2.0 token endpoint of the
tenant, were redeemed, varied as the table says. On 2026-12-31 assertions made
by `build_assertion` itself were redeemed, two in succession for each format,
each with its own `jti`; for that test the key was held in a file in place of
the key service, so the signing paths of OpenBao and PKCS#11 against the
platform are not shown by it (Open question 2). Status of this ADR unchanged.

| Probe | Result |
|---|---|
| PS256 with `x5t#S256` (SHA-256 thumbprint) | accepted, HTTP 200 |
| RS256 with `x5t` (SHA-1 thumbprint) | accepted |
| RS256 with `x5t#S256`; PS256 with `x5t`; PS384 with `x5t#S256` | accepted |
| No thumbprint header | refused, HTTP 401 `invalid_client`, AADSTS5002723 |
| The same assertion presented twice | accepted both times |
| A new assertion that reuses an earlier `jti` | accepted |
| Lifetime of 10 minutes; of 25 hours | accepted |
| Expired assertion (`exp` about 11 minutes in the past) | refused, HTTP 401 `invalid_client`, AADSTS700024 |
| `aud` = the v1 token endpoint; the v2.0 issuer URL; the token endpoint under the `common` path (instead of the v2.0 token endpoint of the tenant) | accepted |
| Access token of the grant | `expires_in` 3599 seconds, about 2.2 kB |

What follows, and what stays as decided:

- **Both formats work.** The default (PS256, `x5t#S256`, salt equal to the hash
  length) and the fallback (RS256, `x5t`) are redeemed. The closed list of
  decision 5 stays at these two. Other combinations are accepted too
  (`PS256` with `x5t`, `RS256` with `x5t#S256`, `PS384`), but nothing needs
  them, so none is added. A thumbprint header is required; `header_of` always
  sets one.
- **No one-time use of `jti`.** For this grant the platform does not refuse a
  repeated `jti`, neither on the same assertion nor on a new one. What stands
  against the replay of a captured assertion is that it stays secret (the
  sealed hand-over, TLS to the platform, no assertion in a log, no `log_raw`),
  that it expires, and, where the customer has the licence, a conditional-access
  policy with a named location; not the server. How long it can be replayed is
  its lifetime of 120 seconds by the clock of the registry's host, plus the
  error of that clock, plus whatever tolerance the platform allows after `exp`,
  which was not measured (an assertion about 11 minutes past `exp` was
  refused); whether the platform checks `nbf` was not measured either. The
  registry compares its time only with the system clock of its own host
  (`CLOCK_WINDOW_S` in `assertion.py` checks the clock it is given against
  `time.time()`), so a synchronised host clock is part of the bound, and the
  operator guide says so. Decision 5 already said the registry does not rely on
  a `jti` check; that is now the measured state. The quota counts signatures,
  so redeeming one assertion several times is not counted (decision 11).
  Neither the journal nor the add-on's audit (decision 12) sees a second
  redemption of the same assertion: a `jti` stands for one signature, not for
  one sign-in. Only the sign-in logs of the customer's tenant show redemptions.
- **No short maximum lifetime at the platform.** Assertions of 10 minutes and of
  25 hours were accepted. The 120 seconds are the service's own choice and stay
  enforced by the service (`LIFETIME_S`, `claims_of`); an assertion with a longer
  life would be redeemed. The expiry itself is enforced: an expired assertion is
  refused with AADSTS700024. The same holds for an assertion that the manager
  signs directly (decision 13).
- **The check of `aud` is lax.** Three other values were accepted. The strict
  `aud` that decision 5 writes (the v2.0 token endpoint of the approved target,
  never from a request) is the service's own discipline, not something the
  platform would catch.
- **Access token.** The token of the client-credentials grant lived 3599
  seconds, which fits "about an hour" in decision 11. Tokens with a longer life
  under continuous access evaluation were not measured.
- **Certificate.** The certificate of the test was self-signed but not made by
  the ceremony of decision 4 (built with the provider signing). That a
  self-signed certificate is accepted is shown; that the certificate of the
  ceremony is accepted is not.

Not measured, and open:

- the refresh-token grant with an assertion (Open question 1 of ADR 0005 and
  of ADR 0010);
- the lifetime of a refresh token and whether its window slides;
- the error numbers for a locked or disabled account and for a revocation;
- the signing paths of OpenBao and PKCS#11 against the platform, in particular
  PSS with salt equal to the hash length (Open question 2);
- Open questions 3 and 4.
