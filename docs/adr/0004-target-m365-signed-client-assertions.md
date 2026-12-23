# 0004: Target `m365`: signed client assertions for Microsoft 365

Status: proposed
Date: 2026-12-23

## Context

A module of the platform, the Microsoft 365 add-on (module `papaia-m365`),
is to work in a customer's Microsoft 365 for the whole company: read mail of mailboxes the
customer released and prepare drafts. It is no person's work and no person
has to be present. It signs in to Microsoft Entra ID as an application of
its own, one per customer, with a certificate instead of a secret. At the
token endpoint the application proves itself with a short-lived signed token,
a client assertion (RFC 7523). Whoever holds the private key of the
certificate can sign in as the application, at any time and from anywhere.
Whoever holds only an assertion can do it until it expires.

The registry is the one place for saved credentials of the platform, and it
never sees the content a service works on (ADR 0003). The add-on may hold the
assertion for a moment, the key it must never hold. This ADR says how the
registry takes that role. **Nothing below exists yet unless it says it does.**
What the code has today:

- Credentials are stored as encrypted values and handed to a service sealed
  for one call (`hand-over/v3`, `sealing.py`). The values are a
  `dict[str, str]` of at most 8 fields of 4 KiB (`api.py`), the sealed claims
  live 60 seconds (`LIFETIME_S`). The fields an account may carry are a
  closed list (`SECRET_FIELDS`, `registry.py`).
- The three key providers (`CONNECT_KEY_PROVIDER` = `file`, `openbao`,
  `pkcs11`; `keys_from_env`, `main.py`) do two jobs. They wrap the data keys
  of the accounts with an AES key (`KeyProvider`: `active`, `wrap`, `unwrap`
  in `crypto.py`; `OpenBaoTransit`, `Pkcs11Keys` in `hsm.py`), and they
  compute the HMAC-SHA384 marks of the journal (`Signer`; `OpenBaoSigner`,
  `Pkcs11Signer`). None of them creates an RSA key, signs with RSA, builds a
  certificate request or exports a certificate.
- `PROTOCOLS` (`model.py`) has no entry for Microsoft 365.
- A service account owns accounts and fetches them with `POST /api/v1/use/own`
  (ADR 0003). That path has no brake per person (`use_own`, `registry.py`).
  The only limit on it is the rate per service, a token bucket per process
  (`USE_RATE`, `Bucket`, `api.py`).
- A service is held only by the brake against mass retrieval of persons
  (`_brake`, the one caller of `put_hold`, `registry.py`). An administrator
  can list held services and release one (`release_service`, `api.py`); no
  route holds one. A held service gets nothing (`use_own`).
- The one service account that owns accounts today is `svc-rag-ingest`, the
  client of the document ingester, which the installation maps to its service
  (`CONNECT_SERVICE_CLIENTS`). The kit's register of names lists it with owner
  `papaia-rag`, the module name of the core profile of the ingester, which has
  no repository (`contract/names.md`, `papaia_kit/names/_data.py`,
  `_SERVICE_ACCOUNTS`, kit 0.5.0). The register lists no account for
  Microsoft 365.

Because the registry does not check on whose behalf the add-on asks (there
is no person and no mandate, ADR 0003 section 6), the limit has to come from
elsewhere: from what one call can do, from how long it lasts, from how many
there may be, and from a stop that works at once.

## Decision

1. **Target protocol `m365`.** `m365` joins `PROTOCOLS`. The target names the
   token endpoint of the cloud the customer uses (host, port 443). TLS is
   always on for it, in every profile. `max_class` is set by the
   administrator like for any target; Microsoft 365 holds content, so the
   operator guide recommends the highest class. Nothing in the request names
   a host: the audience of an assertion comes from the approved target
   (decision 4).

2. **One service-owned account per customer application.** The account is
   owned by the service account of the add-on (decision 6). Besides its
   credential fields it stores, encrypted like every value, `tenant_id`,
   `client_id`, `cloud` and `resources` (a JSON text naming the mailboxes the
   customer released; a field holds at most 4 KiB, so a long list does not
   fit and needs a limit or a second field). For this protocol the closed
   list of fields is these four, plus the choice of assertion format
   (decision 4), which stays in the registry and is not handed over. No
   `client_secret` and no `private_key` are accepted: the account holds no
   secret that could be read.

3. **The key: RSA, generated in the key provider, never exportable.** This is
   new. A second interface next to `KeyProvider` (called `AssertionKeys`
   here) offers `create(label)`, `public(label)`, `sign(label, algorithm,
   message)` and `retire(label)`. It is implemented for OpenBao (Transit key
   with `exportable=false`) and for PKCS#11 (key pair generated in the token,
   not extractable, sign-only). The registry builds the token and has the
   provider sign it; the private key is never in the memory of the registry,
   never in a file, never in the database, and no route returns it.
   - A key pair belongs to one account and has a generation number; its label
     is `m365-<account id>-<n>` (an id is 32 hex characters, `uuid4().hex` in
     `registry.py`, so the label fits the rule of `hsm.py`: 64 characters).
     The size is at least 3072 bits; the exact size is fixed in the test
     named below.
   - **Provider `file` is refused** for this target (`CONNECT-KEYS`): a key in
     a file can be read, so it cannot be non-exportable. In the profile
     `kritis` only `pkcs11` is allowed, and the key is generated in the token
     (a ceremony like `create_keys` in `hsm.py`, logged in the journal), as
     `file` is refused there already (`keys_from_env`).
   - The registry builds the certificate request or a self-signed certificate
     itself and has the provider sign it, so it does not depend on a request
     endpoint of the provider. It returns the public certificate to a
     `connect-admin`; the administrator of the customer uploads it to the
     application. The certificate is valid for 12 months. The provider has to
     sign with RSASSA-PSS and with RSASSA-PKCS1-v1_5.
   - **Rotation with two keys at once.** A new generation is created while
     the old one still signs (`next`); once the customer has added its
     certificate to the application, an administrator activates it (`active`)
     and later retires the old one (`retired`, key deleted in the provider).
     Each step is a journal entry with account id, key label and the SHA-256
     thumbprint of the certificate, which is public. Only the active key
     signs.
   - The private key leaves neither by backup of the database nor by the exit
     export. A restore needs the same provider with its keys; otherwise a new
     generation is created and the customer uploads its certificate again.

4. **The assertion.** It is built per call and never stored.
   - Claims: `iss` and `sub` are the `client_id` of the account, `aud` is
     `https://<host of the target>/<tenant_id>/oauth2/v2.0/token`, `jti` is
     128 random bits, `nbf` is now, `exp` is two minutes later. No other claim.
     The three claims `aud`, `iss` and `sub` come from the account and the
     target, never from the request, whose body holds only `account`,
     `public_key` and `client_nonce` (`use_own`, `api.py`; `_json` refuses any
     other field).
   - **The format is configurable per account from a closed list**: `PS256`
     with `x5t#S256` (the default), `PS256` with `x5t`, and `RS256` with `x5t`
     as the fallback. The thumbprint header names the certificate of the
     active key. No other algorithm and no other header field can be set; `none`
     and `HS*` do not exist for this target.
   - Microsoft's documentation names `PS256` and `x5t#S256` for a client
     assertion; that is why it is the default. The documentation does not say
     that the other two combinations are refused, and it announces no end for
     them. Which of the three the token endpoint accepts is shown by a test
     against a test tenant, which stays as a recurring contract test, so a
     tightening by Microsoft shows at once. If the test tenant refuses the
     default, this ADR is amended to the fallback before it is accepted.

5. **Hand-over.** The operation `use_own_account` (`POST /api/v1/use/own`)
   serves the target; its route, body and answer do not change. The client of
   this package works unchanged: it opens the sealed values by name and does
   not check the protocol (`client.py`, `secret`, `AccountInfo.of`). The
   catalog entry changes only where the protocols are an enum (three schemas
   of `deploy/catalog/exposes.yaml`, which gain `m365`) and by the operation
   of decision 8. The sealed
   `values` hold `client_assertion` and the stored `client_id`, `tenant_id`,
   `cloud` and `resources`. The assertion is signed after every check of ADR
   0003 section 5 and decisions 7 and 8 passed, immediately before sealing.
   An assertion fits a field with room to spare. It is valid for two minutes
   and the sealed claims for one, so the add-on redeems it at once and
   keeps the access token it gets only in memory (ADR 0001 of
   the add-on). The operation is marked `retry: safe` in the catalog;
   here each retry signs again and uses quota.

6. **The team account is owned by the service.** The account is
   `svc-m365-graph`, the service is `m365`. Three settings make it work, and
   only the first needs another repository: the kit's register lists
   `svc-m365-graph` with owner `papaia-m365`, as it does `svc-rag-ingest` with
   owner `papaia-rag`; the installation sets `CONNECT_SERVICE_CLIENTS` to
   contain `svc-m365-graph=m365`; and `CONNECT_PERSON_TOKEN_SERVICES` contains
   `m365`, so the service never receives the account of a person (the setting
   ADR 0003 names). `belongs_to` compares the owner of the register entry with
   `papaia-<service>` (`service_accounts.py`), so the owner has to be
   `papaia-m365`, not the name of the add-on. The registry needs no change for
   the name, only a release that vendors a kit with the new entry. The add-on
   declares the account in its manifest, so the entry also has to allow it to
   do so; the entries of service accounts in the register carry no declaring
   module today (`papaia_kit/names/_data.py`, where they are built without
   `modules`; the field exists in `_model.py`). That is a change of the kit.

   What the registry checks is who asks (the token of that service account,
   `owning`, `api.py`), whose account it is, that the target is approved,
   that the service is not held and that the quota is not used up. It does not
   know mailboxes, workflows or persons. Which workflow may use which mailbox
   is decided in the add-on by its bindings, so the registry trusts the add-on
   up to the limits of decisions 7 and 8 and nothing beyond them.

7. **Quota per account, new.** The registry limits signatures per account
   with a token bucket (`Bucket`, `api.py`), counted per process like the
   brake. The check comes before the key is used, so a refused call signs
   nothing. There are two levels:
   - the rate: beyond it a call is refused with `CONNECT-RATE` and
     `Retry-After` (an existing code, 429, `README.md`, section on errors);
   - the ceiling, a larger count in a longer window: beyond it the service is
     held, with the journal entry `service.held` and a reason that names the
     ceiling, exactly as the brake does, until a `connect-admin` releases it.
   The values are variables of the installation. The defaults follow from
   the add-on's real use, which asks once per access token and caches it, so a
   healthy add-on asks rarely. The profile `kritis` has narrower defaults and
   a maximum the operator cannot exceed. With several replicas of the
   registry (`README.md` mentions them for the journal export) every one
   counts for itself, so rate and ceiling are each multiplied by the number
   of replicas. The hold is not: it sits in the database (`service_holds`,
   `db.py`), so once one replica sets it, every replica refuses.
   Signatures, refusals by quota and holds are counted as metrics by account id.

8. **Stopping the service, new.** A held service gets no assertion (`use_own`
   checks the hold first). What is missing is the stop by hand: a route
   `POST /api/v1/services/{service}/hold`, role `connect-admin`, effect
   `write`, which sets the hold with the reason `operator` and writes the
   journal entry `service.held`. Release stays as it is. The operator tool
   of the add-on calls it as part of its lock. The hold lasts across a restart
   (`service_holds`, `db.py`) and stops signatures at the next call; it does
   not recall an assertion already handed over, which lives two minutes. It
   is also not a revocation at Microsoft: see ADR 0001 of the add-on.

9. **Journal and audit per signature, with registry ids only.** Every
   hand-over of the target writes the `account.used` entry of ADR 0003
   section 6 (actor: the service account, `by: owner`). For this target it
   carries three more facts: `jti`, the key label and the algorithm. It
   holds no assertion, no tenant, client or mailbox, no workflow and no
   person, and no free text. The audit row `use_own_account` is as before
   and carries the correlation id. The reason is that chained entries are
   never removed one by one, only in sections after their retention
   (`docs/betrieb/journal-aufbewahrung.md`), so an entry cannot be erased on
   request; what is in it must not identify a person. Here this holds by
   construction: the request has no field that could carry one. Key ceremonies
   (create, activate, retire) are journal entries too, named by account id,
   key label and thumbprint; the administrator's subject is the actor, as for
   every other administrative action.

10. **The audit of bindings is not in the registry.** A binding (a mailbox
    for a workflow in a version) is a decision of the add-on. The registry
    cannot audit it: the hand-over request has no field for it, and the
    registry would have to hold workflow and mailbox identifiers to do so.
    The add-on keeps the audit of bindings and of every use of one in its
    own tamper-evident store and delivers it to the platform audit in the
    format `papaia.audit/1`. The two trails meet at two keys: the
    correlation id the add-on sends with `use_own`
    (`X-Papaia-Correlation-Id`, `api.py`; `correlation_id` of the client) and
    the `jti` of the assertion, which the add-on records with the token
    request. Retention of the registry's
    journal and of that audit differ and are set separately.

## Alternatives considered

- **The key in the add-on.** The simplest. A compromise of the add-on would
  then expose a key that signs for a year, from any place. Rejected: with
  assertions the exposure is two minutes per assertion and bounded by quota.
- **The registry redeems the assertion and hands over the access token.** The
  add-on would never see a key or an assertion. But the registry would need a
  connection to Microsoft, a token cache for tokens that live up to 24
  hours, and a place in every Graph call. That breaks the premise of ADR
  0003: the registry does not see what a service works on and has no
  outbound traffic of this kind. Rejected.
- **A client secret, or federated credentials.** A secret is a value that can
  be read and copied, and it is what the non-exportable key avoids. Federated
  credentials need an issuer that Microsoft's side can reach, which an
  installation inside a customer network does not offer. Rejected.
- **A route of its own for assertions** instead of `use/own`. It would leave
  `use/own` untouched. But the ownership rules of ADR 0003 section 5 are the
  same, and a second route would repeat them and the catalog entry. Rejected;
  the cost is that the answer to `use_own_account` depends on the target.
- **The quota in the database,** so that replicas share it. Stronger, and a
  write per signature. Not now: the ceiling holds the service in any case.
  To be revisited if the registry is run in several replicas in practice.
- **A new journal kind for signatures** instead of extra facts of
  `account.used`. It would separate the two, but a consumer that lists the
  uses of an account would have to read both. Rejected.

## Consequences

- **What has to be built:** the `m365` protocol and a migration for the keys
  of an account (label, generation, state, certificate thumbprint; no key
  material); `AssertionKeys` for OpenBao and for PKCS#11; the assertion; the
  certificate or request; the quota and the manual hold with their metrics,
  journal entries and operations in the catalog entry
  (`deploy/catalog/exposes.yaml`, which the tests compare with the routes);
  the German operator pages next to `konten-fuer-dienste.md`.
- **Before this ADR is accepted** two things are shown by a test, not
  assumed: that the key service and the token sign with the algorithms of
  decision 3 and keep the key non-exportable (a test that no operation
  returns the key), and which of the three formats of decision 4 the token
  endpoint of a test tenant accepts. If PSS fails in a provider, the format
  `RS256` is the fallback for that installation, and the ADR is amended.
- **Outside this repository:** the register entry and the declaring module in
  the kit, and with them a release of the kit, one of the registry that
  vendors it (`kit.lock`), and the settings in the installation. The add-on
  has its own ADR 0001.
- **A compromised add-on** can obtain assertions for every account of its
  service account, up to rate and ceiling, each for two minutes. What it can
  reach with them is limited by the customer's side of Microsoft, not by the
  registry. The stop of decision 8 ends further signatures at once; what is
  already redeemed lives on at Microsoft until it expires.
- A lost key in the provider means a new generation and a new upload of the
  certificate by the customer; the registry keeps no copy to restore.
- `resources` is limited by the 4 KiB of a field; a larger list needs the
  field to be split.
- The registry now needs the key provider for every call of this target, not
  only at the start and for credential changes; its availability becomes the
  availability of Microsoft 365 for the platform. A refusal of the provider
  answers `CONNECT-KEYS` (503), which the add-on treats as a pause.
- Tests the change has to bring: the key is never returned or logged; a request
  naming another audience is refused; the claims of an assertion; the closed
  list of formats; the quota and the ceiling; the hold by hand and across a
  restart; the journal entry holds nothing but the facts above; `file` is
  refused; `kritis` takes `pkcs11` only.
