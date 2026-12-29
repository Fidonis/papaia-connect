# 0007: Lifecycle, revocation and exit of person accounts

Status: proposed
Date: 2026-12-24

## Context

A person connection (ADR 0005, ADR 0006) lives for months and ends in many ways:
the token is rotated, falls idle, is refused by Microsoft, is withdrawn by the
person, by an administrator of the customer or by the operator of the platform,
or the person leaves the organisation. For each way this ADR says what the
registry does, what it cannot do, and what it can show afterwards.

What the documentation says (references at the end):

- A refresh token lives 90 days for a member user and a confidential client; it
  "replaces itself with a fresh token upon every use"; the old one is **not**
  revoked when a new one is issued. Whether the 90 days slide is inferred, not
  stated.
- Microsoft may revoke a token at any time; the client must "handle such
  revocations gracefully" by sending the person to an interactive sign-in. The
  token endpoint answers `invalid_grant`, `interaction_required` or
  `consent_required` in such cases; the page lists the first for a bad code or
  verifier and does not list every cause.
- For a confidential client's token, a password change by the person, a
  self-service reset and an administrator's reset in the Entra admin center leave
  the token alive; an administrator resetting through the Microsoft 365 admin
  center revokes it; "user revokes their refresh tokens" and "admin revokes all
  refresh tokens for a user" revoke it.
- `revokeSignInSessions` invalidates all refresh tokens of a user for all
  applications and the session cookies; "a small delay of a few minutes" is
  possible. It needs `User.RevokeSessions.All`. Microsoft's emergency procedure
  for a leaver is: disable the account, revoke the sessions; after that the person
  can get no new token, and access ends when the access tokens expire.
- Continuous access evaluation lets Exchange, SharePoint and Teams reject an
  access token near real time (up to about 15 minutes) after the account is
  disabled or deleted, a password is changed or reset, an administrator revokes
  all refresh tokens, or a high risk is detected. Such tokens may live up to 28
  hours; without it they live about an hour.
- No endpoint for revoking **one** refresh token by the client was found in the
  pages read. This is a gap in the reading, not proof of none.

What exists in the registry: `remove-person` (an operator command, owner login,
dry run without `--confirm`, one transaction with a journal entry and an audit
row; `removal.py`, `docs/betrieb/ausgeschiedene-personen.md`), the hold of a
service (`service_holds`), the person's own list of uses (`/api/v1/me/uses`), the
exit export (`schemas/connect-export-1.json`, without credentials), the journal
retention of 180 days by default (`docs/betrieb/journal-aufbewahrung.md`).

## Decision

### States and the grant row

1. A grant has one of the states `pending-confirm`, `active`, `reconnect`,
   `revoked`, `locked`. It has a `generation` (a counter that starts at 1 and
   rises with every stored token), a `lease_id` and `lease_until` (empty when
   nobody is exchanging), `connected_at`, `last_ok_at` and the mode. The refresh
   token is in the envelope while the state is `active` or `pending-confirm`;
   **in every other state no envelope exists**: reaching `reconnect`, `revoked`
   or `locked` deletes it in the same transaction.

### Rotation with a lease and a generation

2. **Single flight.** An exchange for one grant takes the lease first: one
   statement that sets `lease_id` and `lease_until` (thirty seconds) where the
   state is `active` and no unexpired lease exists, and returns the generation
   and the envelope. A caller that finds a lease waits for it up to a few seconds
   and then answers the code `CONNECT-RATE` with `Retry-After` (an existing code);
   the registry does not start a second exchange. The exchange itself runs
   outside the transaction (no database lock across a call to Microsoft) with the
   lease held.
3. **The write is guarded.** The new token is stored by one statement that
   requires the state `active`, the same `lease_id` and the same `generation`,
   and then sets the generation to the next number and clears the lease. A write
   that changes no row is discarded: the grant was locked, revoked, removed or
   taken over in between, and the new token is dropped, not stored. This is the
   rule that matters: **a late write must not bring a deleted token back.**
   `remove-person`, `lock` and a revocation delete or change the row, so they
   defeat a write that is still in flight. The old token and the tombstone state
   stay as the database says.
4. **Why a plain lock is not needed and not enough.** Two exchanges that run
   at once both succeed at Microsoft, because the old token stays valid; the
   cost of a race is a second live chain, not a lost one. The lease prevents the
   fork, and the generation prevents resurrection. If the registry crashes between
   the exchange and the write, the new token is lost and the old one is used at
   the next call, which works as long as Microsoft keeps it valid; if Microsoft
   ever revokes the old token on use (the documentation allows it), the next call
   gets `invalid_grant` and the grant goes to `reconnect` (decision 6). Tested in
   a test tenant (open question 1).
5. **A response without a new token** keeps the old one and the generation.

### Failures and inactivity

6. **Which failures end a grant.** Only an explicit refusal by Microsoft:
   `invalid_grant`, and `interaction_required` or `consent_required` which show
   that the grant needs the person. The grant goes to `reconnect`, the envelope
   is deleted, the journal gets `m365.grant.reconnect` with the error class (not
   the description), and the caller gets a refusal that the Me area turns into
   "connect again" (a new code or the existing `CONNECT-CONSENT-MISSING` on its
   own path; which is open, open question 2). **Every other failure is
   transient** (network, 5xx, `temporarily_unavailable`, timeouts, a failing key
   service) and changes nothing: bounded repeats with jitter, then a refusal with
   `Retry-After`. A transient error never deletes a token.
7. **Inactivity.** The registry records `last_ok_at`. It proposes a connection
   idle for more than 90 days as ended: such a token is expected to be dead, the
   state goes to `reconnect` when the first call fails and, at the latest, the
   next call is not tried at Microsoft. A warning to the person is shown in the
   Me area from 14 days before the expected end. There is **no keep-alive job**:
   the registry does not use a person's token to keep it alive without the person
   (a sign-in of the person that nobody asked for, and a use without presence;
   ADR 0005 decision 5). Whether an installation may want one is open
   (open question 3).
8. **A maximum age of a connection** (a variable of the installation; default
   off in `standard`, 90 days under a data profile (ADR 0009), 30 days under
   `kritis`, the pattern of ADR 0002 for mandates): after it the person has to
   connect again even if the token is alive. *Decided 2026-12-29, not built yet:
   default off in `standard`, 90 days under a data profile, 30 days under `kritis`
   (ADR 0010). Reason: the pattern of ADR 0002.*

### Ways to end a connection

9. **By the person.** `DELETE /api/v1/me/m365/connections/{account}` with the
   person's own token. One transaction: the envelope and the grant row go (the
   state is journalled as `revoked` without a row left that holds `oid`), the
   journal entry `m365.grant.revoked` is written with `by: person`. Effective
   at once in the registry. **The registry cannot revoke at Microsoft:** it holds
   no directory permission and asks for none (`User.RevokeSessions.All` and the
   permission to delete consent grants are not requested, ADR 0006 decision 6), and
   no endpoint for one token was found. The Me area tells the person that the
   registry's copy is gone and, for the person's own sake, where to withdraw the
   application's access at Microsoft (a statement to be checked against Microsoft's
   current pages before it is shown, open question 4). The deleted token, if it was
   copied before, would live on; that is why the token never leaves the registry
   (ADR 0005).
10. **By an administrator of the customer, inside papaia.** `DELETE
    /api/v1/m365/connections/{account}` (role `connect-admin`, effect `write`,
    journalled with `by: admin`) removes one person's connection as above, and
    `GET` of the same family lists connections without any token and without
    `oid`: account, person subject, application, state, mode, scope classes,
    times.
11. **By the customer's administrator, at Microsoft.** Revoking sessions of the
    person, disabling the account, removing the consent for the application or
    removing the person's assignment ends the token or its use. The registry
    learns of it at the next exchange as a refusal (decision 6), not before; an
    access token already handed out lives on until it expires or is rejected by
    continuous access evaluation, which applies only if the client declared `cp1`
    (ADR 0005 decision 9; then a token may live up to 28 hours and events act
    within about 15 minutes; without `cp1`, about one hour). An administrator
    resetting a password in the Microsoft 365 admin center also revokes the
    tokens of a confidential client; other resets do not. `revokeSignInSessions`
    needs `User.RevokeSessions.All` and does not act for external users. The
    operator guide says this in these words and gives the leaver steps from
    Microsoft's procedure.
12. **By the operator of the platform: `lock` for person accounts.** The
    operator command `m365-persons lock` (a host command like `remove-person`,
    owner login, `--operator NAME --reason TEXT`, dry run without `--confirm`)
    does four things in one transaction: it holds the service `m365-connect` (so no
    exchange starts), deletes every envelope of a person application, sets the
    grants to `locked`, and writes one journal entry with the counts. It needs no
    person's token and no route, which also answers for this part the question of
    ADR 0004 (open question 3) of which identity the lock uses: the operator name
    given to a command on the host. The hold route and the caller that may use it
    stay as ADR 0004 decision 20 has them (a person with `connect-admin`, and the
    add-on's own service account where the installation lists it). After `lock` every
    person has to connect again, and **no connection of any kind starts until the
    operator releases it**: `lock` sets a persistent flag, the start route and the
    callback refuse while it is set (also mode B and a person's own start), and only
    `m365-persons resume` (same form as `lock`, journalled) clears it. The release of
    the service hold does not clear it. A milder step, only the hold, is the existing one and keeps
    the tokens.
13. **The race with the lease.** `lock` and the other deletions change the row;
    the guarded write of decision 3 then fails and drops the new token. A grant in
    `locked` is left only by a new connection **after** the operator has resumed
    connections, never by the release of the hold and never by an automatic
    connection while the flag is set.
14. **What none of these can do:** recall an access token that was handed out, or
    delete a copy of a refresh token somebody else made. The first is bounded by
    the lifetime of access tokens (about an hour without `cp1`) and, with `cp1`, by
    continuous access evaluation; the second
    does not exist in the chosen design.

### Exit of a person

15. **Trigger and order.** The person leaves the organisation: the identity
    provider deactivates the person (as `ausgeschiedene-personen.md` says
    already), the customer's administrator disables the account at Microsoft and
    revokes the sessions (the emergency procedure; recorded in the customer's own
    runbook, not performed by papaia), and the operator runs `remove-person`.
16. **`remove-person` takes the connection with the account.** The person
    account is an account of `person:<subject>`; deleting it deletes the envelope,
    the grant row (with `tid` and `oid`), any pending record and the mandates
    (foreign keys with cascade, a migration that makes this a test). The journal
    entry `person-removed` gets two facts: the count of connections and their
    account ids. Nothing identifies the Microsoft account.
17. **Periods.** The data is deleted when the command runs, so the period is the
    time between deactivation at the identity provider and the run. The
    registry proposes that an installation fixes it (the customer's decision, as
    controller) and recommends days, not weeks; a refresh token of a person who
    has left is useless once Microsoft has revoked the sessions and dangerous
    before. What stays: journal entries by their retention (180 days by default,
    the copy on write-once storage by its own), the audit rows at the audit
    service by its own, backups until their destruction. The grant data is in
    backups; the operator guide says that the retention of backups is not longer
    than the longest period of what they hold. *Decided 2026-12-29: the operator guide
    recommends keeping database backups at most 90 days, the longest life of a refresh
    token in them; the retention stays the operator's decision as controller (ADR 0010).
    Reason: the registry cannot revoke a sealed token in a backup.*
18. **Proof.** The dry run lists the connections that go. After the run:
    `verify-journal` reports `journal ok`, `person-removed` shows the counts, the
    registry refuses any use for the person (`CONNECT-FORBIDDEN`, the existing
    rule), and the Me area shows nothing. The proof that Microsoft has revoked is
    the customer's (its sign-in logs), not the registry's; the guide says so.
19. **The add-on.** Data the add-on holds about a person (the identifier of the
    caller in audit rows and, once built, any per-person state) leaves with its
    own periods. How the add-on learns of an exit is open (open question 5): the
    registry journal is not a feed.

### Information and export

20. **Information (Art. 15).** `GET /api/v1/me/m365/connections` returns for each
    connection of the person: application, state, mode, scope classes, time of
    connection and of last success, whether `oid` is fixed, and nothing secret;
    `GET /api/v1/me/uses` already lists uses. The Microsoft account's display
    name is not stored after confirmation.
21. **Export (Art. 20).** The exit export (`connect-export-1`) gets the same
    metadata for person connections, without tokens and without `oid`, as an
    additive field; whether that is a new schema version or an additive change of
    `connect-export-1` is for the maintainers of the schema (open question 6). A
    connection cannot be exported in a form another installation could use: the
    token is not portable, the person connects again.
22. **Erasure (Art. 17).** The person deletes a connection as in decision 9; the
    journal keeps pseudonymous entries for their retention, as for every account
    (`journal-aufbewahrung.md`). The entries of this ADR hold no `oid`, `tid`, name
    or address.

## Alternatives considered

- **A lock that only suspends.** Easier to undo, and the tokens remain in the
  database of a platform that is locked because something was wrong. Kept as the
  existing hold; `lock` for persons deletes, as the stronger step.
- **Deleting tokens on the first error.** Simpler; one network blip would
  disconnect people. Rejected for the list of decision 6.
- **A keep-alive job.** Fewer reconnects after holidays, but the registry would
  sign in as a person nobody asked for. Not by default.
- **Calling `revokeSignInSessions` from the registry on withdrawal or exit.** It
  needs a directory permission with wide reach, it signs the person out of every
  application, and it would be a powerful key to hold. Rejected; it is the
  administrator's step.
- **Lock on every exchange (a database lock across the call).** Holds a
  transaction open across the network. Rejected for lease and generation.

## Security considerations

- **Compromised add-on.** Cannot extend the life of a connection; cannot hold a
  refresh token; can only ask for access tokens inside the limits of ADR 0005.
- **Compromised workflow.** No path to the lifecycle: the routes of this ADR take
  the person's own token or an administrator's role.
- **Insider with operator rights.** `lock` and `remove-person` need the owner
  login and name the operator and reason in the journal; the same exposure as
  `remove-person` today. An insider who reads envelopes needs the key provider.
- **Stolen backup.** Holds envelopes and grant rows; without the provider no
  token. The rows with `oid` are personal data (decision 17).
- **Race.** Decisions 2 to 4 and 13. The tests below make the late write, the
  crash after the exchange and the lock in between explicit.
- **Phishing.** An administrator tricked into consent is outside the registry; a
  person tricked into a flow is covered by ADR 0006.

## Consequences

- To build: the grant table's lease and generation, the guarded write, the error
  classification, the routes for the person and the administrator, the host
  command for `lock`, the extension of `remove-person` and its dry run, the
  migration for the cascade, the export field, the metrics (exchanges, refusals by
  class, reconnects, expiry warnings, locks), the German operator pages (leaver
  steps with the Microsoft emergency procedure, who revokes what).
- Tests: two parallel exchanges produce one exchange; a late write after a lock,
  a revocation and a removal changes nothing; a crash between exchange and write
  loses only the new token; a transient error deletes nothing; `invalid_grant`
  deletes the envelope; `lock` leaves no envelope and holds the service; the
  exit removes the grant, writes the counts and leaves no `oid` in the journal;
  the person's listing holds no secret.

## Open questions

1. **Does Microsoft really leave the old refresh token valid after a refresh,**
   in practice and for this kind of client? The documentation says so; the
   behaviour of a federated or conditional-access user is not shown. A test in a
   test tenant, kept as a recurring contract test. If it revokes, the crash case
   of decision 4 costs a reconnect.
2. **Which code does the registry answer when a grant needs the person?**
   A new code needs the kit's list of error codes (`check-error-codes`); the
   existing `CONNECT-CONSENT-MISSING` is a different reason. To be decided with
   the maintainers of the kit's list.
3. **Is a keep-alive wanted by some installations,** and under which profile is it
   forbidden?
4. **What may the Me area tell a person about withdrawing access at Microsoft?**
   To be taken from Microsoft's current pages for the person's own view, which the
   pages read do not cover.
5. **How does the add-on learn of an exit or a lock?** A notification from the
   registry through the add-on API, a check at each exchange (it already gets a
   refusal), or the operator's step.
6. **New export schema version or an additive field?**
7. **Does disabling the account alone (without revoking sessions) stop a
   confidential client's refresh token?** The emergency procedure says to do both;
   the revocation table does not list disabling.
8. **What period between deactivation and `remove-person` does a customer set,**
   and who watches it?

## References

- Refresh tokens and revocation: https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens
- Refresh grant and errors: https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow
- `revokeSignInSessions`: https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions
- Revoke user access in an emergency:
  https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access
- Continuous access evaluation:
  https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation
  and https://learn.microsoft.com/en-us/entra/identity-platform/app-resilience-continuous-access-evaluation
- ADR 0002, ADR 0003, ADR 0004 (decisions 8, 9 and 10; open question 3), ADR 0005,
  ADR 0006, ADR 0008, ADR 0009; `docs/betrieb/ausgeschiedene-personen.md`.
