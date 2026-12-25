# 0010: The person account at the target m365: who redeems the refresh token

Status: proposed (builds on ADR 0004 to 0009; takes decision 1 of ADR 0005 up again and compares it with the variant the add-on side was designed for)
Date: 2026-12-25

## Context

ADR 0005 to 0009 describe the person account in parts: custody of the refresh
token and the variants (0005), the sign-in flow (0006), lifecycle, revocation and
exit (0007), the ways a person is connected (0008) and the data profiles (0009).
They recommend that **Connect holds the refresh token and redeems it itself**
(variant B of ADR 0005). Connect and the add-on are built on a different premise
in places, and the code of Connect has a seam that serves both:

- **The premise to be examined (variant a below).** Connect keeps the refresh
  token of a person. The add-on redeems it at the token endpoint with a client
  assertion that Connect signs, and the rotated refresh token goes back to
  Connect.
- **What exists.** The registry holds the refresh token in the envelope of the
  account, rotates it under a lease and a generation, ends it on `lock`, exit and
  revocation, and redeems it through an interface (`Redeemer`) with one working
  implementation, in which Connect talks to the token endpoint itself. Nothing in
  the code hands a refresh token, an assertion of the person application or an
  access token of a person account to a caller. The form of the hand-over is
  open; this ADR is the place to close it.

This ADR does not repeat what ADR 0005 to 0009 decide where the decision is not
in question. Its job is to settle, with reasons, **why a refresh token may or may
not pass through the add-on**, to state the rules every variant shares, and to
leave the choice to people with the consequences set side by side.

### What Microsoft documents (checked 2026-12-25)

Every statement about Microsoft's behaviour here comes from a page of Microsoft
Learn with the date of its last update; what could not be shown is marked
**open**.

| Statement | Source | Page updated |
|---|---|---|
| A refresh token is bound to the combination of user and client, not to a resource or a tenant; a client can use it for any combination of resource and tenant where it has permission. | [R] | 2026-12-10 |
| Lifetime is not configurable: **90 days** for member users and Entra B2B guests with a confidential client; 24 hours for email one-time passcode users. | [R] | 2026-12-10 |
| "Refresh tokens replace themselves with a fresh token upon every use." Whether the 90 days **slide** with each use is not stated. **Open** (read as sliding, to be shown by test). | [R] | 2026-12-10 |
| **The old refresh token is not revoked when used.** The client must discard it. A copy made before a rotation keeps working until it expires or is revoked. | [R], [A] | 2026-12-10, 2026-12-05 |
| Confidential client tokens stay alive on password expiry, a password change by the user, self-service reset and an administrator's reset in two of the three admin tools; they are revoked when the user or an administrator revokes the refresh tokens, and on a reset through the Microsoft 365 admin centre. | [R] | 2026-12-10 |
| Refresh tokens of guests are not revoked in the resource tenant; they must be revoked in the home tenant. | [R] | 2026-12-10 |
| A client assertion signed with a certificate can be used "anywhere a client secret would be used"; header `alg` PS256, `typ` JWT, `x5t#S256`; claims `aud`, `iss`, `sub`, `jti`, `nbf`, `exp`. | [C] | 2026-12-05 |
| The refresh request in the protocol reference shows the secret only. That an assertion is accepted in the **refresh grant** is therefore derived from [C], not shown. **Open**: one contract test against a customer's tenant. | [A], [C] | 2026-12-05 |
| `client_secret` and certificate credentials are for confidential clients; PKCE is recommended for all application types; `redirect_uri` must match a registered one exactly; `state` should be verified. | [A] | 2026-12-05 |
| The id token returned by the refresh grant is **unsigned** and must not be relied on for authorization. | [A] | 2026-12-05 |
| A refresh for a scope subset still works for everything the client was consented to; the scopes of one request must come from one resource. That a token carries **all** consented permissions of the resource is read from the library documentation of ADR 0005 and **open** for the tenant. | [A] | 2026-12-05 |
| `revokeSignInSessions` invalidates all refresh tokens issued to applications and session cookies; there may be "a small delay of a few minutes"; it does not revoke sign-in sessions of external users; least privileged permission `User.RevokeSessions.All`. | [V] | 2025-07-23 |
| Continuous access evaluation reacts to disabling or deleting the account, a password change or reset, enabling MFA, an administrator's revocation of all refresh tokens and high user risk, "near real time" with latency "up to 15 minutes"; token lifetime rises to up to 28 hours for clients that take part; guest accounts are **not** supported. | [E] | 2026-09-22 |

[R] https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens
[A] https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow
[C] https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials
[V] https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions
[E] https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation

What this means for the question: the refresh token is a bearer secret that is
valid for 90 days, buys access to every resource the person consented to, is not
bound to the holder, and **a copy cannot be recalled by whoever deletes it**:
only Microsoft can end it (revocation of sessions), and for guests only the home
tenant can.

## The question and three variants

**Who may hold the refresh token in clear text, and for how long?**

- **a. As given: Connect holds, the add-on redeems.** Connect stores the sealed
  refresh token. For one exchange it hands the token and an assertion signed with
  the key of the person application to the add-on. The add-on calls the token
  endpoint and returns the rotated refresh token to Connect, which writes it back
  under a lease and a generation. The access token stays with the add-on.
- **b. Connect redeems, the add-on gets short-lived access tokens.** The refresh
  token and the assertion never leave Connect. The add-on asks for an access token
  for one person and one purpose and gets one, sealed to its key for that call. (This
  is variant B of ADR 0005.)
- **c. The add-on never holds the refresh token in clear text.** The refresh token
  is handed over only sealed, bound to one request. Whoever opens it and calls
  the token endpoint is the add-on, because the endpoint takes the token itself;
  there is no way to redeem a sealed token without opening it.

### Threats against the variants

| Threat | a: add-on redeems | b: Connect redeems | c: sealed, bound to a request |
|---|---|---|---|
| **Theft in the add-on** (code, host, dependency, workflow) | The thief gets, for every person the add-on can name, a refresh token and an assertion of the person application together: a way to act as the person from anywhere, for up to 90 days, for every consented resource, and to keep the chain alive by rotating it. | The thief gets access tokens with all consented permissions, about one hour each, for as long as the gate hands them out. No credential outlives the hold. | As a for the time the token is open in memory; the binding to a request does not hold at Microsoft, which does not bind the token to a holder. A request that is bound for Connect's accounting is not bound for the token endpoint. |
| **Reuse of a refresh token** | Possible for 90 days: Microsoft does not revoke the old token on rotation, so every copy made before is valid until expiry or revocation. A copy taken in the add-on is invisible to Connect. | A copy exists only in Connect's process while an exchange runs. | As a, shorter window but the same property. |
| **Race on rotation** | Two parties write one chain: the add-on exchanges, Connect must accept the write-back. A late write-back after `lock` or exit can bring a deleted token back unless a generation check stops it; a lost write-back means the next exchange uses a token that is still valid, because the old one stays valid. A write-back cannot be checked for identity: the id token of the refresh grant is unsigned. | One place, one lease, one generation: the guard of ADR 0007. | As a (same write-back), plus the sealing step in the path. |
| **Logs and diagnostics** | The token and the assertion pass through the add-on's HTTP stack, proxies, error pages and traces: more places to exclude. | Only Connect's process; the token is never logged, an error carries a short code. | As a. |
| **Memory dump** | A dump of the add-on holds refresh tokens of everybody being served at that time. | A dump of Connect holds them as well, but Connect is the one process that holds the key and the database anyway. | As a. |
| **Egress** | The add-on needs a route to `login.microsoftonline.com`; Connect still needs the same route for the **first** redemption (the browser returns to Connect), so the route to Microsoft is not saved. | One host from Connect. | As a. |
| **Availability** | The add-on needs Connect and Microsoft at every exchange. | Connect needs Microsoft on the person path; the add-on needs Connect. | As a. |

Effects on the operations of the platform:

| | a | b | c |
|---|---|---|---|
| `lock` (ADR 0007, decision 12) | Deletes the copy in Connect. **Cannot** reach a token the add-on holds in memory, in a cache or in a crash dump; an exchange in flight writes back late and is refused by the generation, but the token it used stays valid at Microsoft. | Deletes every token; only access tokens already handed out live on, for up to an hour. | As a. |
| Exit of a person (ADR 0007, decision 15) | Account and grant are deleted in Connect; the add-on is not told and may hold a copy. Real stop: the customer's administrator revokes the sessions at Microsoft. | Account and grant are deleted; nothing outside is left but access tokens in flight. The administrator's revocation is still the real stop of a copy made earlier. | As a. |
| Revocation by the person or an administrator | Same as exit. | Immediate in Connect. | As a. |
| `revokeSignInSessions` | The only way to end a stolen chain; a delay of a few minutes. | Same, needed less often. | As a. |

**Why a is hard to justify, honestly stated.** The reasons given for a (the add-on
is the component that talks to Microsoft in the team path; Connect stays without an
outbound connection) do not hold for the person path: Connect must redeem the
authorization code and check the id token in every variant, so it needs the route
anyway. The price of a is a refresh token, which lives 90 days and is not bound
to the holder, in a process that also executes workflows and handles the content
of mails and files, with a write-back that cannot be checked and a `lock` that
cannot reach the copy. The gain is that Connect's process holds no outbound
connection at all for rotation, which is small once the callback needs one. If
people still choose a, ADR 0005 names what a needs (a separate application kind,
lease reference, generation check on write-back, exclusion of the token and the
assertion from memory dumps, logs and diagnostics, and the revocation of sessions
named in the operator guide as the only real stop).

**Why c does not change this.** Microsoft documents no binding of a refresh
token to a key or a request, and the token endpoint needs the token in clear
text. Sealing protects the token on the way and in storage, not from the
process that opens it. c is a refinement of a, not a third way; it is worth
having only as the form of the hand-over if a is chosen.

### Recommendation

**Variant b.** Connect keeps the refresh token and redeems it; the add-on gets
access tokens only. This keeps what is built (the exchange, the lease, the
generation, `lock`, exit), keeps every refresh token and the key of the person
application in one process, and makes the stop effective in Connect (only an
access token in flight lives on). It does not make a compromised add-on
harmless: a token carries all permissions the person consented to for the
application. ADR 0005 decision 10 names the ways to narrow that (one application
per class of rights, or a go-between on a positive list of paths). The
decision is for a person (see the end).

If people choose a, **the rest of this ADR holds unchanged**: the rules below do
not depend on who redeems.

## Decision

The decisions 1 to 11 hold in every variant. They restate and fix what ADR
0005 to 0009 propose, so that the answer to the open question is the only choice left.

1. **A confidential client with a certificate, one application per kind.** A
   person application (`kind: person`) has delegated permissions only, its own key
   pair and certificate from the ceremony of ADR 0004, and an assertion that is
   **never** the assertion of a team application. Connect signs it (PS256,
   `x5t#S256`, short `exp`, a `jti` for each assertion, written to the journal).
   The key stays in the key service or the HSM. A team assertion cannot be used
   to redeem a person's refresh token and the other way round.
2. **The flow.** Authorization code with **PKCE (S256)**, `state` and `nonce`, a
   single tenant in the path (never `common`), `response_mode=query`, and the
   **exact** `redirect_uri` registered by the customer. `state` and the ticket of the
   start are random, used once, stored as hashes only and bound to the person's
   platform session (ADR 0006, the two-leg start). The code is redeemed once;
   the browser always returns to the interface with a fixed result word.
3. **`tid` and `oid` against the person.** The id token is validated (signature
   against the tenant's keys, issuer with the tenant, audience, nonce, times). The
   `oid` and `tid` are bound to the person in the grant row. They are compared with
   what the platform's identity provider says about the person where it says
   anything; where it says nothing, the person confirms the account shown before it
   becomes active. A second Microsoft account for the same person and an account that
   belongs to another person are refused. Guests are refused unless allowed.
4. **Guard against the race on rotation.** One exchange at a time for a connection
   (a lease with a time limit), a new token stored only while the lease and the
   generation read are still valid, a connection ended meanwhile is never brought
   back. A transient failure changes nothing; only an explicit refusal by
   Microsoft ends the connection.
5. **Inactivity and refusal.** A connection unused for the period set (default 90
   days, shorter under a data profile) and any `invalid_grant`,
   `interaction_required` or `consent_required` set the state to "connect again", the
   token is deleted in the same step, and every use answers that the person has to
   connect again. A connection nobody confirmed ends after a few days with its token.
6. **`lock`.** The operator's `lock` deletes every refresh token of every person,
   ends open processes, holds the service and sets a flag that only an explicit
   `resume` clears; the release of the service hold does not clear it. In variant
   a it cannot reach a token the add-on holds (see above).
7. **Exit and revocation.** The exit of a person deletes the account, the grant
   and open processes; the person and an administrator can end a connection at any
   time. The registry does not call Microsoft for this. The customer's
   administrator revokes the person's sessions (`revokeSignInSessions`, delay of
   minutes, not for guests) and disables the account; this is a step in the
   customer's own procedure, which the operator guide states.
8. **Two ways of connecting, as far as Connect is concerned.** In **mode A** the
   person connects themselves in the browser. In **mode B** (optional) the expected
   Microsoft account is known in advance, from a link the identity provider holds, and
   the person's agreement is given in the customer's own procedure; Connect checks the
   `oid` against that link and refuses a different one. Mode B needs the link;
   the link is not wired today, so every connection is confirmed by the person (mode
   A). What triggers B and how the person is told is not Connect's business
   (ADR 0008).
9. **Journal and audit: pseudonymous identifiers only.** Entries carry registry
   ids (account, application), the person's subject as it is in the token, the kind
   of event and counts. They never carry a mail address, `tid`, `oid`, a token, a
   code, a state, a display name, or a free text of the operator beyond the reason
   they gave. Every assertion signed for a person is journalled with its `jti`.
10. **Data protection.** The person can see which connections exist, their state,
    classes and times, and end them. The register holds `tid` and `oid` of a person
    only in the grant row; they go with the grant and appear in no export, journal,
    log or metric. The exit export lists connections without a token, tenant or
    account; a connection cannot be moved, the person connects again. Backups that
    contain sealed refresh tokens are personal data and keep a token valid
    until it expires (up to 90 days) or is revoked at Microsoft: the retention of
    backups must not exceed that period, and the key is not kept with them.
11. **What none of this can do.** Recall an access token that was handed out, or a
    copy of a refresh token someone else made. Both are bounded by Microsoft
    only: by the lifetime of the access token (about an hour, up to 28 hours with
    continuous access evaluation, which does not cover guests) and by the revocation
    of the person's sessions.

## Alternatives considered

- **Variants a and c** above, with the reasons.
- **One application for team and person.** Rejected: an assertion that works for
  both would let whoever holds a team assertion redeem a refresh token it holds.
- **The redirect to the add-on.** The add-on would then see the code, the verifier
  and the first refresh token; it does not save the route to Microsoft.
- **No refresh token (sign in again for every use).** Needs the person present
  for every access; defeats the purpose.

## Consequences

- With variant b nothing has to be built for the add-on's token source except
  the call for an access token; the registry's interface for redemption stays as
  it is. With variant a, the registry needs a hand-over of the refresh token and
  the assertion, a route that takes the rotated token back with lease and
  generation, and the add-on needs the token endpoint on its list of hosts and
  must keep both secrets out of memory dumps, logs and diagnostics.
- Either way: the operator guide states the retention of backups, the role of
  `revokeSignInSessions` and what `lock` cannot do.
- The assertion and the refresh grant must be confirmed once against a tenant
  (open question 1).

## Open questions

1. **Is an assertion accepted in the refresh grant** of a person application? Derived
   from [C]; the protocol page shows the secret only. A contract test against a
   tenant.
2. **Do the 90 days slide with each use?** Not stated in [R]. A test, or a longer
   observation; the warning time before the end of a connection depends on it.
3. **Does a refresh for one class return a token with all consented permissions** of the
   resource? Read from library documentation; confirm in a tenant, because the
   answer decides how much a single class narrows anything.
4. **Which sign-in errors end a connection** and which are transient, at a real
   tenant (revoked session, disabled account, withdrawn consent)?
5. **Does the customer's tenant need the administrator's consent** for the classes,
   and is the consent dialog of the application suppressed when "assignment
   required" is set?
6. **How large is a refresh token?** Not documented; the field is bounded by a limit
   that fails closed.

## Questions for the decision maker

1. **Variant a, b or c** (recommended: b). If a: accept in writing that a stolen
   chain lives up to 90 days and that `lock` and exit do not reach a copy in the
   add-on; name who watches the add-on's logs and dumps for the two secrets.
2. **How narrow must a compromised add-on's access be:** accept all consented
   permissions for about an hour per token, or pay for one application per class
   of rights or a go-between (ADR 0005, decision 10)?
3. **May Connect talk to Microsoft** itself (the registry's outbound connection to
   one host, with ADR 0004 amended for the person application), or must a sibling
   process hold the route (ADR 0005, decision 7)?
4. **`cp1` (up to 28 hours of access-token life):** off by default; on only if the
   add-on handles claims challenges end to end. Guests are not covered either way.
5. **Guests:** refused by default; allowing them leaves deletion in the registry
   as the only stop the customer controls.
6. **Mode B:** is the link between the identity provider and the Microsoft account
   to be built, and who owns it?
7. **Retention of database backups:** not longer than 90 days, or key and backup
   kept apart with a written statement?
