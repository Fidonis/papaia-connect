# 0010: The person account at the target m365: who redeems the refresh token

Status: proposed (builds on ADR 0004 to 0009; reopens decision 1 of ADR 0005 and corrects its comparison of variants; touches the decisions listed below)
Date: 2026-12-25

## Context

ADR 0005 to 0009 describe the person account in parts: custody of the refresh
token and the variants (0005), the sign-in flow (0006), lifecycle, revocation and
exit (0007), the ways a person is connected (0008) and the data profiles (0009).
ADR 0005 recommends that **Connect holds the refresh token and redeems it itself**
(its variant B). Connect and the add-on are, in places, built on another premise:

- **The premise to be examined (variant A).** Connect keeps the refresh token of a
  person. The add-on redeems it at the token endpoint with a client assertion that
  Connect signs, and the rotated refresh token goes back to Connect.
- **What exists in Connect.** The refresh token sits sealed in the envelope of the
  account; it is rotated under a lease and a generation, ended on `lock`, exit and
  revocation, and redeemed through an interface (`Redeemer`) whose one working
  implementation lets Connect talk to the token endpoint itself. No route hands a
  refresh token, an assertion of the person application or an access token of a
  person account to a caller. The form of the hand-over is open; this ADR is the
  place to close it.

### What this ADR touches in ADR 0005 to 0009

- **0005 decision 1 (who redeems): reopened.** The recommendation stays with B, with
  a weaker reason than 0005 gives (see "Correction").
- **0005, the table of variants and the section "Why A does not hold": corrected.**
  0005 is not edited; this ADR names the correction. Variant letters here are those
  of 0005 (A add-on redeems, B Connect redeems, C B sealed to the caller, D a sibling
  process redeems); the variant "the add-on gets the refresh token only sealed and
  bound to a request" is called **A-sealed**, because it is A with a different
  hand-over, not C.
- **0005 decisions 2 and 3 (application kind, account and grant): restated** without
  change, with the rules 1 and 3 below added to them (the key `(tid, oid)`, `tid`
  equal to the tenant of the application, the setting "Allow public client flows" off,
  the lifetime of an assertion as a number).
- **0005 decision 7 (egress of Connect): left open** as question 3, with its
  consequence for what is built.
- **0005 decisions 9 and 10 (`cp1`, how much a compromised add-on may get): left
  open** as questions 4 and 2, with the price of `cp1` stated.
- **0005 decisions for people 4 (connected again after a lock?) and 7 (maximum
  age): carried over** as questions 6 and 7.
- **0006 (flow), 0007 numbers 7, 12, 15, 17 (inactivity, `lock`, exit, backups),
  0008 (modes), 0009 (profiles): restated in the rules** where they are built; the
  **maximum age** of 0007 number 8 and the **retention of backups** (0007 number 17,
  0009) are **not decided here**; they are questions.

### What Microsoft documents (checked 2026-12-25)

Every statement about Microsoft's behaviour comes from a page of Microsoft Learn with
the date of its last update. Statements marked [M] were measured, not read. What could
not be shown is marked **open**.

| Statement | Source | Page updated |
|---|---|---|
| A refresh token is bound to the combination of user and client, not to a resource or a tenant. | [R] | 2026-12-10 |
| Lifetime is not configurable: 90 days for member users and Entra B2B guests with a confidential client; 24 hours for email one-time passcode users. | [R] | 2026-12-10 |
| "Refresh tokens replace themselves with a fresh token upon every use." Whether the 90 days **slide** is not stated. **Open.** | [R] | 2026-12-10 |
| **The old refresh token is not revoked when used**; the client must discard it. A copy made before a rotation keeps working until it expires or is revoked. | [R], [A] | 2026-12-10, 2026-12-05 |
| A confidential client proves itself at the token endpoint: `client_secret` "required for web apps", or an assertion in its place. Without that the refresh token alone is not redeemable. | [A] | 2026-12-05 |
| An assertion signed with a certificate can be used "anywhere a client secret would be used"; `alg` PS256, `typ` JWT, `x5t#S256`; claims `aud`, `iss` and `sub` (both the **client id**), `jti`, `nbf`, `exp`, `iat`. | [C] | 2026-12-05 |
| The page advises an `exp` of 5 to 10 minutes after `nbf` at most; "Microsoft Entra ID doesn't place restrictions on the `exp` time currently." Measured 2026-12-30 for the client-credentials grant: assertions of 10 minutes and of 25 hours were accepted; an expired one was refused. | [C], [M] | 2026-12-05 |
| Whether Microsoft accepts a `jti` only once is not documented. **Measured 2026-12-30 for the client-credentials grant: it does not enforce it** (the same assertion twice, and a new assertion with an earlier `jti`, were accepted). For the refresh grant **open.** | [C], [M] | 2026-12-05 |
| The refresh request of the protocol page shows the secret only. That an assertion is accepted in the **refresh grant** is derived from [C], not shown. **Open**: one contract test against a customer's tenant. | [A], [C] | 2026-12-05 |
| Whether a refresh token can be redeemed **without** client authentication when the registration allows public client flows is **not documented. Open.** | [A] | 2026-12-05 |
| Confidential client tokens stay alive on password expiry, change by the user, self-service reset and an administrator's reset in two of three admin tools; they are revoked when the user or an administrator revokes the refresh tokens and on a reset through the Microsoft 365 admin centre. | [R] | 2026-12-10 |
| Refresh tokens of guests are not revoked in the resource tenant, only in the home tenant. | [R] | 2026-12-10 |
| PKCE is recommended for all application types; `redirect_uri` must match a registered one exactly; `state` should be verified. | [A] | 2026-12-05 |
| The id token returned by the refresh grant is unsigned and not to be relied on for authorization. | [A] | 2026-12-05 |
| A refresh works for everything the client was consented to; the scopes of one request come from one resource. That the token carries **all** consented permissions of the resource is read from library documentation and **open** for the tenant. | [A] | 2026-12-05 |
| `revokeSignInSessions` invalidates all refresh tokens issued to applications and session cookies; "a small delay of a few minutes"; it does not revoke sessions of external users; least privileged permission `User.RevokeSessions.All`. | [V] | 2025-07-23 |
| Access token lifetime: a random value of 60 to 90 minutes, 75 on average, for **registered APIs**; the page says it does not apply to Microsoft-owned APIs, so the value for Microsoft Graph is **open** (the page on continuous access evaluation says "by default, one hour"). | [T], [E] | 2026-12-17, 2026-09-22 |
| Continuous access evaluation: events are account disabled or deleted, password change or reset, MFA enabled, an administrator's revocation of all refresh tokens, high user risk; "near real time" with latency "up to 15 minutes"; long-lived tokens of 20 to 28 hours for clients that take part; **guest accounts are not supported**. | [E], [T] | 2026-09-22, 2026-12-17 |

[R] https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens
[A] https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow
[C] https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials
[V] https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions
[M] measured at a test tenant, ADR 0004, Addendum on the measured behaviour
[E] https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation
[T] https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens

**Precondition of every variant.** That Microsoft accepts the assertion in the
refresh grant (the first **open** line above) is needed for **A and for B alike**:
both redeem with the assertion of the person application. If the answer is no, B
needs a client secret for the person application, held in Connect, which is a kind
of credential ADR 0004 does not build on; A would have to hand that secret to the
add-on, which is a strong reason against A. The test comes before the choice.

## Correction to ADR 0005

ADR 0005 says, in the first reason against A and in its table, that a refresh token
in the add-on is "a way to act as the person from anywhere, for 90 days" and that
the registry's deletion "does not touch it". **That overstates it.** With a
confidential client every redemption needs the client's authentication ([A]), and the
assertion that provides it is signed only by Connect. `lock`, the hold of the service
and the exit of a person stop Connect from signing, and so reach a stolen refresh
token indirectly: it is unusable for as long as Connect signs nothing, but it is not
dead, because Microsoft does not revoke it before it expires (point 1 below). "A thief
who holds only a refresh token cannot use it" holds only while "Allow public client
flows" is off, and whether Microsoft redeems a refresh token without client
authentication in that case is open (open question 3).

**What A actually adds to the risk**, compared with B:

1. **Sleeping credentials.** Stolen refresh tokens stay valid up to 90 days, because
   Microsoft does not revoke the old token on rotation ([R]). They come alive again
   whenever the thief later obtains any assertion of the person application, for
   example by a second compromise.
2. **An assertion is bound to the client, not to a person.** `iss` and `sub` are the
   client id ([C]). An assertion issued to redeem the token of person X redeems the
   stolen token of person Y as well, for as long as its `exp` runs.
3. **Microsoft sets no limit on `exp`** ([C]); assertions of up to 25 hours were
   accepted (measured 2026-12-30, ADR 0004 Addendum, [M]). Only Connect keeps
   assertions short. A `jti` is not accepted only once there (measured, same
   place, [M]; the refresh grant is open), so an assertion must be treated as
   reusable until `exp`.
4. **A write-back that cannot be verified.** The id token of the refresh grant is
   unsigned ([A]), so Connect cannot tell that a written-back token belongs to the same
   person. A late write-back after `lock` or exit must be stopped by the generation.
5. **More places that hold the secrets:** the add-on's HTTP stack, logs, error pages,
   diagnostics and memory dumps now see a refresh token **and** an assertion.

**What A does not add:** an attacker needs Connect's cooperation in both variants. In
B the attacker gets access tokens for as long as Connect hands them out; in A the
attacker gets assertions for as long as Connect signs them. The window in which a
compromised add-on can act is the same in both: until the hold, `lock` or the cleaning
of the add-on, plus the life of what was handed out (an access token of about an hour
in B, an assertion of a few minutes in A, and the 90-day refresh token only usable with
a new assertion).

So the distance between A and B is **smaller than ADR 0005 states**. It consists of
the five points above, none of them categorical. The recommendation for B stays, but it
rests on operations more than on a gap in kind: one place for rotation, lease and
generation, no write-back, no second holder of a 90-day secret, and fewer places to keep
clean. If people weigh these lightly, and Connect must stay without a route to
Microsoft, A is a defensible choice when the conditions of the section "If A is
chosen" hold.

## The variants

- **A. Connect holds, the add-on redeems.** For one exchange Connect hands the
  sealed refresh token and an assertion of the person application to the add-on. The
  add-on calls the token endpoint and returns the rotated refresh token, which Connect
  writes back under a lease and a generation. The access token stays with the add-on.
- **A-sealed.** As A; the refresh token is handed over sealed and bound to one request.
  Whoever calls the token endpoint must open it, so the add-on holds it in clear text
  for the moment of the call; Microsoft documents no binding of a refresh token to a
  key or a request. It protects storage and transport, not the process that opens it,
  and the assertion is bound to the client only (point 2 above). It is a form of A, not
  a way around it.
- **B. Connect redeems, the add-on gets short-lived access tokens**, sealed to its
  key for one call. The refresh token and the assertion never leave Connect.
- **C.** B with the access token sealed to the caller's key (as ADR 0005 decision 4
  has it). It changes nothing in the comparison below and is part of B here.
- **D. A sibling process of the core redeems** (the registry's API process has no
  route out; the sibling holds the key of the person application and the route to one
  host). It has the same blast radius as B, plus one more unit.

### Threats and operations

| | A | A-sealed | B | D |
|---|---|---|---|---|
| **Theft in the add-on** | refresh tokens of the persons being served plus assertions; useful to a thief only while Connect signs, but the tokens stay valid up to 90 days and become usable again with any later assertion (points 1 and 2) | as A for the moment the token is open | access tokens with all consented permissions, about an hour each, for as long as the gate hands them out | as B |
| **Reuse of a refresh token** | a copy can exist outside Connect; invisible to Connect | shorter window, same property | a copy exists only in Connect's process while an exchange runs | as B |
| **Race on rotation** | two writers of one chain; a late write-back after `lock` or exit must be stopped by the generation; the write-back cannot be checked for identity | as A | one place, one lease, one generation | as B |
| **Logs and diagnostics** | token and assertion pass the add-on's stack: more exclusions needed | as A | only Connect; an error carries a short code | as B |
| **Memory dump** | the add-on holds refresh tokens (and assertions) of those being served | as A | Connect holds refresh tokens and, briefly, the access tokens it hands out; it holds the key and the database anyway | as B |
| **Route to Microsoft** | the add-on needs it; Connect needs it for the first redemption (the browser returns to Connect), so none is saved; this assumes a **yes** to question 3, and with D it holds for the sibling process instead | as A | Connect: one host | the sibling: one host |
| **Availability** | add-on needs Connect and Microsoft at every exchange | as A | Connect becomes part of every person access (about one per person per access-token life); a disturbance on the route to Microsoft stops the person path; the add-on needs Connect | one more unit to run |
| **`lock`** (0007 number 12) | deletes Connect's copy and stops the signing; cannot delete a token already in the add-on | as A | deletes every token; only access tokens in flight live on | as B |
| **Exit and revocation** (0007 number 15) | account and grant go; the add-on is not told; real stop of a copy: the customer's administrator revokes the sessions | as A | account, grant and tokens go; an access token in flight lives on; a copy made earlier is stopped only by the revocation of sessions | as B |

`revokeSignInSessions` is in every variant the only real stop of a refresh token that
was copied; it takes a few minutes and does not work for guests.

## Recommendation

**B**, for the operational reasons above, not because A is categorically open to
theft from anywhere: it is not. The price of B is that Connect carries the
person path and holds all refresh tokens and the key of the person application in one
process, and that a compromised add-on still gets, per person it can name, access
tokens with all permissions the person consented to for the application. Narrowing
that is a separate decision (question 2). B has two further costs: Connect now parses
responses from Microsoft, a new input surface in the process that holds the keys, and
the outbound route has to be made: today Connect's network is not internal and has no
limit, so the core has to give Connect a source in the single exit and limit it to the
one host; proxy and TLS settings of that route belong to that change and to the
operation of Connect (the operator guide states them). The decision is for a person.

### If A is chosen

The rules below hold unchanged. In addition: a person application of its own with its
own key; an assertion with `exp` of at most five minutes after `nbf` and a new `jti`
for every exchange, each journalled; the refresh token handed over only with a lease
reference and written back at most once, with a generation check that fails when a
`lock`, a revocation or an exit happened in between; the token and the assertion
excluded from the add-on's logs, diagnostics and memory dumps; the operator guide
naming the revocation of sessions as the only real stop of a copied chain; and the
open questions on `jti` and on public client flows answered at a tenant.

## Rules

These hold in every variant.

1. **A confidential client with a certificate, one application per kind.** A person
   application (`kind: person`) has delegated permissions only, its own key pair and
   certificate from the ceremony of ADR 0004, and an assertion that is never that of a
   team application. Connect signs it: PS256, `x5t#S256`, `exp` **five minutes** after
   `nbf` at most, a new `jti` for every assertion, journalled with the `jti`. The key
   stays in the key service or the HSM. In the registration the setting **"Allow public
   client flows" is off**; whether it matters for the refresh grant is open.
2. **The flow.** Authorization code with PKCE (S256), `state` and `nonce`, the tenant
   of the application in the path (never `common`), `response_mode=query`, the exact
   registered `redirect_uri`. `state`, ticket and cookie are random, used once, stored as
   hashes and bound to the person's platform session; the `code_verifier` is stored
   sealed and used once (0006). The code is redeemed once; the browser always returns
   to the interface with a fixed result word.
3. **`tid` and `oid`.** The id token of the redemption of the code is validated
   (signature against the tenant's keys, issuer, audience, nonce, times); `tid` must be
   equal to the tenant of the application, not only part of the issuer. `oid` is unique
   only within a tenant, so the key is **`(tid, oid)`** (unique in the grant table). The
   pair is bound to the person in the grant row and compared with what the identity
   provider says where it says anything; where it says nothing, the person confirms the
   account shown. A second Microsoft account for one person and an account of another
   person are refused. A guest is recognised by the `idp` claim and refused unless
   allowed; for a guest neither continuous access evaluation nor
   `revokeSignInSessions` works, only deletion in the registry.
4. **Guard against the race on rotation.** One exchange at a time for a connection (a
   lease with a time limit); a new token is stored only while lease and generation are
   still those read; a connection ended meanwhile is not brought back. **No access
   token is handed out after a lost write**: a refresh that finds the connection
   ended answers "connect again" and returns nothing, while the refresh token Microsoft
   issued meanwhile lives only in Connect's memory. A transient failure changes nothing;
   only an explicit refusal ends the connection.
5. **Inactivity and refusal (built).** A connection unused for the period set (variable
   of the installation, default 90 days) and any `invalid_grant`,
   `interaction_required` or `consent_required` set the state to "connect again" and
   delete the token in the same step. A connection nobody confirmed ends after a few days
   with its token. **The maximum age of a connection** by data profile (0007 number 8:
   off in the standard profile, 90 days under a data profile, 30 under `kritis`) is a
   separate rule, decided on 2026-12-29 (decision 7 below) and **not built yet**.
6. **`lock`.** The operator's `lock` deletes every refresh token of every person, ends
   open processes, holds the service and sets a flag that only `resume` clears; the
   release of the service hold does not clear it. In A it stops the signing but cannot
   delete a token the add-on holds.
7. **Exit and revocation.** The exit of a person deletes account, grant and open
   processes; the person and an administrator can end a connection at any time. The
   registry does not call Microsoft for this. The customer's administrator revokes the
   person's sessions (`revokeSignInSessions`) and disables the account in the customer's
   own procedure, which the operator guide states.
8. **Two ways of connecting, as far as Connect is concerned (0008).** In mode A the
   person connects. In mode B (optional) the expected Microsoft account is known from a
   link the identity provider holds, and the person's agreement is given in the
   customer's own procedure; Connect refuses a different `oid`. The link is not wired
   today, so every connection is confirmed by the person and mode B is not possible yet.
9. **Journal and audit carry pseudonymous identifiers only:** registry ids (account,
   application, `jti`), the person's subject as in the token, the kind of event and
   counts; never a mail address, `tid`, `oid`, token, code, state, display name, or a free
   text of the operator beyond the reason given.
10. **Data protection.** The person sees which connections exist, with state, classes and
    times, and ends them. `tid` and `oid` live only in the grant row and go with it; they
    are in no export, journal, log or metric. The exit export lists connections without
    token, tenant or account; a connection cannot be moved, the person connects again.
    Database backups hold sealed refresh tokens, which stay valid until they expire (up to
    90 days) or are revoked at Microsoft; **how long backups are kept is the controller's
    decision** (0009), not decided here (question 8).
11. **What none of this can do:** recall an access token that was handed out or a
    copy of a refresh token someone else made. Both are bounded by Microsoft alone: by
    the life of the access token and by the revocation of the person's sessions.

## Alternatives considered

- **A-sealed:** above; a form of A.
- **One application for team and person.** Rejected: an assertion valid for both lets
  whoever holds a team assertion redeem a person's refresh token.
- **The redirect to the add-on.** The add-on would see the code, the verifier and the
  first refresh token; the route to Microsoft is not saved either.
- **No refresh token (sign in again for every use).** Needs the person present for every
  access.

## Consequences

- With B nothing has to be built for the add-on's token source except the call for an
  access token. With A, Connect needs a hand-over of the refresh token and assertion and
  a route that takes the rotated token back with lease and generation, and the add-on
  needs the token endpoint on its list of hosts and must keep both secrets out of dumps,
  logs and diagnostics.
- Either way the operator guide states the revocation of sessions, what `lock` cannot
  do, and what a backup holds.

## Decisions of 2026-12-29

These answer the questions for the decision maker above. The status of this ADR stays
`proposed` until the test against a tenant has confirmed the reservation of the first
decision.

1. **Variant B** (question 1). Connect redeems the refresh token, and the add-on gets
   only short-lived access tokens. *Decided; built in part:* Connect redeems and rotates
   the token, but no route hands an access token to the add-on yet
   (`PersonConnections.access_token` has no caller). Reason: rotation, lease and
   generation stay in one place, no second holder of a 90-day secret exists, and fewer places have to be kept
   clean. *Reservation:* if Microsoft does not accept the assertion in the refresh
   grant (open question 1), B stays, with a client secret of the person application
   that is held in Connect; ADR 0004 is then amended, because it builds on no such
   credential. A or D are not chosen without a new decision.
2. **A compromised add-on gets all consented permissions of the person for the life of
   one access token** (question 2); one application per class of rights is built only
   on demand. Reason: the cost of an application per class is not paid by a risk that
   is bounded by the life of one token.
3. **Connect may reach exactly one host towards the internet,
   `login.microsoftonline.com`** (question 3, ADR 0005 decision 7, way 1; the identity
   provider of the platform is an internal peer, not a second outside host). *Decided,
   not built:* the limit needs a change in the core (ADR 0005 decision 7, way 1).
   Reason: the redemption of the code needs it
   in every variant, and B adds no further host.
4. **`cp1` is off by default** (question 4); there is no switch today and Connect
   never asks for it, so it is off because it does not exist. Reason: with `cp1` an access token lives up
   to 28 hours and cannot be recalled, which would remove most of the gain of B.
5. **Guests are refused by default** (question 5); `CONNECT_M365_ALLOW_GUESTS=1` is an
   opt-in that exists today. Reason: neither continuous access evaluation
   nor the revocation of sessions reaches them.
6. **After a lock, persons do not connect again by themselves** (question 6); nothing
   connects until the operator has resumed. Reason: a lock is an emergency stop, and an
   automatic return would undo it.
7. **Maximum age of a connection** (question 7; decided, not built): off by default; 90 days under a data
   profile, 30 days under `kritis`. Reason: the pattern of ADR 0002 for mandates; the
   standard installation keeps the inactivity rule of rule 5 only.
8. **Backups** (question 8): the operator guide recommends keeping database backups at
   most 90 days; the decision stays with the operator as controller. Reason: a sealed
   refresh token in a backup is valid for up to 90 days and the registry cannot revoke
   it.
9. **Mode B** (question 9): the link between the identity provider and the Microsoft
   account is built later. Until then every connection is confirmed by the person (rule
   8).

## Open questions

1. **Is an assertion accepted in the refresh grant** of the person application? A
   precondition of A and of B (above).
2. **Is a `jti` accepted only once?** Not for the client-credentials grant (measured
   2026-12-30, ADR 0004 Addendum). For the refresh grant open.
3. **Can a refresh token be redeemed without client authentication** if the
   registration allows public client flows?
4. **Do the 90 days slide with each use?** Not stated in [R]; the warning time before the
   end of a connection depends on it.
5. **Does a refresh for one class return a token with all consented permissions** of the
   resource? Read from library documentation; decides how much a class narrows anything.
6. **Which sign-in errors end a connection and which are transient** at a real tenant
   (revoked session, disabled account, withdrawn consent)?
7. **What is the lifetime of an access token for Microsoft Graph** (60 to 90 minutes for
   registered APIs; the page excludes Microsoft-owned APIs)?
8. **How large is a refresh token?** Not documented; the field has a limit that fails
   closed.

## Questions for the decision maker

1. **A, B or D** (recommended: B; A-sealed is a form of A). If A: accept in writing that
   copies stay valid up to 90 days and come alive with any later assertion, that an
   assertion is bound to no person, and how long `exp` may be (proposed: five minutes);
   name who keeps the add-on's logs and dumps clean of both secrets. Before choosing:
   the test of open question 1; if the answer is no, B needs a client secret held in
   Connect.
2. **How narrow must a compromised add-on's access be:** accept all consented
   permissions for the life of one access token, or pay for one application per class of
   rights, or a go-between with a positive list (ADR 0005 decision 10)?
3. **May Connect talk to Microsoft** itself (ADR 0005 decision 7, way 1: ADR 0004
   amended for the person application) or must a sibling process hold the route (D)? The
   code already redeems through Connect (the redemption of the code and the exchange use
   the direct redeemer); a **no** moves that path into a sibling process.
4. **`cp1`:** off by default (tokens of the default life). With `cp1` an access token
   lives 20 to 28 hours and cannot be recalled, which **shrinks the gain of B over A
   considerably** (the access token becomes the long-lived secret); on only if the
   add-on handles claims challenges end to end. Guests are not covered either way.
5. **Guests:** refused by default; allowing them leaves deletion in the registry as the
   only stop the customer controls.
6. **After a lock, are persons connected again by themselves?** Proposal and built: no;
   nothing connects until the operator has resumed (0005 decision for people 4).
7. **Maximum age of a connection:** off in the standard profile, 90 days under a data
   profile, 30 under `kritis`, or none; not built (0005 decision for people 7, 0007
   number 8).
8. **What does the operator guide recommend to the controller for database backups:**
   (a) kept at most 90 days, the longest life of a refresh token in them, or (b) kept
   longer, with key and backups held apart and a written statement of that. The
   retention itself stays the controller's decision (0009); sealed refresh tokens in a
   backup stay valid until they expire and cannot be revoked by the registry.
9. **Mode B:** is the link between the identity provider and the Microsoft account to be
   built, and who owns it?
