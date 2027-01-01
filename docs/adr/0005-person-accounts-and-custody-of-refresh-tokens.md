# 0005: Person accounts for Microsoft 365 and who holds the refresh token

Status: proposed (supersedes in part ADR 0004 on outbound connections of the registry, for person accounts only; amends its decisions 3, 7 and 8)
Date: 2026-12-24

## Context

ADR 0004 gives the platform an account of the company in Microsoft 365: the
add-on (`m365-connect`) signs in as an application, with a certificate, and sees
what the customer released. Some work is not the company's but a person's: the
assistant and the work area are to read the mail and the calendar of the person
who asks, with exactly the rights that person has in Microsoft. That needs a
**delegated** sign-in: the person agrees once in the browser, Microsoft hands
the application a refresh token, and every later access token is bought with
it.

A refresh token is a different kind of secret from the assertion of ADR 0004.
What the documentation of Microsoft says (references at the end):

- It is bound to a combination of user and client, not to a resource or a
  tenant. The client can buy access tokens for every resource the person has
  consented to for it. It lives 90 days for a member user and a confidential
  client, and "replaces itself with a fresh token upon every use".
  Whether the 90 days slide with use is not stated on that page and is read
  from the sentence above; it is an inference until it is tested.
- **The old token is not revoked when it is used.** Microsoft says the client
  is "expected to discard the old refresh token". A copy that was made before a
  rotation keeps working until it expires or is revoked at Microsoft.
- A confidential client proves itself at the token endpoint with a secret or a
  signed assertion. A refresh token alone buys nothing; it needs the client's
  authentication as well. The page on certificate credentials says that client
  assertions can be used wherever a client secret would be used, which covers
  the refresh grant; the example on the refresh page shows only a secret. This
  is documented and still to be confirmed against a customer's tenant (open
  question 1).
- **Consent accumulates per client and resource.** Microsoft's library
  documentation says that when a client asks for an access token for a resource,
  all scopes the person consented to for that resource are returned, whatever
  scope was asked for. A refresh request for a subset of scopes therefore does not
  narrow what the token can do.
- How long an access token lives is decided by the **client**: about one hour by
  default, up to 28 hours if the client declares the capability `cp1` and the
  resource takes part in continuous access evaluation.
- A password change by the person does not revoke the tokens of a confidential
  client. "Admin revokes all refresh tokens for a user" and "user revokes
  their refresh tokens" do.

Today the registry has no such account: an account of target `m365` has no
credentials at all and belongs to a service account (ADR 0004 decision 3), and
a person's account holds sealed credential fields from a closed list
(`SECRET_FIELDS`, `registry.py`) of at most 4 KiB each. The size of a Microsoft
refresh token is not documented, so whether it fits is unknown (open question
2). ADR 0002 already lets a service act as the person, with a gate client whose
token has the registry as its only audience; ADR 0004 decision 8 already says
that a hold of the service `m365-connect` would stop person accounts fetched through the
same service.

The question this ADR has to settle is who holds the refresh token and who
speaks to the sign-in endpoint with it.

## Decision

1. **Connect holds the refresh token and Connect redeems it. The refresh token
   never leaves the registry.** The add-on asks for an access token for one
   person and one purpose and gets a short-lived access token, sealed for one
   call. This departs from the variant in which Connect keeps the token while the
   add-on redeems it with an assertion and writes the rotated token back (variant
   A below); the reasons and the price are in the comparison.
   *Decided 2026-12-29: variant B stays, with the reservation of ADR 0010 (decisions of
   2026-12-29, number 1): a client secret of the person application if Microsoft does
   not accept the assertion in the refresh grant. Decided, not built in full: Connect
   redeems the refresh token (`PersonConnections.access_token`), but no route hands an
   access token to the add-on yet.*

2. **A separate Microsoft application for person accounts.** The record
   `Application` of ADR 0004 decision 2 gets a kind, `team` or `person`
   (default `team`; a column with a check, a migration, no change for existing
   rows). A person application has delegated permissions only and no
   application permission, its own key pair and certificate from the same
   ceremony (`m365-key`), and its own redirect URI (ADR 0006). The path that
   hands an assertion to the add-on (`use_own`, ADR 0004 decision 6) refuses an
   application of kind `person`, and the path that redeems a refresh token
   refuses a `team` application. **No assertion of a person application is ever
   handed to a caller**; Connect signs and uses it inside the process. A key
   that is also used for the team account would let an add-on that holds a
   team assertion redeem any refresh token it might have kept.

3. **The account.** A person account is an account of the person
   (`person:<subject>`) on an approved `m365` target. It points to a person
   application and carries no `resources` (the person's own rights are the
   limit, set by Microsoft). Its secret is one field, `refresh_token`, kept in
   the envelope of every credential (data key wrapped by the key provider, bound
   to account and target as today). A new table holds what is not secret: the
   grant (account id, application id, `tid`, `oid`, granted scope classes,
   state, generation, time of connection, time of last success, mode). `tid`
   and `oid` identify a person, so they live in this row and are deleted with
   it; they are **not** written to the journal (the journal cannot be erased
   entry by entry, ADR 0004 decision 10). The refresh token has its own size
   limit, checked on writing and failing closed, not the 4 KiB of the other
   fields, until the real size is known.

4. **Hand-over of an access token, and what it cannot do.** `POST /api/v1/use`
   (the route of ADR 0002) serves an account of a person application; route,
   body and sealed answer keep their form. The sealed `values` hold
   `access_token`, `expires_in`, `scope`, `tenant_id` and `cloud`. The caller is
   the add-on's gate client acting as the person (ADR 0002, kind 3): the person is
   the `sub` of the token and a different person named in the body is refused.
   The answer is sealed to the caller's key of this call. What Connect does on
   every call, in this order: the person is not removed, the service `m365-connect` is
   configured, the grant is `active`, the service is not held, the brake of persons per hour (`_brake`), the rate per
   person (decision 6), the lease (ADR 0007), then the exchange.
   **The token is not narrower than the consent.** Because consent accumulates
   (see Context), every Graph token Connect obtains for a person carries all the
   Graph permissions the person has consented to for this application, not only
   the class of the call. The classes of ADR 0006 therefore work as a **rule of the
   registry**: the body names the class the call needs and Connect refuses a class
   the grant was not given; they do not shrink the token. A compromised add-on
   that holds a token for `mail.read` can use it for everything the person
   consented to, for the life of that token. This is the central exposure of the
   design and decision 10 names the choices that reduce it.
5. **No mandate for person accounts of `m365-connect`.** `m365-connect` stays in
   `CONNECT_PERSON_TOKEN_SERVICES` (ADR 0004 decision 7). The sentence of that
   decision "the service never receives the account of a person" is read as
   "never without the person's token"; a call as the person through the gate is
   allowed. A run without the person (a flow on a timer) cannot use a person
   account. Whether an unattended use should ever exist is a human decision
   (open question 5).

6. **Quota and hold.** The hold of the service `m365-connect` (`service_holds`) stops
   team and person accounts together, as ADR 0004 decision 8 says. In addition
   the registry limits exchanges at the token endpoint per person and per hour
   (a variable of the installation, narrower under `kritis`) so that a caller
   cannot drive Microsoft's own throttling or lock-out against a person's
   account. Refusals are journalled once per window as in ADR 0004 decision 16.

7. **Egress of Connect: one host, by an explicit change of ADR 0004.** ADR 0004
   keeps the registry "free of content and of outbound connections of this kind".
   Variant B gives the registry a lasting outbound connection to
   `login.microsoftonline.com` (the token endpoint and the key set of the sign-in
   service), with the exact path, TLS verified, no redirects followed and no other
   host. It needs this for the redemption of the authorization code in every
   variant (ADR 0006), so the connection is a consequence of any design in which
   the registry receives the redirect. This is a decision, not a question, and has
   two ways, each with a price. *Decided 2026-12-29: way 1, exactly one host,
   `login.microsoftonline.com` (ADR 0010).*
   - **Way 1: ADR 0004 is superseded in part.** The sentence stays true for the
     team account and for everything that touches content; for the person
     application the registry may talk to the one host. Price: Connect becomes the
     place where the refresh tokens of all persons and the key of the person
     application meet, with a way out to the internet (limited to one host, but a
     way out); a compromise of the Connect process yields all of it at once. The
     core has to give Connect a limited exit. Core services can be sources of the
     single exit `papaia-egress` through code in the core (the audit service is one),
     so a source for Connect follows that pattern. Today Connect is no source and its
     network is not internal, so it has no limit at all; "exactly one host" needs that
     core change, which is outside this repository.
   - **Way 2: variant D.** A second process of the core, built from the same image,
     holds the egress and the person application's key and does the exchanges;
     the registry itself stays without outbound connections. Price: the process
     needs the database rows and the key anyway, so the concentration is the same
     and there is one more unit to run and to secure; the benefit is only that the
     registry's API process has no way out.
   Recommended: way 1, because way 2 moves the concentration without removing it;
   it is for people to decide (see the decisions at the end).
8. **What the add-on loses and keeps.** The add-on keeps its two egress hosts
   and gets a second token source beside the one for assertions: it asks the
   registry for an access token and caches it in memory only, as it does for the
   team account (ADR 0001 of the add-on, decision 11). It handles a claims
   challenge by asking again; the registry passes the challenge to Microsoft in
   the refresh request. It never sees a refresh token, an assertion of the
   person application or the id token.

9. **`cp1` is a decision of its own.** The default is: Connect does **not**
   declare `cp1`, so access tokens live about an hour and the add-on never holds a
   token it cannot judge. With `cp1` and a resource that takes part, tokens live up
   to 28 hours, revocation events (account disabled, password reset, sessions
   revoked by an administrator, high risk) reach the resource within about 15
   minutes, and the resource answers a revoked token with a claims challenge that
   the add-on must pass back to Connect and Connect must hand to Microsoft. Choose
   `cp1` only when the add-on handles challenges end to end and the customer wants
   faster revocation at the price of longer-lived tokens in the add-on's memory.
   Guest accounts are not covered by continuous access evaluation either way (ADR
   0006 decision 10). *Decided 2026-12-29: `cp1` is off by default (ADR 0010); there
   is no switch for it, Connect never asks for it.*

10. **Choosing how much a compromised add-on may get.** Three ways, from least to
    most work: (B) as designed, with the registry rule of decision 4, one-hour
    tokens, the brake and the hold; (E) one application per class of rights, so
    that a token of the read application carries read rights only (more consents,
    more grants per person, more keys); (F) the registry or a sibling process
    performs the Graph call on the add-on's behalf from a positive list of
    paths and methods, so the add-on never holds a token (content then passes
    through a platform process, which ADR 0003's separation of credentials from
    content argues against unless it is a process of its own). The proposal is B for
    installations under the standard profile and a decision per customer for the
    data profiles of ADR 0009, where E or F is expected.

## The variants

| | A: add-on redeems | B: Connect redeems | C: B, sealed to the caller | D: sibling process redeems | E: one application per class | F: Graph go-between |
|---|---|---|---|---|---|---|
| Who talks to the sign-in endpoint | add-on | registry | registry | sibling process | registry | registry or sibling |
| What a compromised add-on gets | refresh token plus an assertion of the person application, per nameable person; a copy valid 90 days, redeemable for every consented resource | access tokens with **all** consented permissions of the application, per nameable person, about an hour each, renewable while the gate works | as B | as B | tokens with the permissions of one class only | no token; only what the positive list allows |
| What `lock` and `remove-person` reach | the registry's copy only | everything: no copy outside | as B (tokens in flight live on) | as B | as B | as B, and nothing in flight |
| Egress | none for the registry, but the callback needs it (below) | registry: one host | registry: one host | sibling: one host | registry: one host | registry or sibling: login host and graph host |
| Availability | add-on needs registry and Entra | registry needs Entra on the person path | as B | one more process | as B | the go-between is in every call |
| Race on rotation | late write-back revives a deleted token; two redeemers fork the chain | one place, one lease | as B | as B | as B, per grant | as B |
| Check of `tid`/`oid` | cannot be made at write-back | made once at the callback (signed id token) and kept in the grant row; no check at rotation is needed | as B | as B | as B | as B |
| Effort | write-back route with lease and generation, second hand-over shape, token logic in the add-on | outbound client, lease, new token source in the add-on | B plus nothing the token enforces | B plus a unit and a core egress rule | B times the number of classes: consents, keys, grants | B plus a proxy with a positive list for every Graph path the add-on uses |

The table and the first reason below overstate the reach of a stolen refresh token in
variant A; ADR 0010 corrects this.

Why A does not hold, in order of weight:

- **A copy that `lock` cannot reach.** A refresh token is bound to user and client,
  not to a resource or tenant, and Microsoft does not revoke the old one when a new
  one is issued. The add-on would hold, for any person it can name, a refresh token
  and an assertion of the person application at the same moment: a way to act as
  the person from anywhere, for 90 days, for every consented resource. Deleting the
  registry's copy does not touch it; only a revocation at Microsoft does.
- **A write-back that cannot be checked.** The id token of a refresh response is
  documented as unsigned and not to be relied on for authorization, so the registry
  cannot tell whether a written-back token belongs to the same person. A write-back
  after a `lock` brings a deleted grant back unless a generation check stops it
  (ADR 0007).
- **Egress is not saved.** The browser returns to the registry (ADR 0006), which
  redeems the code, verifies the id token against Microsoft's keys and stores the
  first refresh token. That is a connection to the sign-in service in every variant,
  unless the redirect points to the add-on, which would then see the code, the
  verifier, the id token and the first refresh token.
- **Lifecycle work moves out of Connect.** Inactivity, `invalid_grant`, exit and
  expiry are state of the grant; they belong where the token is kept.

What B does **not** do, said plainly: it does not narrow the add-on's access to a
person's data. A compromised add-on gets, for each person it can name through the
gate, nearly full delegated access to what that person consented to, for an hour
per token and for as long as the gate hands it tokens. The reduction against A is
that the access ends with the tokens and with the hold, not that it is small.
E and F are the ways to make it small; each costs in a different place.

Why B and not D: the registry already holds the keys and the tokens; a second
process with the same access to both has the same blast radius and one more thing
to run. D is the fallback if the core cannot give the registry an exit but can give
a sibling process one.

Why C is not a variant of its own: Microsoft documents no binding of an access token
to its holder for this case (none found in the pages read; not shown). A token
handed to the add-on is a bearer token for its lifetime. Sealing it to the call's
key, the correlation id and the journal are part of decision 4; none of them is
enforced by Graph.

A variant that was considered and is dropped in one sentence: encrypting the
refresh token to a non-exportable key of the add-on. Microsoft does not bind the
token to that key, so whoever controls the add-on has the key use it.

## What this costs against variant A

- The uniform picture "Connect only signs, the add-on redeems" holds for the
  team account and not for person accounts. Two mechanisms, both documented.
- Connect gains an outbound client and, through it, a path to one host that did
  not exist. The profile `kritis` needs a clear answer from the core.
- An outage of Microsoft's sign-in service now also shows in the registry's
  person path (not in the team path, not in the other targets). A person's
  cached access token still works for its remaining lifetime.
- The route "write the rotated token back" and its checks are not built.

## What variant A needs if it is decided anyway

Not recommended, but if people choose variant A: a separate application of kind
`person` with its own key (decision 2); the refresh token handed over only
together with a lease reference issued by the registry, written back at most
once against that reference, with a generation check that fails when a lock, a
revocation or a removal happened in between (ADR 0007); the new token accepted
only with a signed id token the add-on cannot have seen, which Microsoft does not
provide on refresh, so the poisoning stays open and is accepted in writing; the
add-on's memory dumps, logs and diagnostics excluded for the token as for the
assertion; and an administrator's revocation of sessions at Microsoft named as
the only real stop of a stolen chain in the operator guide.

## Security considerations

- **Compromised add-on.** In B it can ask for access tokens, only as a person
  whose token the gate can exchange (the person present, or a standing grant,
  ADR 0002), up to the brake, the rate per person and the hold. **Each token
  carries every permission the person consented to for the application** (decision
  4), lives about an hour (decision 9) and can be asked for again as long as the
  gate works. It cannot keep a credential that outlives the hold. In A it could.
- **Compromised Connect.** Holds every refresh token and the key of the person
  application at one place with a way out to one host. Measures: the key in
  OpenBao or PKCS#11 as for the team key (ADR 0004 decision 4), refresh tokens
  opened only inside the lease window and never logged, the hourly brake, a
  separate database role that cannot read envelopes outside the exchange path is
  not available today and is not claimed. This concentration is the price of
  decision 7.
- **Compromised workflow.** A workflow reaches a person account only through the
  add-on's checks on the person it runs for; unchanged from ADR 0004 decision 7.
  The person account has no binding to a workflow, and no run without a person
  can use it (decision 5).
- **Malicious insider with operator rights.** Whoever reads the database sees
  envelopes, not tokens; whoever holds the key provider's manager credentials
  can open them. This is the same exposure as for every credential the registry
  keeps, and it is larger than for the team account because a refresh token is
  not bound to the registry's key. The ceremony's journalling and the audit
  device of the key service are the only counters; nothing new is claimed.
- **Stolen database backup.** Envelopes are sealed with data keys wrapped by the
  provider; a backup without the provider holds no usable token. The grant row
  holds `tid` and `oid`, personal data: backups are kept no longer than the
  longest period of what they hold (ADR 0007).
- **Race on rotation.** Single flight per grant with a lease and a generation
  (ADR 0007). The harmful race is a late write after a lock or a removal, not
  two parallel exchanges: Microsoft keeps the old token valid, so a lost new
  token costs one more exchange with the old one.
- **Phishing of the consent dialog.** Covered in ADR 0006: the application is
  single-tenant, the redirect URI exact, the flow bound to the person's session
  and to an expected `oid`; consent by users can be switched off for the
  application in favour of the administrator's consent.
- **The unattended path.** None (decision 5); this removes the case in which a
  stolen standing grant is used on a person's mailbox at night.

## Alternatives considered

- **Variants A, C and D** above.
- **A refresh token per add-on instance.** No: the add-on has no durable store
  of secrets and must not get one.
- **The same application for team and person.** Simpler for the customer (one
  certificate), rejected for the reasons in decision 2 and because the
  permissions differ in kind: application permissions reach every mailbox the
  role allows, delegated ones only what the person sees.
- **No refresh token: sign in again each hour.** Needs the person present for
  every token; defeats the purpose.

## Consequences

- To build: the `kind` column and its migration; the grant table; the
  `refresh_token` field with its limit; the outbound client with host and path
  fixed in code; the exchange with lease and generation; the scope classes; the
  operation in the catalog entry (the tests compare it with the routes); the
  second token source in the add-on; the German operator pages.
- Before this ADR is accepted: the decisions at the end and open questions 1 to 4.
- Amends ADR 0004: decision 3 (an account of target `m365` has no secret, except
  the person kind), decision 7 (the sentence on persons), decision 8 (the hold
  and the per-person limits apply to both kinds). ADR 0004 is not edited by this
  ADR; its status stays as it is.
- Tests the change brings: a team application cannot redeem a refresh token and
  a person application never yields an assertion; the refresh token appears in
  no log line, error, audit row, metric or sealed answer; a person other than
  the token's `sub` is refused; a class not granted is refused (and the test says plainly that the token still carries the consented scopes); two parallel
  requests produce one exchange; a lock between exchange and write refuses the
  late write; the egress client refuses another host or path and a redirect.

## Open questions

1. **Does a customer's tenant accept a client assertion in the refresh grant** with
   the algorithm and thumbprint header of ADR 0004? Documented ("wherever a secret
   would be used"); to be confirmed once, kept as a contract test.
2. **How large is a refresh token?** Not documented. The limit and the column are
   set after measuring.
3. **Is "90 days" a sliding window?** To be shown by test; ADR 0007 depends on it
   only for the warning time.
4. **Does Microsoft really hand out a Graph token with all consented scopes** to a
   client that asked for a subset, in this tenant setup? Documented for the
   library; confirm once, because variant E depends on the answer.
5. **Is a person account ever to be used without the person?** Default no.
6. **Which permissions and consent settings does the customer need** for the
   classes? Read at set-up (ADR 0006).

## Decisions for people, by weight

1. **How much may a compromised add-on get:** B as designed, E (one application per
   class of rights) or F (a go-between, the add-on never holds a token). Decides the
   architecture and the effort. (Decision 10.)
2. **May the registry speak to Microsoft:** supersede ADR 0004 in part (way 1) or a
   sibling process (way 2, variant D). (Decision 7.)
3. **`cp1`:** about one hour of exposure, no claims handling, or up to 28 hours with
   faster revocation and claims handling in the add-on. (Decision 9.)
4. **After a lock, are persons connected again by themselves?** Proposal: no; nothing
   connects until the operator releases it (ADR 0007 decision 13, ADR 0008).
5. **Guests (B2B):** excluded by default; allowing them means that only deletion in
   the registry works for them (ADR 0006 decision 10).
6. **The profile variable:** a second setting, more values, or none (ADR 0009).
7. **Maximum age of a connection:** off in the standard profile, 90 days under a data
   profile, 30 under `kritis` (ADR 0007 decision 8, ADR 0009).
8. **Start and callback on the same host as the interface:** not needed with the
   start by navigation proposed in ADR 0006; the platform's proxy does **not** serve
   the registry's public host for a browser today (see ADR 0006, open question 2).
9. **Unattended use of a person account:** no (decision 5).
10. **The basis for mode B and the federation direction** (ADR 0008).

## References

- Refresh tokens: https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens
- Certificate credentials: https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials
- Scopes and consent per resource (library documentation): https://learn.microsoft.com/en-us/entra/msal/javascript/browser/resources-and-scopes
- Authorization code flow, refresh grant, certificate credentials:
  https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow
- Continuous access evaluation, application side:
  https://learn.microsoft.com/en-us/entra/identity-platform/app-resilience-continuous-access-evaluation
- Continuous access evaluation, events and latency:
  https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation
- Revoke sessions: https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions
- ADR 0002 (hand-over as the person), ADR 0003, ADR 0004; ADR 0001 of the add-on.
