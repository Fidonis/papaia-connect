# 0005: Person accounts for Microsoft 365 and who holds the refresh token

Status: proposed (amends ADR 0004 decisions 3, 7 and 8 for person accounts)
Date: 2026-12-24

## Context

ADR 0004 gives the platform an account of the company in Microsoft 365: the
add-on (module `papaia-m365`) signs in as an application, with a certificate, and sees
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
  authentication as well. The page that describes the refresh request shows a
  client secret in its example. That an assertion is accepted in the refresh
  grant is **not shown there** and has to be tried (open question 1).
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
that a hold of the service `m365` would stop person accounts fetched through the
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

4. **Hand-over of an access token.** `POST /api/v1/use` (the route of ADR 0002)
   serves an account of a person application; route, body and sealed answer
   keep their form. The sealed `values` hold `access_token`, `expires_in`,
   `scope`, `tenant_id` and `cloud`. The body names, from a closed list, the
   scope classes the call needs (for example `mail.read`, `mail.write`,
   `calendar.read`); Connect asks Microsoft for that subset only (the refresh
   request accepts a subset of the consented scopes) and refuses a class the
   grant has not been given. The caller is the add-on's gate client acting as
   the person (ADR 0002, kind 3): the person is the `sub` of the token and a
   different person named in the body is refused. The answer is sealed to the
   caller's key of this call, as today. What Connect does on every call, in
   this order: the person is not removed, the grant is `active`, the service is
   not held, the brake of persons per hour (`_brake`), the rate per person
   (decision 6), the lease (ADR 0007), then the exchange.

5. **No mandate for person accounts of `m365`.** `m365` stays in
   `CONNECT_PERSON_TOKEN_SERVICES` (ADR 0004 decision 7). The sentence of that
   decision "the service never receives the account of a person" is read as
   "never without the person's token"; a call as the person through the gate is
   allowed. A run without the person (a flow on a timer) cannot use a person
   account. Whether an unattended use should ever exist is a human decision
   (open question 5).

6. **Quota and hold.** The hold of the service `m365` (`service_holds`) stops
   team and person accounts together, as ADR 0004 decision 8 says. In addition
   the registry limits exchanges at the token endpoint per person and per hour
   (a variable of the installation, narrower under `kritis`) so that a caller
   cannot drive Microsoft's own throttling or lock-out against a person's
   account. Refusals are journalled once per window as in ADR 0004 decision 16.

7. **Egress of Connect: one host.** Connect needs a way out to
   `login.microsoftonline.com` (the token endpoint and the key set of the
   sign-in service, ADR 0006) and to no other host, with the exact path of the
   token endpoint, TLS verified, no redirects followed, no proxy that rewrites
   the host. It needs this for the redemption of the authorization code in any
   variant (ADR 0006), so the egress is not a price of this decision alone.
   How the core gives a core module an exit (the single exit `papaia-egress`
   lists hosts per add-on today, not per core service) is outside this
   repository and open (open question 3). If the core will not give the
   registry an exit, variant D below is the fallback.

8. **What the add-on loses and keeps.** The add-on keeps its two egress hosts
   and gets a second token source beside the one for assertions: it asks the
   registry for an access token and caches it in memory only, as it does for the
   team account (ADR 0001 of the add-on, decision 11). It handles a claims
   challenge by asking again; the registry passes the challenge to Microsoft in
   the refresh request. It never sees a refresh token, an assertion of the
   person application or the id token.

## The variants

| | A: add-on redeems | B: Connect redeems | C: B and bound to the caller | D: redeemer container |
|---|---|---|---|---|
| Who talks to the sign-in endpoint | add-on | registry | registry | a second process of the core, same image |
| What a compromised add-on can get | refresh token and an assertion of the person application at the same moment, for every person it can name; a copy lives 90 days | access tokens for the persons it can name, scoped, short | the same as B, narrower scope per call | as B |
| What `lock` and `remove-person` reach | the copy at the registry only; a copy in the add-on's memory or a dump stays valid at Microsoft | everything: no copy exists outside | as B | as B |
| Egress | registry none for redemption; but see below | registry: one host | registry: one host | redeemer: one host; registry none |
| Availability | add-on needs registry and Entra | registry needs Entra on the person path only | as B | one more process to keep up |
| Race on rotation | write-back after lock revives a deleted token; two redeemers fork the chain | one place, one lease | as B | as B |
| Check of `tid`/`oid` at rotation | not possible: the id token of a refresh response is unsigned and arrives at the add-on | possible: direct TLS to Microsoft | as B | as B |
| Effort | new write-back route with lease and generation, a second hand-over shape, the add-on's own token logic | an outbound client, a lease, a new source in the add-on | B plus scope classes (small) | B plus a deployment unit and a core egress rule |

Why A does not hold:

- **The refresh token and an assertion would meet in the add-on.** Each alone is
  worthless; together they are a long-lived way to act as the person from
  anywhere (the add-on is at least the place where a memory dump, a log or a
  crash report could catch both). The assertion of ADR 0004 is worth two
  minutes plus the lifetime of one access token to a thief (decision 11 there);
  a refresh token is worth 90 days and the fork cannot be recalled, because
  Microsoft does not revoke the old token when a new one is issued.
- **Rotation gives no containment.** The registry's copy is replaced; the
  attacker's copy is not. After a theft the registry's `lock` deletes its own
  token and the attacker's chain goes on. Only a revocation at Microsoft
  (sessions revoked by an administrator or the person) ends it.
- **The write-back cannot be checked.** The registry cannot read an opaque
  refresh token, and the id token of a refresh response is documented as
  unsigned and not to be relied on for authorization. It cannot tell whether the
  returned token belongs to the same person, or to anyone, so a compromised
  add-on could poison an account.
- **Egress is not saved.** Connect receives the redirect of the browser (ADR
  0006) and must redeem the code with its verifier and check the signed id
  token against Microsoft's keys. That is a connection to the sign-in service in
  every variant unless the redirect points to the add-on, in which case the
  first refresh token, the code verifier and the id token pass through the add-on
  too and the registry's check of `tid` and `oid` rests on what the add-on passes
  back.
- **Lifecycle work moves out of Connect.** Inactivity, `invalid_grant`, deletion
  at exit and a gentle expiry are state of the grant; keeping it where the token
  is keeps one writer.

Why B and not D: the registry already holds the keys and the tokens; a second
process with the same access to both has the same blast radius and one more
thing to run. D is the fallback if the core cannot give the registry an exit but
can give a sibling process one.

Why C is B with small parts, not a variant of its own: **Microsoft documents no
binding of an access token to its holder** for this case (no sender-constrained
tokens were found in the pages read; this is not shown). An access token handed
to the add-on is a bearer token for its lifetime. What the registry can do is
what B already allows: seal it to the call's key, ask for the narrowest scope
per call, record the hand-over with its correlation id, and keep the token short.
Those measures are part of decision 4, and nothing here claims that Graph
enforces who presents the token.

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
  ADR 0002), only in the scope classes the grant has, only up to the brake, the
  rate per person and the hold. A token it obtained lives until it expires (an
  hour by default; up to 28 hours when the resource takes part in continuous
  access evaluation, which reacts within minutes to the events listed in the
  references). It cannot keep a credential that outlives the hold. In A it could.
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
- Before this ADR is accepted: open questions 1 to 3.
- Amends ADR 0004: decision 3 (an account of target `m365` has no secret, except
  the person kind), decision 7 (the sentence on persons), decision 8 (the hold
  and the per-person limits apply to both kinds). ADR 0004 is not edited by this
  ADR; its status stays as it is.
- Tests the change brings: a team application cannot redeem a refresh token and
  a person application never yields an assertion; the refresh token appears in
  no log line, error, audit row, metric or sealed answer; a person other than
  the token's `sub` is refused; a class not granted is refused; two parallel
  requests produce one exchange; a lock between exchange and write refuses the
  late write; the egress client refuses another host or path and a redirect.

## Open questions

1. **Does Entra accept a client assertion in the refresh grant** for a
   confidential client, with the algorithm and thumbprint header of ADR 0004? The
   documentation shows it for the code grant and a secret for the refresh grant.
   To be tried against a test tenant; if refused, only a secret would work and
   the whole approach changes.
2. **How large is a refresh token?** Not documented. The limit and the column are
   set after measuring.
3. **How does a core module get an exit** limited to one host, and may it?
   Decided by the core, not here. Without it: variant D, or a different
   decision.
4. **Is "90 days" a sliding window?** To be shown by test; the lifecycle in ADR
   0007 does not depend on it for correctness, only for the warning time.
5. **Is a person account ever to be used without the person?** Default no.
6. **Which Microsoft application permissions and consent settings does the
   customer need** for the scope classes? The classes are fixed in ADR 0006; the
   customer's consent policy is outside the registry.

## References

- Refresh tokens: https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens
- Authorization code flow, refresh grant, certificate credentials:
  https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow
- Continuous access evaluation, application side:
  https://learn.microsoft.com/en-us/entra/identity-platform/app-resilience-continuous-access-evaluation
- Continuous access evaluation, events and latency:
  https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation
- Revoke sessions: https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions
- ADR 0002 (hand-over as the person), ADR 0003, ADR 0004; ADR 0001 of the add-on.
