# 0008: Modes of connecting a person: self-service, automatic for a group, company access

Status: proposed
Date: 2026-12-24

## Context

A person account (ADR 0005) needs one act at Microsoft: the person agrees, once,
that the platform may read their mail and calendar. Who triggers that act, and
with what notice to the person, is a matter of the customer's labour and data
protection arrangements as much as of technology. Customers differ: a small firm
wants a button, a company with a works council wants an agreement before anyone
is connected, and a company that already signs people in to the platform through
Microsoft expects it to "just work".

No earlier ADR of this repository, and no operator page, names modes of
connecting. This ADR **defines three modes here**, A, B and C, in its own words,
so that the proposal can be decided on its own. The mapping of the letters is the
author's reading of how they are used informally; where a human has to confirm it,
the open questions say so.

The facts that carry the proposal (references at the end):

- `prompt=none` asks Microsoft not to show anything; if it cannot complete the
  request silently it answers `interaction_required` or `login_required`.
  Silent success needs a signed-in browser session at Microsoft for the person.
- An administrator can consent for the whole organisation and can require that
  users are assigned to the application; user consent can be switched off.
- Microsoft lists refresh-token lifetimes by federation type. For a confidential
  client they are 90 days for member users, for direct SAML federation and for
  direct OIDC federation, and 24 hours for e-mail one-time passcodes; for a public
  client they can be 12 hours. The registry's client is confidential
  (ADR 0006), so the federation of a person does not shorten the token.
- `oid` and `tid` identify a person at Microsoft; a person has a different `oid`
  in each tenant. Names, e-mail addresses and user principal names are mutable and
  not to be used as keys.

## Decision

1. **Three modes, set per installation and per area of the platform** (mail,
   calendar, files). The installation sets them in the management area of the
   platform; the registry enforces what it can and records the rest.

2. **Mode A: the person connects themselves (the default).** In the Me area the
   person chooses "connect Microsoft 365", picks the classes they want (ADR 0006
   decision 6) and goes through the flow. Needs: the application exists for the
   customer's tenant; the customer's administrator has consented (for the
   organisation, or the tenant allows user consent for this application, ADR 0006
   decision 7). Nothing happens without the person's act. This is the only mode
   that works for every installation.

3. **Mode B: connected automatically for a group, on the person's first sign-in
   to the platform.** After the person signs in to the platform, the Me area
   starts the flow for the classes of the group with `prompt=none` as a top-level
   navigation. Three outcomes: the flow succeeds silently (the person is
   connected and told, decision 5); Microsoft answers `interaction_required`,
   `login_required` or `consent_required` (fall back to mode A, shown as a button,
   and no further automatic attempt for that person for a period the installation
   sets, so that no loop forms); or the person has opted out (decision 5, never
   tried). The connection goes through the same flow as in mode A (ADR 0006: ticketed start
   navigation, `state`, `nonce`, PKCE, the browser binding, the expected `oid`),
   and mode B accepts only an expected `oid` that comes from a **link** of the
   identity provider; without a link there is no mode B (decision 6). While a
   `lock` of person connections is in force (ADR 0007 decision 12) mode B starts
   nothing and falls back to nothing: it waits until the operator resumes. **Mode B is allowed only when**
   - the administrator of the installation has confirmed the **basis** and the
     registry has journalled who, when and which (`m365.mode.basis`): either "an
     agreement with the employee representatives exists" or, where there is none,
     "the employees have been informed". Under the profile for health data only
     the first is accepted (ADR 0009);
   - the group is a named group of the identity provider, and the application at
     Microsoft requires assignment of users to it, so that the set of people who
     can be connected is fixed by the customer at Microsoft and not only by us;
   - the customer's conditional-access settings for the application have been
     checked by the administrator (compliant device, sign-in frequency and the
     like): they may demand interaction, which makes the silent path fail and the
     person fall back to mode A, and they are the customer's.
4. **Mode C: company access to personal mailboxes (app-only).** The team account
   of ADR 0004 widened to mailboxes of persons without the person's act. **Out of
   scope of this ADR and not built.** The registry has no way to enable it: a
   target or an account of kind `team` may not name a personal mailbox as a
   resource where a person account exists for the person, until a later ADR says
   how the customer proves the legal basis. (Whether that check is possible at all
   is open, open question 3.)
5. **First notice and opt-out (mode B).** Before the first automatic attempt the
   person sees a notice in the Me area that says what will be connected, for what
   purpose, who can see what (the platform does not keep mail; the audit trail
   exists; there is no evaluation of working time or performance), and how to
   decline. The notice is the customer's text; the registry stores only that it
   was shown (`m365.mode.notice`, subject and time). A person who declines is
   recorded as opted out (a small table, kept as long as the person's account
   exists) and is never connected automatically; connecting by their own act
   remains possible. Opt-out has no effect on anything else.
6. **What the identity of the person rests on.** The expected `oid` of ADR 0006
   decision 5 comes from a link of the identity provider where one exists, or
   from the person's confirmation. Which of the two applies depends on how the
   platform's identity provider and the customer's Microsoft tenant are connected;
   that is the open question 1 below. Mode B without a link is **not** allowed: a confirmation by the person does not
   protect against a flow that someone else started (ADR 0006 decision 5).
   *Decided 2026-12-29: the link between the identity provider and the Microsoft
   account is built later; until then there is no mode B and every connection is
   confirmed by the person (ADR 0010). Reason: the link needs a federation that is not
   chosen yet.*
7. **Mode and profile.** The profile `kritis` refuses modes B and C (ADR 0009);
   the profiles for professional secrecy and health data restrict B and refuse C.
   The registry reads the profile from the installation and refuses to start a
   mode-B flow where it is forbidden, and journals the refusal once per window.
8. **Changing the mode.** Turning mode B off does not disconnect anyone; turning
   it on does not retroactively connect people who opted out. A change of the
   basis is journalled. Disconnecting a group is an administrator's act per
   person (ADR 0007 decision 10) or the operator's `lock`.

## Federation: what "both directions" can mean

Mode B depends on how the platform's identity provider and the customer's
Microsoft tenant are connected, and "federation" can mean more than one direction.
The documents read do not define them. The plausible
readings, none of them confirmed:

- **Microsoft is the identity provider of the platform.** People sign in to the
  platform's identity provider (Keycloak) with their Microsoft account. The
  person already has a Microsoft session in the browser (so `prompt=none` can
  work) and the identity provider holds a link between its subject and the
  person's `oid` (so the expected `oid` is known). The strongest case for modes A
  and B.
- **The platform's identity provider is the identity provider of Microsoft.** The
  customer's tenant federates its domain to the platform (SAML or WS-Federation or
  OIDC), so a Microsoft sign-in is answered by the platform's identity provider.
  The person's session is then the platform's; `prompt=none` may succeed through
  it; the person's `oid` is linked to the platform's subject by an identifier the
  customer sets (the immutable identifier, not the name).
- **No federation.** Separate credentials. Mode B cannot be silent and gets no link;
  only mode A, with the confirmation step.

Whether the first, the second, or both are to be supported and tested, and which
is the default, is a decision for people (open question 1). The registry's code
does not depend on the direction; only the source of the expected `oid` and the
chance of a silent flow do.

## Alternatives considered

- **Only mode A.** Simplest and most conservative; no installation could connect
  a group without every person clicking. Kept as the default; B is optional.
- **Mode B with trust on first use of the `oid`.** One fewer thing to configure;
  it connects whoever's browser is at the callback to the person who just
  signed in. Rejected (ADR 0006 decision 5).
- **Mode B by a back channel, without the browser.** There is none for a
  delegated token without the person; the device code flow comes close and is
  phishing-prone. Rejected.
- **Mode B by an administrator granting consent only and no connection step.**
  Consent is not a token; the registry still needs the person's code. Not a mode.
- **Mode C as default for the whole company.** A large, silent reach; the one
  most likely to be wrong for a works council. Not built.

## Security considerations

- **Compromised add-on.** Has no part in connecting (ADR 0006); in mode B it can
  neither start a flow nor see a result.
- **Compromised workflow.** None.
- **Malicious insider with operator rights.** Could set mode B for a group
  without the basis; the registry requires the confirmation and journals it with
  the operator's name, so it becomes a recorded false statement, not a silent
  switch. It cannot make Microsoft consent; the administrator of the customer
  does that.
- **Phishing of the consent dialog.** In mode B a person meets a Microsoft
  dialog or none. A person who sees an unexpected dialog is told by the notice
  that the platform will never ask for more than the listed classes without
  telling them in the Me area. Where the tenant requires assignment and
  administrator consent, an unknown application has no way to ride on the person's
  silent session; that is the customer's configuration and is part of the check in
  decision 3.
- **Login CSRF.** `prompt=none` is not a way around the browser secret and the
  expected `oid`; they are checked in every mode.
- **Race.** Two tabs start two flows: one pending record per person and
  application, the second start replaces the first, the first callback is
  refused.
- **Stolen backup.** The opt-out table and the basis records hold subjects and
  times; they are small and deleted with the account or by the retention of the
  journal.

## Consequences

- To build: the mode setting per installation (a variable and a record in the
  database that names basis and operator), the opt-out table, the notice record,
  the refusal under profiles, the start with `prompt=none`, the fall-back
  counters.
- The Me area and the management area carry the user interface (outside this
  repository); the customer provides the notice and the agreement.
- The operator guide says what a works-council agreement is expected to cover
  (purposes, a ban on evaluating working time and performance, the audit trail
  and the modes). That text is a template for the customer's lawyers, not legal
  advice.
- Tests: mode B refused without the basis; fall-back on `interaction_required`;
  no automatic attempt for an opted-out person; no loop; mode B and C refused
  under `kritis`.

## Open questions

1. **Which federation, which direction, and which default?** See the section
   above. Both directions are to be tried against a test tenant before mode B
   is accepted.
2. **Who confirms the basis for mode B,** and is the registry the place for it or
   the management area of the core (with the registry only checking a signed
   record)?
3. **Can the registry check that mode C is legitimate?** Probably not; then it is
   a documented switch of the customer.
4. **How long is the period without an automatic retry** after a fall-back?
5. **Does the customer's conditional access (compliant device, token protection)
   make `prompt=none` always fail in practice?** Not examined here; the documents
   read do not cover conditional access for delegated sign-in in detail.
6. **Are modes set per area or per installation?** The registry connects a person
   for classes, so per class is possible; the product decides.

## References

- Authorization code flow, `prompt`: https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow
- Refresh-token lifetimes by federation type: https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens
- User and administrator consent, assignment required:
  https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/user-admin-consent-overview
- Identifying a user by `oid` and `tid`:
  https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference
- ADR 0005, ADR 0006, ADR 0007, ADR 0009.
