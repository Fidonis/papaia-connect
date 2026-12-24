# 0006: The OAuth flow that connects a person to Microsoft 365

Status: proposed
Date: 2026-12-24

## Context

ADR 0005 proposes that the registry holds the refresh token of a person and
redeems it itself. Someone has to obtain that token first: the person agrees in
the browser, Microsoft returns an authorization code to the registry, and the
registry redeems it. This ADR fixes how, so that the token belongs to the person
who asked, to nobody else, and carries no more rights than the person gave.

What the documentation says and this ADR relies on (references at the end):

- The authorization code flow with PKCE is recommended for public and
  confidential clients alike; `state` is recommended against forged requests;
  `redirect_uri` must match a registered one exactly; a code lives about one
  minute; a confidential client authenticates the redemption with a secret or a
  signed assertion, and certificates are recommended.
- `prompt=none` returns `interaction_required` or `login_required` when the
  request cannot be completed silently.
- `oid` is the immutable identifier of the user in a tenant, `tid` the tenant;
  `oid` needs the `profile` scope. Microsoft says to identify a user by `sub` or
  `oid` alone (with `tid` for routing), never by name, e-mail address or
  `preferred_username`, which change and can be reused. A person has a different
  `oid` in every tenant.
- A client that asks for `offline_access` gets a refresh token. A refresh token
  sent to a redirect URI registered as `spa` expires after 24 hours; a redirect of
  the web kind is a confidential client's.
- User consent by non-administrators is possible only where the tenant allows it
  for the application and the permissions; an administrator can consent for the
  whole organisation and can require assignment of users to the application.

The registry has an API behind the platform's proxy and no pages of its own; a
person's browser reaches it only through the Me area and the proxy. The person
is known to the registry through the platform's identity provider (the
Keycloak subject), not through Microsoft.

## Decision

1. **A confidential client with a certificate.** The person application (ADR
   0005 decision 2) is a single-tenant application of the customer, registered
   with the redirect kind `web` and **never** `spa`, and authenticates every
   request to the token endpoint with a signed client assertion made inside the
   registry (ADR 0004 decision 5 for the format; its own key). No client secret
   exists. The assertion is built per request and never stored, as in ADR
   0004.

2. **Start, in two steps, so that the browser binding works on every
   installation.** Step one: `POST /api/v1/me/m365/connections` with the person's
   own token (never a service's) names the application and the scope classes
   wanted (decision 6) and returns a **start URL** with a one-time ticket of 256
   random bits that lives 60 seconds. The registry stores a pending record: the
   person's subject, the application, the scope classes, the ticket (hash only), a
   `state` and a `nonce` of 256 random bits each (hashes only for `state`), the
   PKCE `code_verifier` (43 to 128 characters of 256 random bits, kept sealed like
   a credential), a second secret for the browser (decision 4), the mode (ADR 0008)
   and an expiry of ten minutes. One pending record per person and application; a
   new start replaces the old one. The journal gets `m365.connect.started` with the
   application, the mode and the redirect URI used (the URI names no person).
   Step two: the interface sends the **browser** to the start URL (a top-level
   navigation, not a background request). The registry exchanges the ticket once,
   sets the cookie of decision 4 in that first-party response and answers a
   redirect to the authorization URL, which carries `response_type=code`,
   `code_challenge` with `S256`, `state`, `nonce`, `response_mode=query`, the exact
   redirect URI and the scopes. `plain` and `form_post` are never used (a
   `SameSite=Lax` cookie is not sent on a cross-site POST).

3. **Redirect URI.** One URI per application, fixed by the installation:
   `https://<public host of the registry>/api/v1/m365/connect/callback`, https
   only, no wildcard, no query, no fragment, never `localhost` except in the
   development stack. The registry compares the registered value and the value it
   sent as plain strings; there is no `redirect_uri` parameter of a caller. The
   customer registers exactly this URI. A second URI for another host is another
   application.

4. **Binding of the callback to the person.** The callback is a navigation of the
   browser and carries no bearer token. Three checks, all required:
   - the `state` finds a pending record that has not expired and is used at most
     once (the record is consumed in the same transaction that starts the
     redemption, so a replay finds nothing);
   - the browser presents the second secret of the record, set by the
     response to the start navigation (decision 2) as the cookie `__Host-m365-bind`
     with `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/` and no `Domain` (the
     `__Host-` prefix requires `Path=/`; a cookie with a narrower path is dropped
     by the browser), which the registry compares to the record. Without it the flow is refused. This is what stops **login CSRF**:
     an attacker who starts a flow in their own session and sends the link to a
     victim would otherwise connect the victim's Microsoft account to the
     attacker's person (RFC 6749 section 10.12);
   - after redemption, `tid` and `oid` of the signed id token are compared with
     what is expected for the person (decision 5).
   Because the cookie is set in a response to a navigation to the registry's own
   host, it is a first-party cookie whether or not that host is the host of the
   interface, and `SameSite=Lax` sends it on the top-level `GET` that brings the
   browser back from Microsoft. No installation precondition on hosts is needed;
   the registry's public host must be reachable by the person's browser, which the
   redirect URI requires anyway. The cookie is deleted at the callback.

5. **Which `tid` and `oid` are expected.** The id token is validated: signature
   against the key set of the sign-in service for the tenant of the application,
   issuer `https://login.microsoftonline.com/<tid>/v2.0`, audience the client id,
   the `nonce`, times; `tid` equals the tenant of the application. Then `oid` is
   compared with the expected one, in this order of preference:
   1. **A link from the identity provider.** If the platform's Keycloak knows the
      person as a federated identity of that Entra tenant (ADR 0008), the
      expected `oid` is the one of the link. The registry gets it through a
      claim of the person's own token or a read the installation allows; which of
      the two is open (open question 2).
   2. **A confirmation by the person** when no link exists: after the callback the
      registry holds the connection as `pending-confirm` and shows the person,
      through the Me area, the display name and the user principal name from the
      id token (for display only, never as a key), to confirm that this is their
      account. The first confirmed `oid` is then **fixed for the person**; a later
      connection with another `oid` is refused until an administrator clears it.
   No other source. Trust on first use without the browser binding of decision 4
   and without a confirmation is not allowed. **A confirmation by the person is
   weaker than a link:** it is given by the platform's person, so it protects
   against slips, not against someone who starts a flow in their own platform
   session and gets the target to sign in at Microsoft in the attacker's browser.
   That needs a deception of the target outside this flow and is named as a
   residual risk; mode B accepts only a link (ADR 0008). A mismatch is refused with the code
   `CONNECT-FORBIDDEN`, writes a journal entry without `oid` or `tid`, and
   deletes the pending record, the code and everything redeemed.

6. **Scopes: classes as a rule of the registry.** The application is given
   delegated permissions in classes; each class is a closed list in the registry,
   never typed by a caller. **A class limits what the registry hands out, not what
   a token can do:** Microsoft returns, for a resource, all permissions the person
   consented to for the application, so once a person has consented to a broad
   class, every Graph token for that person carries it (ADR 0005 decision 4).
   Consent is therefore asked for the classes a customer needs and no more, and
   the broad classes are marked in the table:

   | Class | Permissions (Microsoft Graph, delegated) | First asked |
   |---|---|---|
   | `base` | `openid`, `profile`, `offline_access`, `User.Read` | always |
   | `mail.read` | `Mail.Read` | with `base` in mode A |
   | `mail.shared.read` | `Mail.Read.Shared` (mail of other mailboxes the person may open) | on request; broad |
   | `mail.write` | `Mail.ReadWrite` (it also deletes: the add-on's positive list of operations is the limit) | on request |
   | `calendar.read`, `calendar.write` | `Calendars.Read`, `Calendars.ReadWrite` | on request |
   | `files.read` | `Files.Read.All` (every file the person can reach, including shared sites; `Files.Read` reaches the person's own files only) | on request; broad |

   `Mail.Send` and the directory are not in the table. They are added by a later
   ADR with their own review. A person is asked only for the classes of what
   they connect for; a further class is **another run of the flow** (incremental
   consent) with the classes already granted plus the new one, never a silent
   enlargement. The registry refuses a call for a class the grant was not given
   (ADR 0005 decision 4). The names of the permissions and whether one needs
   administrator consent are read from the customer's tenant when the
   application is checked; this ADR does not assume which do.

7. **Consent.** The tenant administrator grants consent for the application for
   the whole organisation, with the permissions of the classes the customer
   wants, and sets the application to require assignment of users or groups
   (ADR 0008). With that, a person sees no consent dialog in the normal case, and
   user consent for the application can be switched off in the tenant. Where the
   customer chooses user consent instead (mode A without administrator consent),
   the dialog is Microsoft's and the registry only receives the result. The
   registry never requests an administrator-restricted permission and never uses
   `prompt=consent`.

8. **Redemption.** The callback exchanges the code with the `code_verifier`, the
   same `redirect_uri` and a client assertion, over TLS to the token endpoint of
   the tenant named by the application (the `/{tenant}` path with that tenant's
   id, never `common` or `organizations`, so that an account of another tenant
   cannot come back) (ADR 0005 decision 7: one host, one
   path). On success it checks decision 5, stores the refresh token in the
   envelope and the grant row (state `active`, generation 1), journals
   `m365.grant.connected` with account, application, mode, scope classes and no
   identifier of the person's Microsoft account, and redirects the browser to the
   Me area with a fixed result word and nothing else in the URL. On any error it
   redirects with a fixed word, logs the Microsoft `error` code (a short token,
   not the description, which can name the person) and writes nothing else.
   The authorization code, the `state`, the verifier and every token are in no
   log, error text, audit row or metric.

9. **Errors from Microsoft on the authorization leg** (`access_denied`,
   `interaction_required`, `login_required`, `consent_required`,
   `unauthorized_client`) are shown to the person as a fixed text with the next
   step (retry, ask the administrator) and counted; none of them changes a
   grant.

10. **Guests (B2B) are not connected by default.** A guest's refresh tokens are
    not revoked in the resource tenant (they must be revoked in the home tenant),
    `revokeSignInSessions` does not revoke sessions of external users, and
    continuous access evaluation does not support guests. For a guest the deletion
    in the registry would be the only stop the customer holds. The registry
    therefore refuses a connection whose id token shows a guest (an `idp` claim that
    differs from the issuer; to be confirmed in a test tenant) and writes a refusal
    entry. An installation switch can allow guests; it is journalled and the
    operator guide states the three limits above. Default: no.

## Alternatives considered

- **A redirect to the add-on.** The add-on would then see the code, the verifier
  and the id token and would pass the first refresh token to the registry. It
  would not need new egress for the registry, but the registry's check of `tid`
  and `oid` would depend on the add-on's word, and the first token would pass
  through the component ADR 0005 keeps out of the chain. Rejected.
- **Trust the user principal name or the e-mail address to link a person.**
  Microsoft says both change and can be reused. Rejected.
- **Device code flow.** No browser redirect and no redirect URI, but it needs the
  person to enter a code at Microsoft and is the usual route of phishing of
  consent. Rejected.
- **A client secret.** Rejected, as in ADR 0004.
- **All scopes at once.** One consent, less friction; every person then carries
  every right and a compromised caller can use all of them. Rejected for classes.
- **Mode with `prompt=none` only.** See ADR 0008.

## Security considerations

- **Login CSRF and account substitution** are the main risks of this flow and are
  answered by decisions 4 and 5. `state` alone does not stop an attacker who
  starts the flow themselves; the browser secret and the expected `oid` do.
- **Phishing of the consent dialog.** The dialog is Microsoft's, for the
  customer's own single-tenant application. An attacker's own application with a
  similar name is a matter of the customer's consent policy (verified publishers,
  administrator consent), which this ADR names in the operator guide and does not
  control. A forged link to this flow starts with the person's own token and the
  browser secret, so it cannot be built by a third party.
- **Compromised add-on.** It does not take part in the flow. It can ask for a
  start only with a person's token, which it does not have for connecting (a gate
  exchange is for use, ADR 0002; the start route accepts a person's own token
  only).
- **Compromised workflow.** No role in the flow.
- **Malicious insider with operator rights.** Can change the redirect URI of an
  installation only by changing the application at Microsoft and in the registry's
  settings; the redirect URI used is journalled with every start (decision 2), so
  a changed host shows in the journal. Cannot complete a flow without a person's
  browser.
- **Stolen backup.** Pending records hold sealed verifiers and hashes of states
  and expire in ten minutes; the grant row holds personal data (ADR 0007).
- **Race.** One pending record per person and application, consumed once; a second
  callback with the same `state` finds nothing.
- **The id token as an unsigned object on refresh.** Not used for decisions after
  connection; only the one of the code redemption, which is signed and validated,
  decides.

## Consequences

- To build: the pending table, the start route, the callback route (outside the
  bearer authentication, with its own limits and no CORS), the JWKS fetch with a
  cache and a bound on its size, the id token validation, the classes table, the
  catalog entries for the new routes.
- The Me area gets a call that obtains the start URL, a navigation to it, and a
  page for the result word (outside this repository).
- The customer registers one redirect URI and, if it wants no dialog, grants
  consent for the organisation and requires assignment.
- Tests: a callback without the browser secret, with a used or foreign `state`,
  with another `oid`, another `tid`, a wrong `nonce`, an expired id token, an
  expired pending record, a redirect URI that differs by a character, and a
  start with a service's token are all refused and leave no grant; the verifier,
  code and tokens are in no log.

## Open questions

1. **Does the platform's proxy serve the registry's public host and path to a
   browser** (the start navigation and the callback)? Expected yes; the redirect
   URI needs it.
2. **Where does the expected `oid` come from** when the identity provider knows
   the link: a claim in the person's token, or a read of the identity provider?
   Depends on the federation (ADR 0008).
3. **Is the id token of the code redemption signed with a key set the registry can
   fetch from the one host,** and does the egress of ADR 0005 decision 7 cover that
   path? Expected yes; not yet shown.
4. **Which of the permission classes need administrator consent** in a customer's
   tenant, and which does the customer want to allow? Read at set-up.
5. **Does the id token of a guest carry an `idp` that differs from the issuer?**
   Documented for the claim; to be confirmed.
6. **Do refresh and id token of a federated person look the same** as those of a
   cloud-only person? The refresh-token page lists lifetimes by federation type;
   for confidential clients all are 90 days except e-mail one-time passcodes (24
   hours). Not tried here.

## References

- Authorization code flow, PKCE, `state`, `prompt`, redirect URI, certificate
  credentials: https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow
- Id token claims (`tid`, `oid`, `sub`):
  https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference
- User and administrator consent:
  https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/user-admin-consent-overview
- Refresh tokens (guests, revocation): https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens
- Scopes and consent per resource: https://learn.microsoft.com/en-us/entra/msal/javascript/browser/resources-and-scopes
- Cookie prefixes: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie
- RFC 6749 (OAuth 2.0), section 10.12; RFC 7636 (PKCE); RFC 7523 (assertions);
  RFC 9700 (OAuth 2.0 security best current practice).
- ADR 0002, ADR 0004 (decision 5), ADR 0005, ADR 0008.
