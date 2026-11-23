# 0002: Hand-over of credentials as the person

Status: proposed
Date: 2026-11-22

## Context

A service of the platform (Flow, the assistant, later Studio) uses an account
that a person stored in the registry. The registry has to decide for whom the
service is working, because an account may only be used within the rights of
its owner (PLT-53). Two situations occur:

- The person works with the service right now (a conversation, a test run).
  The service can bring a token of the person.
- The service works without the person (a scheduled or triggered run). There
  is no token of the person, only the service's own.

A service that names the person in the request body could name anyone. The
person's original sign-in token is meant for the service, not for the
registry, and forwarding it would let every service replay it elsewhere.

## Decision

The registry knows three kinds of caller, told apart only by the client the
token was issued to (`azp`) after signature, issuer, audience and expiry are
verified (`auth.py`, `TokenVerifier`):

1. **Person** (`azp` in the person clients): the person's own token with its
   groups and realm roles. Lists and changes the person's own accounts,
   mandates and uses. A person token can never fetch credentials.
2. **Service** (`azp` in the service clients): the service's own token. The
   service names the person in the request. The client must be a service
   account of the service's module in the kit's naming register; journal
   and audit name the service by it.
3. **Delegated, "as the person"** (`azp` in `CONNECTIONS_DELEGATE_CLIENTS`,
   `gate=service`): the service's gate exchanges the person's standing grant
   for a token whose only audience is the registry. The person is the token's
   `sub`; a person named in the body must be empty or the same, otherwise the
   call is refused (`CONNECTIONS-FORBIDDEN`). A token with any further
   audience is refused.

Every use checks, for each kind alike: the account belongs to the person (or
to a group the person's last verified token named), the person chose this
service for the account, the target is approved, and the service is not held
by the brake. The registry never trusts a group named by a service.

**Without the person's token a service needs a mandate.** Choosing a service
for an account creates one. It ends after `CONNECTIONS_MANDATE_DAYS` (0: no
end) unless the person is active: a call with the person's own token, or a
use as the person, renews it. The person lists and ends mandates under
`/api/v1/me/mandates`; ending keeps the service chosen, so the service can go
on working with the person present. An ended mandate is recorded as ended
(`mandates.ended_at`) and is never renewed by the person's activity; only
removing the service and choosing it again gives a new mandate. A missing mandate is refused with
`CONNECTIONS-CONSENT-MISSING`, which is only told apart from
`CONNECTIONS-NOT-ALLOWED` once the person owns the account and chose the
service.

**Services that never work without the person** are listed in
`CONNECTIONS_PERSON_TOKEN_SERVICES`; for them a mandate does not count.

**Profile `kritis`:** a mandate ends within 30 days at most (default 30), and
every service with a gate in `CONNECTIONS_DELEGATE_CLIENTS` is added to the
services that never work without the person's token.

Each hand-over is recorded in the journal (`account.used` with service,
account, person and `by`: `person-token` or `service`; the entry names the
person for a delegated use, else the registered service account) and in the audit
(`use_account`, subject the person for a delegated call, the token's client
as `azp`). The person sees it under `GET /api/v1/me/uses`.

## Alternatives considered

- **Trust the person named by the service in every case.** Simple, but a
  compromised service could use any person's account; the brake would only
  limit the number. Rejected; kept only as "service" kind behind a mandate.
- **Always require the person's token.** Excludes every run without the
  person, which is the main use of Flow. Rejected as default; available per
  service (`CONNECTIONS_PERSON_TOKEN_SERVICES`) and enforced under `kritis`
  for services with a gate.
- **Forward the person's sign-in token to the registry.** Its audience is
  the service; accepting it would let any service replay it against the
  registry and others. Rejected in favour of token exchange to a token for
  the registry alone.

## Consequences

- Each service that wants to work as the person needs a gate client in the
  identity provider with token exchange to the audience `papaia-connections`,
  and an entry in `CONNECTIONS_DELEGATE_CLIENTS`.
- A person who never comes back loses unattended use after the mandate
  period; the service gets `CONNECTIONS-CONSENT-MISSING` and can tell the
  person why.
- Covered by `tests/test_auth.py` (three caller kinds, refusal of other
  tokens), `tests/test_registry.py` (mandates, renewal, ending, person token
  without mandate), `tests/test_api.py` (a person token cannot fetch
  credentials; listing and ending mandates) and `tests/test_main.py`
  (mandate days and person-token services per profile).
