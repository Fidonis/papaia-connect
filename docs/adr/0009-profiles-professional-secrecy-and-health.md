# 0009: Stricter defaults for professional secrecy and health data

Status: proposed
Date: 2026-12-24

## Context

Some customers hold data the law protects beyond the ordinary: lawyers, tax
advisers, notaries and doctors are bound to secrecy by their profession, and
clinics and practices handle health data, a special category of personal data.
Mail and calendars of such a customer are exactly the data the connection to
Microsoft 365 brings in. ADR 0004 and ADR 0005 give the connection its technical
limits; this ADR asks what a customer of this kind is to get **by default**, and
who sets and enforces each switch.

This ADR can cite less than the others. What is evidenced in the repositories
read:

- **One security profile for the installation.** `PAPAIA_SECURITY_PROFILE` has
  the values `standard` and `kritis`, is defined in one place in the core, and any
  other value stops the render; the core's ADR 0022 rejects a switch per module
  and a second variable for the same concern. Connect reads the profile
  (`profile_of`, `main.py`) and tightens: mandates of at most 30 days, key
  provider `pkcs11` only, `https` for the key service, narrower quota.
- **A scale of data classes** shared by every module: `public`, `internal`,
  `partner_contact`, `personal`, `employee`, `confidential`, `special`,
  `professional_secret` (`model.py` here; the kit's scale). Each target of the
  registry has a `max_class`. The core's ADR 0031 gives every model route in the
  gateway a ceiling class and refuses requests above it; the default ceiling is
  `internal`, so without the operator's decision nothing above reaches any model;
  a hosted test model is capped at `internal`.
- **The gateway already keeps no message content.** Message logging is off, prompts
  are not stored in spend logs, key and user details are redacted, and the render
  refuses settings that print request bodies to a log (`model-gateway.md`).
- **The add-on's decision 22** (ADR 0001 of the add-on, proposed): content of
  Microsoft 365 has the highest data class by default and reaches only models
  inside the installation.
- **Four eyes.** `approvals.four_eyes` is always on under `kritis` (core ADR
  0029, which mentions it); the role `papaia-confirm` is the second person (`model.py`).
- The data-processing records of the core already name "professional secrecy" as
  a column (`docs/de/datenschutz/vvt/kern.md`), meaning a data category.

What is **not** evidenced and appears below only as a proposal or an open
question: a profile named for professional secrecy or for health data (there is
none in the core), a mapping from sensitivity labels of messages to classes (the
add-on's ADR 0001 says the label of a message is not shown to be readable),
"client context" for firms with several clients (a backlog item, no repository
holds it), and role-limited inspection of workflow run data (a matter of the flow
module).

## Decision

1. **Two concerns, not one more value of the same enum.** A clinic is often both
   critical infrastructure and a health-data holder; one variable with the values
   `standard`, `kritis`, `secrecy` and `health` cannot say both. The proposal is
   that the **security profile** (`standard`, `kritis`: technical hardening) stays
   as it is and a **data profile** (`standard`, `professional-secrecy`, `health`)
   is a second setting of the installation, defined in the same place in the core,
   with the two combinable. This conflicts with ADR 0022's "one variable"; the
   reason in that ADR was that two variables for TLS can contradict each other,
   which two independent concerns cannot. The decision is the core's and humans'
   (open question 1). **Everything below is written for the data profile and
   assumes it exists with these names;** if the core decides otherwise only the
   names change.

2. **What a data profile sets, by owner.**

   | Switch | Owner | Where it can be enforced | Evidence |
   |---|---|---|---|
   | Content of Microsoft 365 is class `professional_secret` (secrecy) or `special` (health) | core and add-on | the add-on labels what it returns; the gateway refuses routes with a lower ceiling | ADR 0031 of the core; add-on ADR 0001 decision 22 |
   | Only models inside the installation | core | operator sets route ceilings; the profile requires them and refuses a route with an external backend | ADR 0031 (default `internal`, hosted test model capped) |
   | No message content in model logs | core | already so; the profile pins it and refuses an override | `model-gateway.md` |
   | Mode C is refused | registry | start of a flow, setting of a mode | this ADR, ADR 0008 |
   | Mode B only with an agreement with the employee representatives (health) and with the first notice (both) | registry records, core shows | ADR 0008 decision 3 | this ADR |
   | Person accounts are never used without the person | registry | `m365` stays in `CONNECT_PERSON_TOKEN_SERVICES` | ADR 0005 decision 5 |
   | Shorter maximum age of a connection | registry | ADR 0007 decision 8; proposal: 90 days for both, 30 under `kritis` | pattern of ADR 0002 |
   | Sending needs a second person or the sender's confirmation | add-on and flow | `papaia-confirm` exists; the add-on has no send yet | not evidenced for this connection |
   | Messages carrying a blocked label do not go to models | add-on | needs the label of a message | not evidenced; open question 3 |
   | Run data of workflows is visible to named roles only (health) | flow module | not this repository | not evidenced |
   | Evaluation of calendars and Teams in the chat only with an agreement (health) | core and add-on | the chat tools | not evidenced |
   | Several clients (secrecy) | core | "client context" | not evidenced; named as a prerequisite for some customers, not a repository fact |

3. **What the registry does under a data profile.** Only what it owns:
   - it refuses a start of mode C and, for the health profile, a start of mode B
     without the recorded agreement;
   - it refuses to approve a target `m365` whose `max_class` is below the profile's
     class, and refuses to start a flow to a target without it (the target's
     highest class is a number the administrator sets today; the check is new);
   - it keeps person accounts out of mandates (already so);
   - it applies the shorter maximum age;
   - it writes the profile into the journal facts of connect, refuse and revoke
     events, as a word, so that an auditor can see under which profile a connection
     was made;
   - it adds nothing to what the journal stores about persons: still no `oid`,
     `tid`, name or address.
   The registry does **not** choose models, does not read content, does not know
   labels or clients, and does not decide who sees run data.

4. **What the core does** (outside this repository, for the humans who decide):
   defines the data profile, passes it to the registry, the add-on and the flow
   module, refuses an installation that sets a profile and a route with a lower
   ceiling, and shows in the management area what a profile changes. **What the
   add-on does:** sets the class of what it returns, filters by label once labels
   are readable, keeps the audit of person calls, and sends only with a
   confirmation.

5. **Defaults, not locks.** A customer can tighten more; it cannot loosen below
   the profile with a setting in the registry. Loosening is a change of the
   profile, journalled in the core.

6. **Audit under a data profile.** Every person call is already in the registry's
   journal (`account.used`, with the person and the service) and in the add-on's
   audit. The profile adds that both are kept at least as long as the customer's
   record-keeping duty (a customer value) and that, for health, the audit of the
   add-on records which person read which mailbox's mail (identifiers of the
   mailbox as the add-on already keeps them, never content). Whether the journal's
   retention, which cannot erase single entries, is compatible with a request for
   erasure of a person's data is the controller's call and is answered in the
   operator guide the way ADR 0004 decision 10 does.

## Alternatives considered

- **One enum with more values.** Smallest change in the core; cannot express a
  clinic that is both. Rejected in this proposal, left to the core.
- **Per-module switches.** Rejected by the core's ADR 0022.
- **No profile; the operator sets each switch.** Every installation of this kind
  would make the same choices, and one omission would be a leak. Rejected.
- **Treat all Microsoft 365 content as `special` or `professional_secret`.** Safe,
  and it blocks every hosted model for every customer. The add-on already marks
  content with the highest class by default; the profile makes it a guarantee, not
  a default for these customers only.
- **Enforce the profile in the registry only.** The registry cannot see models or
  content. Rejected; it enforces what it owns.

## Security considerations

- **Compromised add-on.** The profile does not stop it from reading what a person
  may read; the class and the model ceiling decide where that content may go
  afterwards, in the gateway, which does not depend on the add-on's honesty.
  Content that the add-on mislabels as lower class can reach a model with a
  lower ceiling only if the operator has set one; the default ceiling is
  `internal`, which stops it.
- **Compromised workflow.** Content goes only to models whose ceiling is at or
  above its class; run data is visible by role (the flow module).
- **Malicious insider with operator rights.** Can loosen a profile or a route
  ceiling. The change is a journalled change of configuration; under `kritis`
  the four-eyes setting applies to approvals. Nothing here prevents an insider
  with host access.
- **Stolen backup.** Holds envelopes (no usable token without the provider) and
  grant rows with `oid`; for these customers the grant data is health or
  secrecy-adjacent data, so the retention of backups is the controller's and is
  stated in the operator guide.
- **Race on rotation.** No change from ADR 0007.
- **Phishing of the consent dialog.** For these customers the administrator's
  consent for the organisation, user consent off and assignment required are the
  recommended settings (ADR 0006 decision 7, ADR 0008 decision 3).

## Consequences

- No code is required for the proposal to be discussed. If accepted: the registry
  gets a reader of the data profile, three refusals, the shorter age and the
  profile word in journal facts; the core gets the definition; the add-on and the
  flow module get their own ADRs.
- Customers with a data profile are not served by this connection until the add-on
  has a readable label (or the customer accepts that none exists), "client
  context" exists where needed, and the flow module's inspection rule exists. That
  is a gate for the product, not a decision of this ADR.
- Tests (registry): mode C and mode B without the basis are refused under each
  profile; a target below the profile's class is not approved or not used; the
  profile word appears in the facts; person accounts stay out of mandates.

## Open questions

1. **One security profile with more values, or a second setting?** Core decision.
   If the first, `kritis` and a data profile cannot be combined, which excludes
   clinics that are both.
2. **Is health data class `special` and professional secrecy `professional_secret`
   in every case?** The names exist in the scale; the mapping is the author's
   reading.
3. **Where does the label of a message come from?** Not shown in Graph v1.0 by the
   add-on's ADR 0001 (its open question 2). Without it a "blocked label" has no
   effect.
4. **What is "client context"** and who builds it?
5. **Which maximum age for person connections under each profile?** Proposed 90
   days; the customer may want less.
6. **Does the registry refuse a target with too low a `max_class`,** or only warn?
   Refusing can break existing installations; the check would apply to new
   targets and to starting a flow.
7. **How does a data profile combine with mode B?** For health data only with an
   agreement is proposed; the legal view is the customer's and outside this ADR.
8. **Which duties of record-keeping and retention apply** to the journal and the
   audit for these customers? A matter for the customer's counsel.

## References

- Core ADR 0022 (one security profile), ADR 0031 (data class per model route),
  `docs/model-gateway.md`, ADR 0029 (four eyes).
- ADR 0002 (the `kritis` pattern for mandates), ADR 0004 decision 10, ADR 0005,
  ADR 0006, ADR 0007, ADR 0008; ADR 0001 of the add-on, decision 22 and open
  question 2.
- Microsoft, for the consent settings named here:
  https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/user-admin-consent-overview
