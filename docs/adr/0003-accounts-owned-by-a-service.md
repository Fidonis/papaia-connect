# 0003: Accounts owned by a service account, and file protocols

Status: accepted
Date: 2026-12-18

## Context

A document ingester of the platform reads sources such as a Nextcloud, a
SharePoint library, an SMB share, an S3 bucket or an SFTP directory. It runs
on a schedule, for the company, not for one person. Until now it kept the
credentials of these sources in an encrypted file of its own, outside the
registry's key handling, rotation and journal.

The registry knew neither file protocols nor accounts without a person: an
account belonged to a person (`person:<subject>`) or a team
(`group:<group>`), and a service got credentials only for a person it acts
for, with her token or a running mandate ([ADR 0002](0002-hand-over-as-person.md)).
A company source has no such person, and naming an administrator as that
person would tie the source to one employee's mandate and departure.

Two consumers need a stable interface: the ingester fetches the credential of
a source once per run with its own service identity, and the management panel
lets an administrator pick such an account for a source.

## Decision

1. **File protocols.** `webdav`, `smb`, `s3` and `sftp` are protocols of a
   target. A WebDAV target names its server kind (`kind`: `nextcloud`,
   `owncloud` or `sharepoint`), so a service knows the dialect without
   guessing; every other protocol has none. The database enforces both.
   The account's `path` names the collection, share, bucket or directory.
2. **Credential fields.** Besides `password`, `token`, `client_secret` and
   `api_key` an account takes `private_key` and `passphrase` (SFTP with a
   key) and `secret_access_key` (S3; the access key id is the user name),
   within the existing limits of 8 fields of 4 KiB each.
3. **`tls` means an encrypted channel** of the protocol: HTTPS for WebDAV and
   S3, SMB 3 encryption for SMB, SSH for SFTP. The profile `kritis` keeps
   refusing a target without it.
4. **Owner `service:<service account>`.** An administrator (`connect-admin`)
   adds a company account owned by a service account
   (`POST /api/v1/service-owned/accounts`), lists such accounts with the
   service accounts that may own them (`GET`), and deletes one (`DELETE
   /api/v1/service-owned/accounts/{id}`). Only a service account the
   installation maps to its service in `CONNECT_SERVICE_CLIENTS` and that the
   kit's naming register lists for that service's module may own accounts.
   No route returns the credential, also not to the administrator.
5. **Read by the owner only.** The service calls with the token of that
   service account: `POST /api/v1/use/own/accounts` lists its accounts,
   `POST /api/v1/use/own` hands one over sealed for one call, exactly like
   `use_account`. The owner is taken from the token's client, never from the
   body. A token of another service account, of the same service or another
   one, is refused like a missing account (`CONNECT-NOT-ALLOWED`); a person's
   token and a gate acting as a person are refused (`CONNECT-FORBIDDEN`). The
   ways for persons' accounts (`/api/v1/me/*`, `/api/v1/use`) never reach a
   service-owned account. The sealed claims name `service:<service account>`
   as their `person`, so the client of this package opens them only when it
   was made for that service account.
6. **No mandate, no brake per person, the rest as before.** There is no person
   whose consent a mandate would record, and the brake against mass retrieval
   counts persons. A held service still gets nothing, the rate per service
   applies, the target must be approved, and every hand-over writes the
   journal entry `account.used` (actor: the service account, `by: owner`)
   and the audit row `use_own_account`; every refusal its audit row. A key
   change re-encrypts these accounts like every other.
7. **Separate operations** instead of an optional person on `use_account`:
   the rules of the person's way (consent, mandate, `CONNECT-CONSENT-MISSING`)
   stay unambiguous, and the catalog and the audit name the own reads apart.

8. **Profile `kritis`.** Accounts of a service are allowed there as well. Adding
   one needs one administrator, like any account; the four eyes of `kritis`
   apply to the target it sits on, which must be approved.

## Consequences

- A service that only reads its own accounts is named in
  `CONNECT_PERSON_TOKEN_SERVICES`. Its client is a service client, so its
  service is one persons may choose for their accounts (by default all of
  them); listed there and without a gate it never uses a person's account,
  because it has neither the person's token nor a mandate that counts.

- A service account must be registered in the kit for its module before it
  can own accounts; the registry refuses to start with an unregistered client
  in `CONNECT_SERVICE_CLIENTS`, as before.
- A credential is changed by adding the account anew and deleting the old
  one; the account id changes with it, so a consumer refers to the new id.
- `remove-person` leaves service-owned accounts alone; they end when an
  administrator deletes them.
- The exit export carries them with their owner and the server kind of a
  WebDAV target, without credentials.

## Addendum (2026-12-24): add-ons from a catalog, and removal

**Accounts of installed add-ons.** Decision 4 named the kit's naming register
as the only source of service accounts. An add-on installed from a catalog
brings names the kit cannot know; the platform core records them in its
installation register (`names-installation.json`), mounted read-only into the
registry. The registry reads it once, at start, and judges it as the core does
(regular file, no link, not writable by group or others, owned by root or by
the account that writes the core's files) and with the loader of papaia-kit; a
file that fails is refused as a whole and the registry does not start. A
service account of the add-on `acme` belongs to the service `acme` and to no
other; a service of the platform is never an add-on's, whatever the file says.
Gates stay clients of the platform. The rest of decision 4 to 8 applies
unchanged, with two limits:

- An add-on's service is never chosen for a person: an account added without a
  list of services gets those of the platform only. A choice gives the service
  a mandate, and code from a catalog gets one only when the person names it.
- A service fetches an account of its service account only while the account
  names that service. A service account name that passes from one add-on to
  another of the same catalog does not take the stored credentials along.

**Removal of an uninstalled service.** `remove-service <service>` removes the
accounts of its service accounts with their credentials, its bindings on the
accounts of persons and teams, its mandates and a hold on it, with one journal
entry and one audit row, in one transaction. It runs with the owner's login,
is a dry run unless confirmed and refuses a confirmed run while the
configuration still maps the service. Accounts of a service account name
their service (set when they are added and never changed), so the command
needs no list of accounts and no register; a reinstalled add-on of the same
name starts without them.

**The connection of a person to an add-on's service.** The rule that an add-on's
service is never chosen for a person concerns accounts added without a list of
services. The connection of a person to Microsoft 365 (ADR 0006) is the person's own,
explicit act: the person starts it, and the account it creates names the service
`m365-connect`. A further protection is a setting of the installation, not something
the code enforces: with the service listed in `CONNECT_PERSON_TOKEN_SERVICES` it never
receives the account of a person without that person's token. The setting is empty by
default, so the operator has to set it.
