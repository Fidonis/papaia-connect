# Konten für Dienste (Dokumentquellen)

Ein Dienst der Plattform, etwa ein Dienst, der Dokumente für die Suche
einliest, braucht Zugänge zu Quellen der Firma: eine Nextcloud, eine
SharePoint-Bibliothek, eine Windows-Freigabe (SMB), einen S3-Speicher oder ein
SFTP-Verzeichnis. Diese Zugänge gehören keiner Person, sondern dem Dienstkonto
des Dienstes (`service:<Dienstkonto>`). Nur dieses Dienstkonto erhält die
Zugangsdaten, versiegelt für einen Aufruf; niemand kann sie einsehen, auch die
Verwaltung nicht.

## Voraussetzungen

- Das Dienstkonto ist im Namensregister von papaia-kit für das Modul des
  Dienstes eingetragen (`svc-<Modul>-<Zweck>`) und in
  `CONNECT_SERVICE_CLIENTS` dem Dienst zugeordnet. Sonst startet das Register
  nicht bzw. nimmt das Dienstkonto nicht als Eigentümer an.
- **Add-ons aus einem Katalog** stehen nicht im Register von papaia-kit. Ihre
  Namen hält der Core im Installationsregister (`names-installation.json`,
  nur lesbar unter `/etc/papaia/names` eingebunden). Das Dienstkonto eines
  Add-ons `acme` lässt sich nur dem Dienst `acme` zuordnen
  (`CONNECT_SERVICE_CLIENTS=svc-acme-sync=acme`; für das Add-on `m365-connect`:
  `svc-m365-connect-graph=m365-connect`). Das Register liest die Datei
  beim Start: eine reguläre Datei, kein Link, nicht für Gruppe oder andere
  schreibbar, Eigentümer root oder das Konto, das die Dateien des Core
  schreibt. Eine Datei, die das nicht erfüllt oder die der Kit ablehnt
  (Token-Tausch, Name oder Modul der Plattform), wird als Ganzes abgelehnt und
  das Register startet nicht. Änderungen wirken erst nach einem Neustart.
  Den Dienst eines Add-ons wählen Konten von Personen nie von selbst: Ein
  Konto ohne Angabe der Dienste erhält nur die Dienste der Plattform, ein
  Add-on also nur dort eine Vollmacht, wo die Person es nennt. Ein Zugang eines
  Dienstkontos bleibt bei dem Dienst, für den er angelegt wurde; geht das
  Dienstkonto später an ein anderes Add-on über, erhält dieses die
  gespeicherten Zugangsdaten nicht.
- Der Dienst steht zusätzlich in `CONNECT_PERSON_TOKEN_SERVICES`. Sonst kann
  er an Konten von Personen ausgewählt werden (ein Dienst der Plattform
  standardmäßig, der eines Add-ons auf Wahl der Person) und sie über eine
  Vollmacht nutzen. Mit dieser Einstellung und ohne Gate erhält er nie das
  Konto einer Person, nur seine eigenen.
- Das Ziel ist eingerichtet und freigegeben (Protokoll `webdav` mit Art
  `nextcloud`, `owncloud` oder `sharepoint`, `smb`, `s3` oder `sftp`).

## Konto anlegen

Eine Person mit der Rolle `connect-admin` legt das Konto an:

```http
POST /api/v1/service-owned/accounts
{"service_account": "svc-rag-ingest", "target": "<Ziel-ID>", "label": "Dokumente",
 "username": "ingest", "path": "/remote.php/dav/files/ingest/Dokumente",
 "secret": {"password": "…"}}
```

Felder der Zugangsdaten: `password`, `token`, `client_secret`, `api_key`,
`private_key` mit `passphrase` (SFTP mit Schlüssel), `secret_access_key` (S3;
die Access-Key-ID ist der Benutzername). `path` nennt Sammlung, Freigabe,
Bucket oder Verzeichnis.

`GET /api/v1/service-owned/accounts` listet die Konten der Dienste und die
Dienstkonten, die Konten besitzen dürfen; die Verwaltungsoberfläche bietet sie
daraus zur Auswahl an. Die Antwort enthält nie Zugangsdaten.

## Zugangsdaten wechseln

Ein neues Passwort oder ein neuer Schlüssel ist ein neues Konto:

1. Neues Konto mit den neuen Zugangsdaten anlegen.
2. Den Dienst auf die neue Konto-ID umstellen.
3. Altes Konto löschen: `DELETE /api/v1/service-owned/accounts/<ID>`.

Der Schlüsseltausch (`rotate-keys`, siehe [Schlüsseltausch](schluesseltausch.md))
verschlüsselt diese Konten wie alle anderen neu; dafür ist nichts weiter zu tun.

## Nachvollziehen und Ablehnungen

- Jede Übergabe steht im Journal (`account.used`, handelnd: das Dienstkonto,
  `by: owner`) und im Audit (Vorgang `use_own_account`) mit der
  Korrelationskennung des Laufs. Jede Ablehnung steht im Audit mit ihrem Code.
- `CONNECT-NOT-ALLOWED`: Das Konto gehört einem anderen Dienstkonto oder
  existiert nicht.
- `CONNECT-FORBIDDEN`: Der Aufruf kam nicht mit dem Token eines Dienstkontos
  (etwa mit dem Token einer Person).
- `CONNECT-TARGET-NOT-APPROVED`: Die Freigabe des Ziels wurde zurückgezogen.
- `CONNECT-SERVICE-HELD`: Der Dienst ist angehalten; `connect-admin` gibt ihn
  frei.

Konten für das Ziel `m365` haben keine Zugangsdaten und liefern eine signierte
Zusicherung; sie sind in `microsoft-365-anwendungen.md` beschrieben.

Eine Vollmacht wie bei den Konten von Personen gibt es hier nicht, weil keine
Person beteiligt ist. `remove-person` lässt diese Konten unberührt.
