# Microsoft-365-Anwendungen, Konten, Kontingent und Sperre

Das Ziel `m365` gibt dem Dienst `m365` für die Verbindung zu Microsoft 365 eine
kurzlebige, signierte **Client-Zusicherung** (Client Assertion) statt eines
Passworts. Das Register hält keinen Zugangscode des Kunden und spricht nie mit
Microsoft: Die Zusicherung löst der Dienst selbst bei Entra ein. Die Schlüssel
und die Zeremonie stehen in `signaturschluessel.md`.

## Einrichten, in dieser Reihenfolge

1. **Ziel anlegen und freigeben** (Protokoll `m365`, Host
   `login.microsoftonline.com`, Port 443, TLS). Freigabe wie bei jedem Ziel
   (`vier-augen.md`). Die Klasse `max_class` setzt die Verwaltung; empfohlen ist
   die höchste.
2. **Anwendung anlegen** (`connect-admin`):
   `POST /api/v1/m365/applications` mit `tenant_id`, `client_id` und `target`
   (und optional `assertion_format`: `PS256`, Standard, oder `RS256`). Mandant und
   Client-ID sind nicht geheim. Eine andere Client-ID oder ein anderer Mandant ist
   eine andere Anwendung mit eigenem Schlüssel und Zertifikat.
   `GET /api/v1/m365/applications` listet sie. Das Format ändert
   `PATCH /api/v1/m365/applications/{id}`.
3. **Schlüssel und Zertifikat** mit `m365-key create`, `certificate`,
   `activate` (siehe `signaturschluessel.md`); das Zertifikat lädt der Kunde in
   seiner Entra-Anwendung hoch.
4. **Konto anlegen** (`connect-admin`): `POST /api/v1/service-owned/accounts` mit
   `service_account` (`svc-m365-graph`), `target`, `label`, `application` und
   `resources` (JSON-Text, die vom Kunden freigegebenen Postfächer, höchstens
   15 KiB). Ein `secret`, `client_secret` oder `private_key` wird abgelehnt: das
   Konto hat keine Zugangsdaten. Das Dienstkonto muss dem Dienst `m365`
   zugeordnet sein (`CONNECT_SERVICE_CLIENTS`, `CONNECT_PERSON_TOKEN_SERVICES`,
   siehe `konten-fuer-dienste.md`). `resources` und `label` ändert
   `PATCH /api/v1/service-owned/accounts/{id}` an Ort und Stelle.
5. **Umgebung des Dienstes** (siehe `.env.example`): Anbieter des
   Schlüsseldienstes, `CONNECT_M365_SIGN_TOKEN_FILE`, `PAPAIA_HALT_DIR`. Dann
   neu starten; der Dienst baut den Schlüsselzugang auf, sobald eine Anwendung
   existiert.

## Wer eine Zusicherung bekommt

Nur das Dienstkonto, dem das Konto gehört (`svc-m365-graph` für den Dienst
`m365`), mit seinem Dienst-Token. Nie eine Person, nie ein anderes Dienstkonto
(`CONNECT-FORBIDDEN` bzw. `CONNECT-NOT-ALLOWED`). Der Aufrufer bestimmt weder
Zielgruppe (`aud`), Aussteller, Betreff, Laufzeit noch Format, sondern nur,
**welches** seiner Konten: Der Aufruf `POST /api/v1/use/own` nimmt nur `account`,
`public_key` und `client_nonce`; jedes weitere Feld ergibt 422.

Die Zusicherung gilt zwei Minuten, die versiegelten Angaben eine. Jede
Wiederholung signiert neu und zählt.

## Ablehnungen

| Code | HTTP | Bedeutung |
|---|---|---|
| `CONNECT-UNAUTHENTICATED` | 401 | kein oder ungültiges Dienst-Token |
| `CONNECT-FORBIDDEN` | 403 | eine Person ruft auf |
| `CONNECT-NOT-ALLOWED` | 403 | das Konto gehört nicht dem Aufrufer oder es gibt es nicht |
| `CONNECT-INVALID` | 422 | unbekanntes Feld im Aufruf, unbrauchbarer Empfängerschlüssel |
| `CONNECT-RATE` | 429 | Rate überschritten; `Retry-After` nennt die Wartezeit |
| `CONNECT-SERVICE-HELD` | 429 | der Dienst ist gesperrt (von Hand oder durch die Obergrenze) |
| `CONNECT-KEYS` | 503 | kein aktiver Schlüssel, Zertifikat abgelaufen, Schlüsseldienst gestört oder Schlüsselprüfung gescheitert, Signierung nicht aufgebaut |
| `PK-HALT-001` | 503 | der Plattform-Halt ist eingeschaltet (oder der Halt-Ordner fehlt) |

Jede Ablehnung zu einem bekannten Konto steht als Eintrag `m365.assertion.refused`
im Journal (Code, Konto, Dienstkonto, soweit bekannt Anwendung, `jti`, Schlüssel
und Version; kein Freitext, keine Zusicherung). Das ist eine Zeile je
abgelehnten Aufruf; die Menge begrenzt nur die Rate der API (100 Stoß, 50 je
Sekunde). Ein Aufruf zu einem unbekannten Konto wird nicht festgehalten.

## Kontingent

Jeder Versuch zu signieren zählt, auch ein fehlgeschlagener (Schlüsseldienst
gestört): Der Zähler wird festgeschrieben, bevor der Schlüsseldienst gefragt
wird. Abgelehnte Aufrufe vor der Signatur (falscher Aufrufer, gesperrt, Halt,
kein Schlüssel) zählen nicht.

| Grenze | Fenster | Standard | `kritis` |
|---|---|---|---|
| Rate je Anwendung | 60 s | 30 | 10 |
| Rate je Aufrufer | 60 s | 60 | 20 |
| Obergrenze je Anwendung | 1 h | 600 | 200 |
| Obergrenze je Aufrufer | 1 h | 1200 | 400 |

Variablen: `CONNECT_M365_RATE_APPLICATION`, `CONNECT_M365_RATE_CALLER`,
`CONNECT_M365_CEILING_APPLICATION`, `CONNECT_M365_CEILING_CALLER`. Unter `kritis`
sind die Werte zugleich das Maximum; ein höherer Wert verhindert den Start (sobald es eine Anwendung gibt).

Die Rate lehnt ab (`CONNECT-RATE`). Die **Obergrenze sperrt den Dienst von
selbst**: Eintrag `service.held` im Journal, danach `CONNECT-SERVICE-HELD`. Die
Sperre trifft den Dienst `m365` für **alle** Anwendungen der Installation, also
die ganze Verbindung zu Microsoft 365 des Kunden. Der Dienst bekommt dann keinen
neuen Zugriffstoken; Lesen und Entwürfe enden, sobald seine zwischengespeicherten
Tokens ablaufen. Nur eine Person mit `connect-admin` hebt sie auf
(`POST /api/v1/services/m365/release`); die Freigabe beginnt ein neues Zählfenster
(Journal: `quota_reset`). Legen Sie fest, wer das ist, und überwachen Sie die
Ablehnungen durch die Rate, bevor die Obergrenze greift.

Die Zählung steht in der Datenbank und gilt für alle Instanzen und über
Neustarts.

## Sperre von Hand

`POST /api/v1/services/m365/hold` (`connect-admin`, nur eine Person) sperrt den
Dienst mit dem Grund `operator`. Die Sperre hält über Neustarts und gilt auf jeder
Instanz. Sie ruft eine schon ausgegebene Zusicherung nicht zurück und ist kein
Widerruf bei Microsoft: Dazu muss der Kunde das Zertifikat entfernen. Wer den
Befehl `papaia-ctl m365 lock` an diese Route bindet, ist offen (ADR 0004,
Offene Frage 3).

## Plattform-Halt

Ist der Halt der Plattform eingeschaltet (`halt.json` mit `"active": true` im
Ordner `PAPAIA_HALT_DIR`), gibt das Register keine Zusicherung aus
(`PK-HALT-001`, 503; Journal-Eintrag). Ein fehlender oder unlesbarer Ordner zählt
als Halt. Der Ordner wird nur gelesen, wenn das Ziel `m365` benutzt wird.

## Nachvollziehen

- `account.used` (Journal): je Signatur ein Eintrag mit Konto, Dienst, Anwendung,
  `jti`, Schlüsselname und -version, Verfahren. Keine Zusicherung, keine Signatur,
  kein Mandant, kein Postfach.
- Der Dienst `m365` liest `jti` und Zeit seiner eigenen Signaturen über
  `POST /api/v1/use/own/signatures` und vergleicht sie mit seinen Entscheidungen.
- Metriken unter `/metrics`: `connect_m365_signing_configured`,
  `connect_m365_assertions_handed_total`, `connect_m365_refusals_total{code}`,
  `connect_m365_key_service_failures_total`, `connect_m365_key_check_failures_total`,
  `connect_m365_key_check_ok`, `connect_m365_token_renew_failures_total`,
  `connect_m365_token_ttl_seconds`, `connect_m365_certificate_days_left{application}`.
  Beispielregeln: `deploy/alerts/m365.rules.yaml`.
- Keine Zusicherung und kein Token erscheint in Log, Fehlertext, Journal oder
  Metrik.

## Was eine Zusicherung wert ist

Sie ist ein Inhaber-Token ohne Bindung: Wer sie in ihren zwei Minuten besitzt,
löst sie von überall ein und erhält einen Zugriffstoken für dessen ganze
Laufzeit (meist etwa eine Stunde). Das Kontingent erkennt und stoppt einen
Dienst, der zu oft fragt; es begrenzt nicht den Schaden einer einzelnen
Zusicherung. Schalten Sie an den Audit-Geräten des Schlüsseldienstes kein
`log_raw` ein.
