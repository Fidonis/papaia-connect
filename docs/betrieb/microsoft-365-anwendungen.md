# Microsoft-365-Anwendungen, Konten, Kontingent und Sperre

Das Ziel `m365` gibt dem Dienst `m365` für die Verbindung zu Microsoft 365 eine
kurzlebige, signierte **Client-Zusicherung** (Client Assertion) statt eines
Passworts. Das Register hält keinen Zugangscode des Kunden und spricht nie mit
Microsoft: Die Zusicherung löst der Dienst selbst bei Entra ein. Die Schlüssel
und die Zeremonie stehen in `signaturschluessel.md`.

## Voraussetzung: das Kit kennt das Dienstkonto

Der Client `svc-m365-graph` darf erst in `CONNECT_SERVICE_CLIENTS` eingetragen
werden, wenn das Kit ihn im Namensregister führt (Eigentümer `papaia-m365`).
Vorher weist das Register den Eintrag ab und **der ganze Dienst startet nicht**;
trägt man ihn nicht ein, bekommt das Add-on 401. Die Tests ersetzen den
Registereintrag, eine echte Installation kann das nicht.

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

## Schnittstelle der Übergabe und Ablehnungen

`POST /api/v1/use/own`, Header `Authorization: Bearer <Dienst-Token>`. Das Token
kommt aus dem Identitätsdienst für den Client `svc-m365-graph` und nennt das
Register als **einzige** Zielgruppe (`aud`); ein Token mit weiteren Zielgruppen
wird für `m365` nicht angenommen. Body genau `{"account", "public_key",
"client_nonce"}` (jedes weitere Feld und jeder doppelte Schlüssel: 422); pro
Aufruf ein frischer Empfängerschlüssel und eine frische Nonce. Antwort 200:
`reference`, `sealed` und die Kontoangaben; geöffnet ergibt `sealed` die Werte
`client_assertion`, `client_id`, `tenant_id`, `cloud`, `resources`.

| Code | HTTP | `retryable` | Verhalten des Aufrufers |
|---|---|---|---|
| `CONNECT-UNAUTHENTICATED` | 401 | nein | Token erneuern, nicht in Schleife wiederholen |
| `CONNECT-FORBIDDEN` | 403 | nein | eine Person oder falsche Rolle ruft auf: Konfigurationsfehler |
| `CONNECT-NOT-ALLOWED` | 403 | nein | Konto fremd oder unbekannt (gleiche Antwort): nicht wiederholen |
| `CONNECT-INVALID` | 422 | nein | unbekanntes oder doppeltes Feld, unbrauchbarer Empfängerschlüssel |
| `CONNECT-RATE` | 429 | ja | **`Retry-After` (60 s) abwarten**; eine abgelehnte Anfrage zählt nicht gegen die Obergrenze, wird aber gemeldet |
| `CONNECT-SERVICE-HELD` | 429 | nein | gesperrt, bis eine Person freigibt; nicht wiederholen. Beide 429 am `code` unterscheiden, nicht am Status |
| `CONNECT-KEYS` | 503 | ja | kein aktiver Schlüssel, Zertifikat abgelaufen, Schlüsseldienst oder Datenbank nicht erreichbar, Aufbau der Zusicherung gescheitert; kein `Retry-After`, eigener Backoff |
| `PK-HALT-001` | 503 | ja | Plattform-Halt; kein `Retry-After`, eigener Backoff |

Es gibt auf diesem Pfad kein 500: auch eine nicht erreichbare Datenbank und jeder
Fehler beim Aufbau der Zusicherung antworten mit 503 `CONNECT-KEYS` (das Kit hat
keinen eigenen Code für den Speicher). Ein Aufruf zu einem unbekannten und zu
einem fremden Konto antworten gleich, auch wenn der Dienst des Aufrufers gesperrt
ist. Jede Wiederholung signiert neu.

Ablehnungen zu einem bekannten Konto stehen als Eintrag `m365.assertion.refused`
im Journal (Code, Konto, Dienstkonto, soweit bekannt Anwendung, `jti`, Schlüssel
und Version; kein Freitext, keine Zusicherung), aber **je Konto, Aufrufer und
Code höchstens einmal in 60 Sekunden**. Der nächste Eintrag nennt in `suppressed`,
wie viele dazwischen nicht eingetragen wurden; dazwischen zählt nur die Metrik
`connect_m365_refusals_total{code}`. Eine Ablehnung nach einer Signatur (Sperre
während des Signierens) steht immer im Journal, mit `jti`. Ein Aufruf zu einem
unbekannten Konto wird nicht festgehalten. Die Fenster liegen im Speicher je
Instanz. Die Zahl der ausgelassenen Ablehnungen wird auch geschrieben, wenn ihr
Fenster ohne weitere Ablehnung endet (Prüfung alle 30 Sekunden) und beim
geordneten Beenden; nur ein Absturz verliert die Zahl offener Fenster (die Metrik
behält sie bis dahin).

## Kontingent

Gezählt wird jeder Versuch, der den Schlüsseldienst erreicht, auch ein
fehlgeschlagener (Schlüsseldienst gestört): Der Zähler wird festgeschrieben,
bevor der Schlüsseldienst gefragt wird. **Eine wegen der Rate abgelehnte Anfrage
zählt nicht** (Arbeitsannahme des Auftraggebers, ADR 0004, Entscheidung 15): Ein
Aufrufer, der `Retry-After` missachtet, bekommt `CONNECT-RATE`, sperrt aber nicht
den ganzen Dienst. Ebenso zählen Ablehnungen vor der Signatur nicht (falscher
Aufrufer, gesperrt, Halt, kein Schlüssel). Sehen Sie die Schleife an
`connect_m365_rate_refusals_total` und der Alarmregel `ConnectM365RateRefusals`.
Eine Sperre, die inzwischen gesetzt wurde, wird unmittelbar vor dem Signieren
nochmals geprüft; es wird keine Zusicherung erzeugt, die dann verworfen würde.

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
selbst**: genau ein Eintrag `service.held` im Journal, danach `CONNECT-SERVICE-HELD`. Die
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

`POST /api/v1/services/m365/hold` sperrt den Dienst mit dem Grund `operator`. Wer
das darf, steht in `CONNECT_HOLD_CALLERS` (Komma-Liste; `admin` ist eine Person
mit der Rolle `connect-admin`, Vorgabe; `service:<Dienstkonto>=<Dienst>` erlaubt
einem Dienstkonto, **genau diesen einen Dienst** zu sperren, keinen anderen).
Ein Dienstkonto ohne Eintrag sperrt nichts. Das Token eines Dienstkontos aus der
Liste muss das Register als einzige Zielgruppe nennen. Ein Eintrag mit einem
Dienstkonto, das das Namensregister nicht kennt, oder mit einem unbekannten Dienst
verhindert den Start mit einer Meldung. So lässt sich später ein Dienstkonto
zulassen, ohne Route oder Logik zu ändern; das Journal nennt dann das
Dienstkonto. Warum die Bindung: Sperren braucht keinen Nachweis, aufheben darf nur
eine Person; ein ungebundener Eintrag wäre ein Mittel, jeden Dienst lahmzulegen. **Aufheben darf immer nur eine
Person** mit `connect-admin`. Die Sperre hält über Neustarts und gilt auf jeder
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
  `connect_m365_assertions_handed_total`, `connect_m365_refusals_total{code}`, `connect_m365_rate_refusals_total`,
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
