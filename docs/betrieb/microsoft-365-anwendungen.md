# Microsoft-365-Anwendungen, Konten, Kontingent und Sperre

Das Ziel `m365` gibt dem Dienst `m365-connect` (dem Add-on `m365-connect`) für die Verbindung zu Microsoft 365 eine
kurzlebige, signierte **Client-Zusicherung** (Client Assertion) statt eines
Passworts. Das Register hält keinen Zugangscode des Kunden und spricht nie mit
Microsoft: Die Zusicherung löst der Dienst selbst bei Entra ein. Die Schlüssel
und die Zeremonie stehen in `signaturschluessel.md`.

## Voraussetzung: der Core kennt die Namen des Add-ons

Das Add-on `m365-connect` bringt seine Namen selbst mit: das Dienstkonto
`svc-m365-connect-graph` (Dienst `m365-connect`), die Zielgruppe
`mcp-m365-connect` und seine Rollen. Der Core trägt sie bei der Installation in das
Installationsregister ein (`names-installation.json`, nur lesbar unter
`/etc/papaia/names` eingebunden; siehe `konten-fuer-dienste.md`). Ein Eintrag im
Namensregister des Kits ist nicht nötig.

Der Client `svc-m365-connect-graph` darf in `CONNECT_SERVICE_CLIENTS` nur dem Dienst
`m365-connect` zugeordnet werden (`svc-m365-connect-graph=m365-connect`). Ist das
Installationsregister nicht da oder führt es den Client nicht, weist das Register den Eintrag
ab und **der ganze Dienst startet nicht**; trägt man ihn nicht ein, bekommt das Add-on 401.

Voraussetzung im Core: Das Dienstkonto braucht ein Token für die Zielgruppe des Registers.
Heute behält der Core einem Dienstkonto eines Add-ons keine Zielgruppe außerhalb des eigenen
Namensraums; das Konto erreicht das Register daher erst nach einer Änderung im Core. Ebenso
muss der Core ein Release des Registers einbinden, das dieses Ziel enthält (das
Installationsregister gibt es ab 0.3.0).

## Einrichten, in dieser Reihenfolge

1. **Ziel anlegen und freigeben** (Protokoll `m365`, Host
   `login.microsoftonline.com`, Port 443, TLS). Freigabe wie bei jedem Ziel
   (`vier-augen.md`). Die Klasse `max_class` setzt die Verwaltung; empfohlen ist
   die höchste.
2. **Anwendung anlegen** (`connect-admin`):
   `POST /api/v1/m365/applications` mit `tenant_id`, `client_id` und `target`
   (und optional `assertion_format`: `PS256`, Standard, oder `RS256`). Mandant und
   Client-ID sind nicht geheim. Eine andere Client-ID oder ein anderer Mandant ist
   eine andere Anwendung mit eigenem Schlüssel und Zertifikat, **außer** Sie
   korrigieren sie, solange noch kein Schlüssel dieser Anwendung je aktiv war.
   Connect legt die Anwendung nur an, solange der Schlüsselanbieter Signaturschlüssel
   halten kann (`CONNECT_KEY_PROVIDER=openbao` oder `pkcs11`, unter `kritis` nur
   `pkcs11`); beim Anbieter `file`, dem Standard, antwortet es mit `CONNECT-KEYS`
   (503) und legt nichts an. Stellen Sie den Anbieter vorher um.
   `GET /api/v1/m365/applications` listet sie. Das Format ändert
   `PATCH /api/v1/m365/applications/{id}`; dasselbe PATCH ändert `client_id`
   und `tenant_id`, aber nur, solange für die Anwendung keine Schlüsselversion
   je aktiv war (ein Nachfolger genügt nicht): danach lehnt Connect mit
   `CONNECT-STATE` (409) ab. So legen Sie die Anwendung zuerst mit einer
   vorläufigen Client-ID an, machen das Zertifikat (`m365-key create`; sein Subjekt
   trägt die Anwendung in Connect, nicht die Client-ID), legen die App beim Kunden
   mit diesem Zertifikat an und tragen die dort vergebene Client-ID nach, bevor
   Sie aktivieren. Der Journal-Eintrag `m365.application.changed` nennt die
   geänderten Felder, nie die Werte.
3. **Schlüssel und Zertifikat** mit `m365-key create`, `certificate`,
   `activate` (siehe `signaturschluessel.md`); das Zertifikat lädt der Kunde in
   seiner Entra-Anwendung hoch.
4. **Konto anlegen** (`connect-admin`): `POST /api/v1/service-owned/accounts` mit
   `service_account` (`svc-m365-connect-graph`), `target`, `label`, `application` und
   `resources` (JSON-Text, die vom Kunden freigegebenen Postfächer und
   Dateibereiche, Format Version 1, höchstens 15 KiB, siehe
   „Freigegebene Ressourcen“). Ein `secret`, `client_secret` oder `private_key` wird abgelehnt: das
   Konto hat keine Zugangsdaten. Das Dienstkonto muss dem Dienst `m365-connect`
   zugeordnet sein (`CONNECT_SERVICE_CLIENTS`, `CONNECT_PERSON_TOKEN_SERVICES`,
   siehe `konten-fuer-dienste.md`). `resources` und `label` ändert
   `PATCH /api/v1/service-owned/accounts/{id}` an Ort und Stelle.
5. **Umgebung des Dienstes** (siehe `.env.example`): Anbieter des
   Schlüsseldienstes, `CONNECT_M365_SIGN_TOKEN_FILE`, `PAPAIA_HALT_DIR`. Dann
   neu starten; der Dienst baut den Schlüsselzugang auf, sobald eine Anwendung
   existiert.

## Freigegebene Ressourcen (`resources`)

`resources` nennt, was der Kunde in Microsoft freigegeben hat: Postfächer und
Dateibereiche. Das Register prüft den Text beim Anlegen und bei jeder Änderung,
speichert und liefert ihn in **kanonischer Form** (sortiert, klein geschrieben,
kompakt, ASCII); die Übergabe enthält genau diesen Text, Byte für Byte. Das
Add-on lehnt alles ab, was nicht darin steht (zum Beispiel eine nicht genannte
Site). Fehler ergeben 422 `CONNECT-INVALID`; die Meldung nennt das Feld, nie den
Wert.

```json
{
  "version": 1,
  "mailboxes": ["team@example.test"],
  "areas": [
    {
      "site": "example.sharepoint.com,33333333-3333-4333-8333-333333333333,44444444-4444-4444-8444-444444444444",
      "drive": "b!-RIj2DuyvEyV1T4NlOaMHk8XkS_I8MdFlUCq1BlcjgmhRfAj3-Z8RY2VpuvV_tpd",
      "folder": "01NKDM7HMOJTVYMDOSXFDK2QJDXCDI3WUK",
      "effects": ["read", "write"]
    }
  ]
}
```

| Feld | Inhalt |
|---|---|
| `version` | immer `1` |
| `mailboxes` | SMTP-Adresse (klein geschrieben) oder Objekt-ID des Benutzers; höchstens 100 |
| `areas` | höchstens 50 Bereiche |
| `areas[].site` | Site-ID von Microsoft Graph: `<Host>,<GUID der Sammlung>,<GUID der Site>`; der Host ist genau `<Mandant>.sharepoint.com`, kein Platzhalter, kein Port, kein `-my` (OneDrive) und kein `-admin` (Admin-Center); er muss zur `cloud` der Anwendung des Kontos passen (heute nur `worldwide`, also `sharepoint.com`) |
| `areas[].drive` | ID der Bibliothek (`drive`), `b!…`; Groß- und Kleinschreibung zählt |
| `areas[].folder` | optional, ID des Ordners (`driveItem`) in dieser Bibliothek, kein Pfad; fehlt er, gilt die ganze Bibliothek |
| `areas[].effects` | `read`, `write` oder beide; `write` schließt `read` nicht ein |

Quellen der Kennungen (Microsoft Graph v1.0): Site-ID aus Hostname, Sammlungs-
und Site-GUID, Abschnitt „id property“ in
<https://learn.microsoft.com/en-us/graph/api/resources/site> und das Beispiel
in <https://learn.microsoft.com/en-us/graph/api/site-get>; Bibliothek
(`b!…`) in <https://learn.microsoft.com/en-us/graph/api/drive-list>; Ordner
(`driveItem`-ID) in <https://learn.microsoft.com/en-us/graph/api/driveitem-get>.
Pfade und Anzeigenamen ändern sich beim Umbenennen und Verschieben; die IDs nicht.
Die Form der IDs entnimmt das Register den Beispielen dort; Microsoft legt sie
nicht als Grammatik fest, ein Format, das Microsoft später ändert, wird hier
abgelehnt, nicht erraten.

Abgelehnt werden: unbekannte Schlüssel, doppelte Schlüssel im JSON, doppelte
Postfächer (nach dem Kleinschreiben) und doppelte Bereiche (gleiche Site,
Bibliothek und gleicher Ordner), Platzhalter (`*`, `?`, `%`), falsch geformte
Kennungen, jedes Zeichen außerhalb von ASCII und Leerraum um einen Wert (wird
abgelehnt, nicht gefaltet oder entfernt), mehr als 100 Postfächer oder 50 Bereiche, mehr als 15 KiB, eine
unbekannte `version`, ein Text ohne `version`. Ein Bereich der ganzen Bibliothek
und ein Bereich eines Ordners darin sind verschiedene Einträge; wo beide gelten,
gilt die Vereinigung ihrer Wirkungen. Ein Ordner-Eintrag, dessen Wirkungen
die Bibliothek schon hat (Bibliothek `read` und `write`, Ordner `read`), ändert
nichts und wird abgelehnt: vermutlich ein Irrtum. Ordner `write` unter Bibliothek
`read` ist zulässig.

Die Hosts anderer Clouds (US Government GCC High `sharepoint.us`, DoD
`sharepoint-mil.us`, China `sharepoint.cn`) nimmt das Register erst an, wenn eine
Anwendung diese Cloud kennt; bis dahin lehnt es sie ab.

**Der ältere Text** (`{"mailboxes": [...]}` oder eine Liste von Postfächern, ohne
`version`) bleibt gespeichert, wie er ist, und wird beim Lesen als Version 1 ohne
Bereiche gedeutet: Die Übergabe und die Listen zeigen dessen kanonische Form.
Was darin kein Postfach ist, entfällt (Warnung im Log mit der Konto-ID, höchstens
einmal je Stunde und Konto). Der ältere Text gibt nie mehr frei, als er nennt. Neu geschrieben wird nur Version 1: Wer `resources` ändert, ersetzt den
älteren Text durch Version 1; `PATCH` mit nur `label` lässt ihn unberührt.

Journal und Audit bekommen keine Kennungen, nur die Anzahl: `account.added` und
`account.changed` (bei geänderten `resources`) tragen `mailboxes` und `areas` als Zahlen.
Eine Änderung wirkt bei der nächsten Übergabe; bereits ausgegebene Zusicherungen
und Zugriffstoken ruft sie nicht zurück.

### Konto mit unlesbarem Text beheben

Lässt sich der gespeicherte Text eines Kontos nicht lesen (zusätzlicher Schlüssel,
kein JSON, unbekannte `version`), antwortet die Übergabe **nicht** mit leeren
Ressourcen, sondern mit 409 `CONNECT-STATE` (Klasse `conflict`, nicht
wiederholbar): Der Zustand des Kontos verträgt sich nicht mit der Übergabe, die
Eingabe des Aufrufers ist nicht falsch. Es wird nichts signiert und nichts auf das
Kontingent gezählt. Erkennen: Zähler `connect_m365_unreadable_resources_total`
(ohne Label), Alarmregel `ConnectM365UnreadableResources`, Journal-Eintrag
`m365.assertion.refused` mit `code` `CONNECT-STATE`, der Konto-ID und der Ursache (`cause`); je
Konto und Ursache höchstens einer je Stunde, der Zähler läuft weiter und eine neue Ursache
wird sofort geschrieben. Beheben:
`PATCH /api/v1/service-owned/accounts/{id}` mit `resources` in Version 1; die
nächste Übergabe geht durch. Die Liste `GET`/`use/own/accounts` zeigt solche
Konten mit leeren Ressourcen.

### Konten mit dem älteren Text finden und heben

Konten aus der Zeit vor Version 1 halten den älteren Text (`{"mailboxes": [...]}` oder
eine Liste). Er wird gelesen, aber **nie gekappt**: Mehr als 100 verschiedene Postfächer
(`MAILBOXES_MAX`, die Grenze der Schreibwege) lassen sich nicht lesen, und die Übergabe wird wie
oben mit 409 `CONNECT-STATE` verweigert; es wird nichts signiert. Ein Eintrag, der keine
gültige Adresse und keine Objekt-ID ist, fällt beim Lesen weiter heraus (Warnung im Log).

Der Befehl `m365-resources` (Login des Eigentümers) prüft alle Konten von Team-Anwendungen:

- `m365-resources check` nennt je Konto, dessen Text nicht Version 1 ist, die Konto-Id und
  die Art: `legacy` (verlustfrei auf Version 1 hebbar), `legacy-too-many` (mehr als 100
  Postfächer), `legacy-drops-entries` (enthält Einträge, die Version 1 nicht kennt),
  `legacy-too-long` (lesbar, aber Version 1 wäre länger als 15 KiB: nicht hebbar, der
  Betreiber verteilt die Postfächer auf mehrere Konten) und `unreadable`; dazu die Zahl je Art. Nie ein Postfach.
- `m365-resources lift --confirm --operator NAME --reason TEXT` schreibt nur die Texte der Art
  `legacy` als Version 1 (ohne `--confirm` nur die Vorschau); ein Text, der sich inzwischen
  geändert hat, bleibt. Ein Journal-Eintrag `m365.resources.lifted` nennt die Konto-Ids.
  Alle anderen Arten behebt der Betreiber von Hand mit `PATCH ... resources` in Version 1
  (bei mehr als 100 Postfächern auf mehrere Konten verteilt).

Sichtbar ist es als Gauge `connect_m365_resources_accounts{kind=...}` und mit der Alarmregel
`ConnectM365LegacyResources` (Art ungleich `version-1` und `legacy`). `lift` prüft unmittelbar vor dem Schreiben, dass
der gehobene Text gelesen wird und dieselbe Übergabe ergibt wie der ältere; sonst schreibt es nichts.

## Wer eine Zusicherung bekommt

Nur das Dienstkonto, dem das Konto gehört (`svc-m365-connect-graph` für den Dienst
`m365-connect`), mit seinem Dienst-Token. Nie eine Person, nie ein anderes Dienstkonto
(`CONNECT-FORBIDDEN` bzw. `CONNECT-NOT-ALLOWED`). Der Aufrufer bestimmt weder
Zielgruppe (`aud`), Aussteller, Betreff, Laufzeit noch Format, sondern nur,
**welches** seiner Konten: Der Aufruf `POST /api/v1/use/own` nimmt nur `account`,
`public_key` und `client_nonce`; jedes weitere Feld ergibt 422.

Die Zusicherung gilt zwei Minuten, die versiegelten Angaben eine. Jede
Wiederholung signiert neu und zählt.

## Schnittstelle der Übergabe und Ablehnungen

`POST /api/v1/use/own`, Header `Authorization: Bearer <Dienst-Token>`. Das Token
kommt aus dem Identitätsdienst für den Client `svc-m365-connect-graph` und nennt das
Register als **einzige** Zielgruppe (`aud`); ein Token mit weiteren Zielgruppen
wird für `m365-connect` nicht angenommen. Body genau `{"account", "public_key",
"client_nonce"}` (jedes weitere Feld und jeder doppelte Schlüssel: 422); pro
Aufruf ein frischer Empfängerschlüssel und eine frische Nonce. Antwort 200:
`reference`, `sealed` und die Kontoangaben; geöffnet ergibt `sealed` die Werte
`client_assertion`, `client_id`, `tenant_id`, `cloud`, `resources`.

Die Nonce gilt einmal, einen Tag lang, in jeder Instanz. Sie wird erst genommen,
**nachdem** die Anfrage das Kontingent passiert hat: Eine mit `CONNECT-RATE` oder
`CONNECT-SERVICE-HELD` abgelehnte Anfrage hat nichts bewirkt, hinterlässt keine
Nonce und darf mit derselben Nonce wiederholt werden. Eine Anfrage, deren Nonce schon
verbraucht ist, zählt als Versuch und wird danach mit `CONNECT-INVALID` abgewiesen,
bevor ein Schlüssel benutzt wird; zwei gleiche Anfragen gleichzeitig ergeben eine
Zusicherung und eine Abweisung.

| Code | HTTP | `retryable` | Verhalten des Aufrufers |
|---|---|---|---|
| `CONNECT-UNAUTHENTICATED` | 401 | nein | Token erneuern, nicht in Schleife wiederholen |
| `CONNECT-FORBIDDEN` | 403 | nein | eine Person oder falsche Rolle ruft auf: Konfigurationsfehler |
| `CONNECT-NOT-ALLOWED` | 403 | nein | Konto fremd oder unbekannt (gleiche Antwort): nicht wiederholen |
| `CONNECT-INVALID` | 422 | nein | unbekanntes oder doppeltes Feld, unbrauchbarer Empfängerschlüssel |
| `CONNECT-STATE` | 409 | nein | die gespeicherten `resources` des Kontos sind unlesbar: der Betreiber ändert sie (siehe „Konto mit unlesbarem Text beheben“) |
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
zählt nicht** (Arbeitsannahme, ADR 0004, Entscheidung 15): Ein
Aufrufer, der `Retry-After` missachtet, bekommt `CONNECT-RATE`, sperrt aber nicht
den ganzen Dienst. Ebenso zählen Ablehnungen vor der Signatur nicht (falscher
Aufrufer, gesperrt, Halt, kein Schlüssel). Eine Wiederholung einer schon
verbrauchten Nonce zählt dagegen, denn sie wird erst nach dem Zählen erkannt. Sehen Sie die Schleife an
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
Sperre trifft den Dienst `m365-connect` für **alle** Anwendungen der Installation, also
die ganze Verbindung zu Microsoft 365 des Kunden. Der Dienst bekommt dann keinen
neuen Zugriffstoken; Lesen und Entwürfe enden, sobald seine zwischengespeicherten
Tokens ablaufen. Nur eine Person mit `connect-admin` hebt sie auf
(`POST /api/v1/services/m365-connect/release`); die Freigabe beginnt ein neues Zählfenster
(Journal: Feld `quota_reset` des Eintrags `service.released`). Legen Sie fest, wer das ist, und überwachen Sie die
Ablehnungen durch die Rate, bevor die Obergrenze greift.

**Eine Anwendung kann den ganzen Dienst sperren.** Der Auslöser ist je Anwendung
(oder je Aufrufer), die Wirkung dienstweit: Überschreitet die Zahl der Versuche
**einer** Anwendung die Obergrenze je Anwendung (oder die eines Aufrufers die
Obergrenze je Aufrufer) innerhalb einer Stunde, sperrt das Register den Dienst
`m365-connect`, und **jede** Anwendung, jeder Mandant und jedes Konto hinter ihm bekommt
`CONNECT-SERVICE-HELD`. Das gilt auch dann, wenn alle anderen Anwendungen weit unter
ihrer Grenze liegen. Die Sperre endet nicht von selbst und nicht durch Zeitablauf,
sondern nur durch eine Person mit `connect-admin` über
`POST /api/v1/services/m365-connect/release` (siehe oben). Eine Schleife, ein Fehler oder
ein missbrauchtes Dienst-Token genügt also für einen Ausfall aller
Microsoft-365-Verbindungen, bis jemand freigibt. Wählen Sie die Obergrenze je
Anwendung so, dass sie die größte erwartete Stundenlast der **einzelnen** Anwendung
deutlich überschreitet, und alarmieren Sie schon auf die Ablehnungen durch die Rate.

Die Zählung steht in der Datenbank und gilt für alle Instanzen und über
Neustarts. Gezählte Versuche, die kein Fenster mehr betrachtet (älter als zwei
Obergrenzen-Fenster), entfernt der periodische Lauf in begrenzten Schritten; ein
Versuch räumt nicht auf. Die Zählung sperrt nur die Anwendung und den Aufrufer, die
sie betrifft: Versuche anderer Anwendungen und Aufrufer warten nicht aufeinander,
Versuche derselben Anwendung oder desselben Aufrufers nacheinander, damit die
Grenzen auch bei gleichzeitigen Anfragen genau bleiben.

## Sperre von Hand

`POST /api/v1/services/m365-connect/hold` sperrt den Dienst mit dem Grund `operator`. Wer
das darf, steht in `CONNECT_HOLD_CALLERS` (Komma-Liste; `admin` ist eine Person
mit der Rolle `connect-admin`, Vorgabe; `service:<Dienstkonto>=<Dienst>` erlaubt
einem Dienstkonto, **genau diesen einen Dienst** zu sperren, keinen anderen).
Für das Add-on lautet der Eintrag `service:svc-m365-connect-graph=m365-connect`: Das
**eigene Dienstkonto des Add-ons** darf den Dienst anhalten, etwa wenn das Add-on
einen Missbrauch bemerkt. Es ist keine neue Art von Aufrufer: Die Route entscheidet nach
der Art des Aufrufers und der Liste, nicht nach einem Namen. Ein Dienstkonto ohne
Eintrag sperrt nichts. Das Token eines Dienstkontos aus der Liste muss das Register
als einzige Zielgruppe nennen. Ein Eintrag mit einem Dienstkonto, das weder das
Namensregister des Kits noch das Installationsregister eines Add-ons kennt, mit
einem unbekannten Dienst oder mit einem Dienst, zu dem das Dienstkonto nicht gehört
(Eigentümer des Registereintrags ist ein anderes Modul oder ein anderes Add-on),
verhindert den Start mit einer Meldung. Das Journal nennt bei einer Sperre durch das
Dienstkonto dieses als Akteur. Warum die Bindung: Sperren braucht keinen Nachweis,
aufheben darf nur eine Person; ein ungebundener Eintrag wäre ein Mittel, jeden Dienst
lahmzulegen. **Aufheben darf immer nur eine Person** mit `connect-admin`, nie das
Dienstkonto, auch nicht das, das gesperrt hat, und auch kein Dienst, der für eine
Person handelt. Die Sperre hält über Neustarts und gilt auf jeder Instanz. Sie ruft
eine schon ausgegebene Zusicherung nicht zurück, die bis zu ihrem Ablauf beliebig oft
einlösbar bleibt, und ist kein Widerruf bei Microsoft: Dazu muss der Kunde das
Zertifikat entfernen.

## Dienst anhalten im Notfall

Bei Verdacht sperrt eine Person mit der Rolle `connect-admin` den Dienst:
`POST /api/v1/services/m365-connect/hold` mit `Authorization: Bearer <Token der Person>`
(Antwort 204; der Eintrag `service.held` nennt sie als Akteur). Aufheben:
`POST /api/v1/services/m365-connect/release`, ebenfalls nur durch eine Person.

Das Token der Person stellt der Identitätsdienst für einen Client aus
`CONNECT_PERSON_CLIENTS` aus. Damit es nicht in der Prozessliste landet, geben Sie
es nicht als Argument an: `curl` liest Kopfzeilen aus einer Datei
(`curl -X POST -H @kopfzeile.txt https://…/api/v1/services/m365-connect/hold`, die Datei
mit Modus 0600 und der Zeile `Authorization: Bearer …`, danach löschen).
Ein Werkzeug des Add-ons auf dem Host ruft dieselbe Route mit dem Token des
Dienstkontos `svc-m365-connect-graph` auf, wenn der Eintrag in `CONNECT_HOLD_CALLERS`
steht; ein Token einer Person braucht es dafür nicht. Das Register bringt selbst
keinen Befehl dafür mit.

## Plattform-Halt

Ist der Halt der Plattform eingeschaltet (`halt.json` mit `"active": true` im
Ordner `PAPAIA_HALT_DIR`), gibt das Register keine Zusicherung aus
(`PK-HALT-001`, 503; Journal-Eintrag). Ein fehlender oder unlesbarer Ordner zählt
als Halt. Der Ordner wird nur gelesen, wenn das Ziel `m365` benutzt wird.

## Nachvollziehen

- `account.used` (Journal): je Signatur ein Eintrag mit Konto, Dienst, Anwendung,
  `jti`, Schlüsselname und -version, Verfahren. Keine Zusicherung, keine Signatur,
  kein Mandant, kein Postfach.
- Der Dienst `m365-connect` liest `jti` und Zeit seiner eigenen Signaturen über
  `POST /api/v1/use/own/signatures` und vergleicht sie mit seinen Entscheidungen.
- Metriken unter `/metrics` (ohne Anmeldung, auf dem Port der API, auf dem auch die Routen
  für den Browser liegen): **Pflicht der Installation** ist, dass der Proxy `/metrics` nicht nach
  außen leitet. Die Metriken tragen keine Inhalte und keine Adressen, nur Zähler,
  Fehlercodes und Ids des Registers (ein Test hält das fest). Namen: `connect_m365_signing_configured`, `connect_m365_applications` (Anzahl der Anwendungen; Anwendungen vorhanden und `connect_m365_signing_configured 0` heißt: das Register kann nicht signieren, die Regel `ConnectM365SigningNotConfigured` in `deploy/alerts/m365.rules.yaml` meldet das),
  `connect_m365_assertions_handed_total`, `connect_m365_refusals_total{code}`, `connect_m365_rate_refusals_total`,
  `connect_m365_key_service_failures_total`, `connect_m365_key_check_failures_total`,
  `connect_m365_key_check_ok`, `connect_m365_token_renew_failures_total`,
  `connect_m365_token_ttl_seconds`, `connect_m365_certificate_days_left{application}`.
  Abgewiesene Signaturen von Personen: `connect_m365_person_signatures_refused_total{reason}`,
  ohne Kennung der Person, mit `reason` = `person_minute` (Takt einer Person),
  `person_hour` (Stundengrenze einer Person), `application_minute` (Takt der ganzen
  Personen-Anwendung) oder `application_hour` (Stundenobergrenze der Anwendung). Dazu höchstens
  eine Logzeile je Minute und Grund, ebenfalls ohne Person. Die Minutengrenzen lösen sich von
  selbst; nur `application_hour` hält alle Personen bis zum Ende der Stunde draußen, und nur
  dafür gibt es die Regel `ConnectM365PersonApplicationQuotaReached` (über alle Replikas
  summiert, nach fünf Minuten).
  Beispielregeln: `deploy/alerts/m365.rules.yaml`.
- Keine Zusicherung und kein Token erscheint in Log, Fehlertext, Journal oder
  Metrik.

## Was eine Zusicherung wert ist

Sie ist ein Inhaber-Token ohne Bindung: Wer sie in ihren zwei Minuten besitzt,
löst sie von überall ein, und zwar beliebig oft: Entra nimmt eine `jti` nicht
nur einmal an (gemessen, ADR 0004, Nachtrag). Jede Einlösung ergibt einen
eigenen Zugriffstoken für dessen ganze Laufzeit (meist etwa eine Stunde). Wie
lange das möglich ist, hängt von der Uhr des Rechners ab, auf dem das Register
läuft: Die Zusicherung gilt 120 Sekunden nach dieser Uhr, dazu kommt ihr Fehler
und eine Toleranz nach Ablauf, die Microsoft zulässt und die nicht gemessen ist.
Halten Sie die Uhr synchron. Das Kontingent zählt Signaturen, nicht
Einlösungen; es erkennt und stoppt einen Dienst, der zu oft fragt, begrenzt
aber nicht den Schaden einer einzelnen Zusicherung. Journal und Audit des
Add-ons sehen eine zweite Einlösung derselben Zusicherung nicht; nur die
Anmeldeprotokolle des Mandanten des Kunden zeigen Einlösungen. Schalten Sie
an den Audit-Geräten des Schlüsseldienstes kein `log_raw` ein.

## Anwendungen für Personen

`kind: person` legt eine Anwendung für die Anmeldung von Personen an (nur delegierte Rechte);
ihre Zusicherung wird nie an einen Dienst übergeben. Siehe `microsoft-365-personen.md`.
