# Microsoft 365 für Personen: Verbindung, Token, Beenden

Neben der Anwendung für Dienste (`microsoft-365-anwendungen.md`) kann eine Person ihre
eigene Anmeldung bei Microsoft 365 mit der Plattform verbinden. Das Register hält dann das
**Refresh-Token** der Person, verschlüsselt wie jedes andere Zugangsdatum, und löst es bei
Entra selbst ein. Dieses Dokument beschreibt Schalter, Ablauf, Beenden und was nur der
Mandant des Kunden zeigt.

## Schalter und Einstellungen

Die Funktion ist **aus**, solange `CONNECT_M365_PERSONS` nicht gesetzt ist. Dann antworten
alle Routen dieses Dokuments mit `CONNECT-NOT-FOUND` (404), und es entsteht nichts in der
Datenbank. Mit `CONNECT_M365_PERSONS=direct` ruft das Register den Token-Endpunkt des Mandanten
selbst auf. Falsche Einstellungen stoppen den Start:

| Variable | Bedeutung |
|---|---|
| `CONNECT_PUBLIC_URL` | Öffentliche Adresse des Registers, `https` ohne Pfad, Query und Platzhalter. Daraus folgt die Redirect-URI `<Adresse>/api/v1/m365/connect/callback`; der Kunde trägt genau diese ein (Typ `web`, nie `spa`). |
| `CONNECT_M365_SESSION_CLIENT` | Öffentlicher Client des Realms der Plattform für die stille Prüfung der Plattform-Sitzung; Redirect-URI `<Adresse>/api/v1/m365/connect/session`. |
| `CONNECT_M365_RETURN_PATH` | Pfad der Oberfläche auf demselben Host, zu dem der Browser zurückkehrt (Standard `/`). |
| `CONNECT_M365_PERSON_IDLE_DAYS` | Tage ohne erfolgreiche Nutzung, nach denen die Person neu verbinden muss (Standard 90, 1 bis 365). |
| `CONNECT_M365_PERSON_EXCHANGES_PER_HOUR` | Höchstzahl Token-Erneuerungen je Person und Stunde (0: keine Grenze). |
| `CONNECT_M365_ALLOW_GUESTS` | `1` erlaubt Gäste (B2B). Standard: Gäste werden abgewiesen. |

Der Start der Verbindung und der Rückweg liegen auf **demselben Host** wie die öffentliche
Adresse des Registers; dieser Host muss für den Browser der Person erreichbar sein. Die drei
Browser-Routen (`.../connect/start`, `.../connect/session`, `.../connect/callback`) tragen
kein Bearer-Token und sind keine Operationen des Katalogs; der Proxy muss sie ohne
Anmeldung durchlassen. Ihre Query (Ticket, State, Code) steht in keinem Log.

## Anwendung für Personen

`POST /api/v1/m365/applications` mit `"kind": "person"` legt eine **eigene** Anwendung an
(Standard: `team`). Sie hat nur delegierte Rechte, ihren eigenen Schlüssel und ihr
Zertifikat aus derselben Zeremonie (`signaturschluessel.md`) und eine eigene Client-ID. Die
Art lässt sich nicht ändern. Ihre Zusicherung wird **nie** an einen Aufrufer übergeben; ein
Konto eines Dienstes kann sie nicht nennen.

## Ablauf einer Verbindung

1. `POST /api/v1/me/m365/connections` mit dem eigenen Token der Person (nie dem eines
   Dienstes) nennt die Anwendung und die gewünschten Klassen (`mail.read`, `mail.shared.read`,
   `mail.write`, `calendar.read`, `calendar.write`, `files.read`; `base` immer). Die Antwort
   enthält eine Start-Adresse mit einem Ticket, das 60 Sekunden gilt.
2. Der Browser öffnet die Start-Adresse. Das Register löst das Ticket **einmal** ein, setzt das
   Cookie `__Host-m365-bind` und schickt den Browser mit `prompt=none` an den Identitätsdienst
   der Plattform. Nur wenn dort **dieselbe Person** angemeldet ist, ersetzt es den Cookie-Wert
   und leitet zu Microsoft weiter. Jede Abweichung löscht den Vorgang, bevor etwas an
   Microsoft geht (Schutz gegen Login-CSRF: ein Angreifer kann sein Ticket nicht in der
   Sitzung des Opfers einlösen).
3. Microsoft: Authorization-Code-Fluss mit PKCE (S256), `state`, `nonce`, genau der
   Redirect-URI. Das Register prüft Cookie und `state`, löst den Code mit einer Client-Zusicherung
   ein und validiert das id_token (Signatur, Aussteller, Zielgruppe, `nonce`, Zeiten, Mandant).
4. Mandant und Konto werden an die Person gebunden: ein zweites Microsoft-Konto derselben
   Person und ein Konto, das einer anderen Person gehört, werden abgewiesen. Ohne Verknüpfung im
   Identitätsdienst bleibt die Verbindung `pending-confirm`, bis die Person das angezeigte Konto
   bestätigt (`POST .../connections/{id}/confirm`).

Der Browser kehrt immer mit einem festen Wort zurück (`?m365=connected`, `confirm`, `denied`,
`session`, `invalid`, `forbidden`, `guest`, `locked`, `failed`, `unavailable`). Das Register
speichert weder Code noch State noch Verifier außerhalb des versiegelten Vorgangs.

## Token-Erneuerung (intern)

Eine Erneuerung nimmt zuerst eine **Lease** (30 s), läuft außerhalb jeder Transaktion und
schreibt nur, solange Lease **und** Generation noch gelten. Beendet inzwischen eine Sperre, ein
Widerruf oder der Austritt die Verbindung, wird das neue Token verworfen und nie ein
gelöschtes wiederhergestellt. Zwei gleichzeitige Erneuerungen laufen nacheinander, nie
zugleich. Nur eine ausdrückliche Ablehnung (`invalid_grant`, `interaction_required`,
`consent_required`) oder die Inaktivität beendet die Verbindung (`reconnect`, Token gelöscht,
`CONNECT-CONSENT-MISSING`); jeder andere Fehler ändert nichts (`CONNECT-KEYS`, wiederholbar).
Die Übergabe eines Zugangstokens an einen Aufrufer gibt es **nicht**; wer das Token einlöst
und in welcher Form es das Register verlässt, ist offen und hier nicht festgelegt.

## Beenden

- **Die Person:** `DELETE /api/v1/me/m365/connections/{id}`: Konto, Token und Zeile sind sofort
  weg (Journal `m365.grant.revoked`, `by: person`). Das Register widerruft **nichts bei
  Microsoft**; die Person kann den Zugriff der Anwendung dort selbst entziehen.
- **Ein Administrator:** `GET`/`DELETE /api/v1/m365/connections[/{id}]` (`connect-admin`); die
  Liste zeigt weder Token noch Mandant noch Microsoft-Konto.
- **Der Betreiber:** `python -m papaia_connect.main m365-persons lock --confirm --operator NAME
  --reason TEXT` (mit dem Login des Eigentümers, ohne `--confirm` nur eine Vorschau) löscht
  **jedes** Token, beendet offene Vorgänge, hält den Dienst `m365` an und setzt eine Sperre.
  Bis `m365-persons release --operator NAME --reason TEXT` gibt es keine neue und keine erneuerte
  Verbindung, auch nicht durch die Freigabe des Dienstes (`/services/m365/release`), die
  getrennt bleibt. Nach der Freigabe verbindet jede Person erneut. `status` zeigt den Stand.
- **Austritt:** `remove-person` nimmt die Verbindung und offene Vorgänge mit dem Konto; das
  Journal (`person-removed`) nennt nur Anzahl und Konto-Ids (`connections`, `connection_ids`,
  `open_processes`), nichts, was das Microsoft-Konto benennt.

**Was das Register nicht kann:** ein bereits ausgegebenes Zugangstoken zurückrufen und eine
Kopie eines Refresh-Tokens löschen, die jemand anderes gezogen hat. Für den Austritt ruft der
Administrator des Kunden im Mandanten die Sitzungen der Person zurück
(`revokeSignInSessions`, Recht `User.RevokeSessions.All` beim Kunden) und deaktiviert das Konto;
das ist ein Schritt im Betrieb des Kunden, nicht des Registers. Bei Gästen wirkt das nicht:
dort ist das Löschen im Register die einzige Sperre, die der Kunde selbst in der Hand hat.

## Auskunft und Export

`GET /api/v1/me/m365/connections` zeigt je Verbindung Anwendung, Zustand, Modus, Klassen,
Zeiten und ob das Konto festgelegt ist, nie ein Token. Der Austrittsexport
(`export-exit`) führt Verbindungen im Feld `connections` auf (Zustand und Klassen, ohne Token,
Mandant und Konto); eine Verbindung ist nicht übertragbar, die Person verbindet neu.
`tid` und `oid` stehen nur in der Datenbank und gehen mit der Verbindung; Sicherungen, die sie
enthalten, sind personenbezogene Daten.

## Was nur der Mandant zeigt

Nicht getestet, weil kein Mandant zur Verfügung stand: ob Microsoft das alte Refresh-Token
bei Benutzung widerruft, ob eine Client-Zusicherung im Refresh-Aufruf angenommen wird, wie
Gäste im id_token erscheinen (`idp`, `acct`, `#EXT#`), ob die Zustimmung für die gewählten
Klassen eine Administrator-Zustimmung braucht und welche Rechte ein Zugangstoken tatsächlich
trägt (Microsoft liefert alle zugestimmten Rechte der Ressource).
