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
| `CONNECT_M365_PERSON_CONFIRM_DAYS` | Tage, nach denen eine nie bestätigte Verbindung samt Token endet (Standard 7, 1 bis 90). |
| `CONNECT_M365_PERSON_EXCHANGES_PER_HOUR` | Höchstzahl je Person und Stunde, getrennt für Token-Erneuerungen, Starts einer Verbindung und Einlösungen eines Codes; Standard 60. Eine Überschreitung wird wie beim Kontingent der Teams mit `CONNECT-RATE` abgewiesen. `0` heißt keine Grenze und gilt nur, wenn es ausdrücklich gesetzt ist; der Start schreibt dann eine Warnung ins Log. Gezählt wird in der Datenbank: dieselbe Grenze für alle Replikas, auch nach einem Neustart. Jede Signatur für eine Person wird außerdem gezählt (Tabelle der Signaturen, Name `person:<Kennung>`), mit einem eigenen Kontingent, nicht dem der Teams: höchstens 30 je Person und Minute (eine Salve paralleler Erneuerungen geht durch) und 300 je Person und Stunde (60 Erneuerungen und 60 Einlösungen je Stunde, je mit einer Wiederholung) sowie für die ganze Personen-Anwendung 1200 je Minute und 24 000 je Stunde, also mindestens das Vierzigfache bzw. Achtzigfache dessen, was eine einzelne Person ausschöpfen kann. Wer sein Kontingent überschreitet, bekommt `CONNECT-RATE` mit `Retry-After`, und sonst niemand. Eine Person kann den Dienst `m365-connect` nie anhalten; der Halt der Teams (`Obergrenze`) wird durch Personen nicht ausgelöst. |

**Zwei Zähler, ein fester.** `CONNECT_M365_PERSON_EXCHANGES_PER_HOUR` zählt *Vorgänge* je Person (Erneuerungen, Starts, Einlösungen, je für sich). Das Kontingent der *Signaturen* (`PERSON_QUOTA`, oben) ist fest und nicht einstellbar; eine Erneuerung oder Einlösung kann mit einer Wiederholung zwei Signaturen brauchen. Steht die Variable über 150 oder auf 0, bremst das feste Kontingent still bei 300 Signaturen je Person und Stunde mit `CONNECT-RATE`; der Start schreibt dann eine Warnung. Abgewiesene Versuche zählen im Kontingent der Personen nicht mit: wer weiter anfragt, wird nach dem Ende des Stundenfensters wieder bedient. (Das Kontingent der Teams zählt auch Versuche über der Obergrenze, hält dort aber den Dienst an; das ist so gewollt und blieb unverändert.)
| `CONNECT_M365_ALLOW_GUESTS` | `1` erlaubt Gäste (B2B). Standard: Gäste werden abgewiesen. |

Ist die Funktion an, der Dienst `m365-connect` aber weder in `CONNECT_SERVICE_CLIENTS` noch in
`CONNECT_DELEGATE_CLIENTS` genannt, schreibt der Start eine Warnung: Dann wird jeder Start und
jede Erneuerung einer Verbindung mit `CONNECT-STATE` abgewiesen.

Der Identitätsdienst der Plattform (`CONNECT_OIDC_ISSUER`) muss `https` sein; `http` nimmt
nur der Entwicklungsschalter `CONNECT_M365_PERSONS_DEV=1` an.

Der Start der Verbindung und der Rückweg liegen auf **demselben Host** wie die öffentliche
Adresse des Registers; dieser Host muss für den Browser der Person erreichbar sein. Die drei
Browser-Routen (`.../connect/start`, `.../connect/session`, `.../connect/callback`) tragen
kein Bearer-Token und sind keine Operationen des Katalogs; der Proxy muss sie ohne
Anmeldung durchlassen. Einen solchen Proxy-Host für das Register stellt der Core heute
nicht bereit: Das Register ist kein Host des Proxys und hat keinen Host-Port, der
Browser erreicht es also nicht. Der Host ist eine Voraussetzung, die der Core schaffen
muss (siehe ADR 0006, offene Frage 2). Ihre Query (Ticket, State, Code) steht in keinem Log.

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
   Sitzung des Opfers einlösen). Gelöscht wird nur, wenn der Aufrufer den Vorgang mit seinem
   geheimen `state` belegt: wer nur die Kennung kennt (die steht in jeder Adresse), kann
   nichts löschen und nichts ändern; solche Aufrufe werden gezählt
   (`unproven` in `connect_m365_person_connect_total`) und nach wenigen Zeilen je Vorgang und nach 20 Zeilen je Minute insgesamt
   nicht mehr einzeln protokolliert (eine Sammelzeile je Minute nennt die Zahl).
3. Microsoft: Authorization-Code-Fluss mit PKCE (S256), `state`, `nonce`, genau der
   Redirect-URI. Das Register prüft Cookie und `state`, löst den Code mit einer Client-Zusicherung
   ein und validiert das id_token (Signatur, Aussteller, Zielgruppe, `nonce`, Zeiten, Mandant).
4. Mandant und Konto werden an die Person gebunden: ein zweites Microsoft-Konto derselben
   Person und ein Konto, das einer anderen Person gehört, werden abgewiesen. Ohne Verknüpfung im
   Identitätsdienst bleibt die Verbindung `pending-confirm`, bis die Person das angezeigte Konto
   bestätigt (`POST .../connections/{id}/confirm`). Eine Verbindung, die nie bestätigt wird,
   endet nach `CONNECT_M365_PERSON_CONFIRM_DAYS` samt Token (Journal `m365.grant.revoked`,
   `by: expired`).

**Verknüpfung mit dem Identitätsdienst (noch nicht verdrahtet):** Das Register kennt die
Stelle, an der der Identitätsdienst der Plattform das erwartete Microsoft-Konto einer Person
nennen würde. Sie ist heute **nicht angeschlossen**. Damit läuft **jede** Verbindung über die
Bestätigung durch die Person, und der Modus mit Verknüpfung ist noch nicht möglich.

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
`CONNECT-CONSENT-MISSING`); jeder andere Fehler ändert nichts (`CONNECT-KEYS`, wiederholbar). Läuft eine Erneuerung
derselben Verbindung noch und endet das Warten darauf (`wait_s`), antwortet das Register
mit `CONNECT-STATE`; die Grenze je Person und Stunde meldet `CONNECT-RATE`. Jede Zusicherung,
die das Register für eine Person signiert, steht mit ihrer `jti` im Journal
(`m365.assertion.signed`: Anwendung, `jti`, Schlüssel, Version, Verfahren und, wo es sie
gibt, das Konto), wie beim Konto eines Dienstes.
Das Register löst das Refresh-Token selbst ein und behält es (Variante B, ADR 0010,
entschieden am 2026-12-29); das Add-on soll nur kurzlebige Zugangstokens bekommen. Die
Übergabe eines Zugangstokens an einen Aufrufer ist **entschieden, aber noch nicht gebaut**:
Es gibt keine Route dafür, und `PersonConnections.access_token` hat keinen Aufrufer. Wer das
Token anfragen darf und in welcher Form es das Register verlässt, legt erst diese Route fest.

## Die Verbindung gehört ihrer Person

Eine andere Person sieht die Verbindung in keiner Liste, löst ihr Token nie ein und ändert,
bestätigt oder beendet sie nicht; für sie gibt es die Verbindung nicht (`CONNECT-NOT-FOUND`
bzw. `CONNECT-NOT-ALLOWED`, wie bei einer Kennung, die niemandem gehört). Der Versuch an einer
Verbindung, die es gibt, steht im Journal als `m365.grant.foreign`: wer es versucht hat
(die Person, oder bei der Nutzung durch einen Dienst das Dienstkonto, das die Person genannt
hat; dann mit dem Dienst), die Verbindung und die Art des Versuchs (`exchange`, `confirm`,
`revoke`, `delete`, `services`, `mandate`, `use`), nie die Person, der sie gehört. Eine Kennung,
die niemandem gehört, ist kein Versuch und wird nicht geschrieben; ebenso wenig der Aufruf einer
Verwaltungsroute ohne die Rolle `connect-admin`.

## Beenden

- **Die Person:** `DELETE /api/v1/me/m365/connections/{id}`: Konto, Token und Zeile sind sofort
  weg (Journal `m365.grant.revoked`, `by: person`). Das Register widerruft **nichts bei
  Microsoft**; die Person kann den Zugriff der Anwendung dort selbst entziehen.
- **Ein Administrator:** `GET`/`DELETE /api/v1/m365/connections[/{id}]` (`connect-admin`); die
  Liste zeigt weder Token noch Mandant noch Microsoft-Konto.
- **Der Betreiber:** `python -m papaia_connect.main m365-persons lock --confirm --operator NAME
  --reason TEXT` (mit dem Login des Eigentümers, ohne `--confirm` nur eine Vorschau) löscht
  **jedes** Token, beendet offene Vorgänge, hält den Dienst `m365-connect` an und setzt eine Sperre.
  Bis `m365-persons resume --operator NAME --reason TEXT` gibt es keine neue und keine erneuerte
  Verbindung, auch nicht durch die Freigabe des Dienstes (`/services/m365-connect/release`), die
  getrennt bleibt. Nach `resume` verbindet jede Person erneut. `status` zeigt den Stand.
- **Austritt:** `remove-person` nimmt die Verbindung und offene Vorgänge mit dem Konto; das
  Journal (`person-removed`) nennt nur Anzahl und Konto-Ids (`connections`, `connection_ids`,
  `open_processes`), nichts, was das Microsoft-Konto benennt.

**Was das Register nicht kann:** ein bereits ausgegebenes Zugangstoken zurückrufen und eine
Kopie eines Refresh-Tokens löschen, die jemand anderes gezogen hat. Für den Austritt ruft der
Administrator des Kunden im Mandanten die Sitzungen der Person zurück
(`revokeSignInSessions`, Recht `User.RevokeSessions.All` beim Kunden) und deaktiviert das Konto;
das ist ein Schritt im Betrieb des Kunden, nicht des Registers. Bei Gästen wirkt das nicht:
dort ist das Löschen im Register die einzige Sperre, die der Kunde selbst in der Hand hat.

## Sicherungen und Ausgang ins Netz

**Sicherungen enthalten Refresh-Tokens.** Die Datenbank hält das Refresh-Token versiegelt;
eine Sicherung der Datenbank (auch WAL und Replikas) enthält es weiter, auch nachdem die
Verbindung im Register endete. Wer eine Sicherung **und** den Hauptschlüssel besitzt, besitzt
gültige Refresh-Tokens: Sie gelten bis zu 90 Tage, eine Rotation macht ältere nicht
ungültig, und das Register kann sie bei Microsoft nicht widerrufen. Folgen für den Betrieb:

- Die Aufbewahrung der Datenbanksicherungen soll **nicht länger sein als die Lebensdauer der
  Tokens** (90 Tage), und der Hauptschlüssel gehört nicht zu denselben Sicherungen.
- Nach einem Vorfall oder nach `lock` bleibt eine Kopie gültig, bis der Administrator des
  Kunden die Sitzungen der betroffenen Personen zurückruft (`revokeSignInSessions`) oder die
  Anwendung ihre Zustimmungen verliert.

**Ausgehender Verkehr.** Der direkte Einlöser (`direct`) spricht nur mit
`login.microsoftonline.com` (Token-Endpunkt und Schlüssel des Mandanten, der immer eine
GUID ist) und mit dem Identitätsdienst der Plattform. Er übernimmt **keine** Proxy- und
Zertifikatseinstellungen aus der Umgebung (`trust_env` aus) und folgt keinen Weiterleitungen.
Das Netz des Registers muss diese beiden Ziele daher direkt oder über eine ausdrückliche
Regel der Plattform erreichen; ein Pflicht-Proxy der Umgebung wird nicht stillschweigend
benutzt. Das Register selbst begrenzt den Verkehr nicht: Dass es im Internet nur
`login.microsoftonline.com` erreicht (ADR 0010, entschieden, noch nicht gebaut), setzt eine
Begrenzung im Core voraus; sein Netz ist heute nicht abgeschottet.

## Auskunft und Export

`GET /api/v1/me/m365/connections` zeigt je Verbindung Anwendung, Zustand, Modus, Klassen,
Zeiten und ob das Konto festgelegt ist, nie ein Token. Der Austrittsexport
(`export-exit`) führt Verbindungen im Feld `connections` auf (Zustand und Klassen, ohne Token,
Mandant und Konto); eine Verbindung ist nicht übertragbar, die Person verbindet neu.
`tid` und `oid` stehen nur in der Datenbank und gehen mit der Verbindung; Sicherungen, die sie
enthalten, sind personenbezogene Daten.

## Was nur der Mandant zeigt

Noch nicht getestet (gemessen ist bisher nur der Grant client_credentials, ADR 0004, Nachtrag): ob Microsoft das alte Refresh-Token
bei Benutzung widerruft, ob eine Client-Zusicherung im Refresh-Aufruf angenommen wird, wie
Gäste im id_token erscheinen (`idp`, `acct`, `#EXT#`), ob die Zustimmung für die gewählten
Klassen eine Administrator-Zustimmung braucht und welche Rechte ein Zugangstoken tatsächlich
trägt (Microsoft liefert alle zugestimmten Rechte der Ressource).
