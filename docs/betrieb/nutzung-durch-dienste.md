# Nutzung gespeicherter Zugänge durch Dienste

Dienste der Plattform (zum Beispiel Flow oder der Assistent) nutzen einen im
Verbindungsregister gespeicherten Zugang, ohne dass jemand das Geheimnis
einsehen kann. Das Register übergibt die Zugangsdaten versiegelt an den
aufrufenden Dienst, gültig für einen Aufruf und höchstens 60 Sekunden. Keine
Antwort der Schnittstelle, kein Protokoll, kein Journaleintrag und keine
Audit-Zeile enthält den Wert.

## Wer einen Zugang nutzen darf

Das Register prüft bei jedem Abruf selbst:

1. Der Zugang gehört der Person, für die der Dienst arbeitet (oder einem Team,
   dem sie angehört).
2. Die Person hat den Dienst für diesen Zugang ausgewählt.
3. Die Person arbeitet gerade selbst mit dem Dienst, oder ihre Vollmacht für
   die Nutzung ohne sie läuft noch („Meine Vollmachten“).
4. Das Ziel ist freigegeben, und der Dienst ist nicht angehalten.

## Ablehnungen und was zu tun ist

| Code | Bedeutung | Abhilfe |
|---|---|---|
| `CONNECT-CONSENT-MISSING` | Die Person lässt den Dienst den Zugang nutzen, aber die Vollmacht für die Nutzung ohne sie ist beendet oder abgelaufen. | Arbeitet die Person selbst mit dem Dienst, braucht es keine Vollmacht. Für die Nutzung ohne sie wählt sie den Dienst am Zugang ab und erneut aus; das legt eine neue Vollmacht an. Befristete Vollmachten (`CONNECT_MANDATE_DAYS`) verlängern sich außerdem, sobald die Person sich anmeldet oder selbst mit dem Dienst arbeitet. |
| `CONNECT-NOT-ALLOWED` | Der Zugang gehört nicht dieser Person, der Dienst ist nicht ausgewählt, oder es gibt den Zugang nicht. Das Register unterscheidet diese Fälle nach außen nicht. | Die Eigentümerin des Zugangs prüft unter „Meine Zugänge“, welche Dienste ausgewählt sind. |
| `CONNECT-FORBIDDEN` | Der Betreiber hat die Person als ausgeschieden entfernt ([Ausgeschiedene Personen entfernen](ausgeschiedene-personen.md)). | Keine; der Dienst beendet seine Arbeit für diese Person. Ist sie irrtümlich entfernt worden, wird sie beim Anmeldedienst wieder aktiviert, meldet sich an und legt ihre Zugänge neu an. |
| `CONNECT-TARGET-NOT-APPROVED` | Die Freigabe des Ziels wurde zurückgezogen. | Eine Person mit der Rolle `connect-admin` gibt das Ziel wieder frei. |
| `CONNECT-SERVICE-HELD` | Der Dienst hat in einer Stunde Zugänge zu vieler Personen abgerufen und ist angehalten. | Eine Person mit der Rolle `connect-admin` prüft den Vorgang und gibt den Dienst frei. |
| `CONNECT-INVALID` | Der Abruf ist fehlerhaft aufgebaut. | Fehler im aufrufenden Dienst; mit der Korrelationskennung an den Betrieb melden. |

In jedem dieser Fälle übergibt das Register nichts. Der aufrufende Dienst
erhält das gemeinsame Fehlerformat der Plattform (`error.v1`): den Code, seine
Fehlerklasse, eine Meldung aus dem Meldungskatalog der Plattform und die
Korrelationskennung der Anfrage. Die Antwort nennt weder Ziel noch Zugang noch
Einzelheiten der Ablehnung; der Dienst nennt der Person damit den Grund und die
Kennung, unter der der Betrieb den Vorgang im Audit findet.

## Nachvollziehen

- Jede Person sieht unter „Meine Nutzungen“, wann welcher Dienst welchen
  ihrer Zugänge genutzt hat.
- Jede Übergabe steht im Journal (`account.used` mit Dienst, Zugang, Person
  und der Angabe, ob die Person selbst dabei war) und im Audit (Vorgang
  `use_account`). Jede Ablehnung steht im Audit mit ihrem Code.
- Die Audit-Zeile trägt die Korrelationskennung des Ablaufs oder Auftrags, der
  den Zugang gebraucht hat. So lässt sich von einem Lauf auf die Nutzung
  schließen und umgekehrt.

Konten, die keiner Person, sondern dem Dienstkonto eines Dienstes gehören
(Dokumentquellen), beschreibt [Konten für Dienste](konten-fuer-dienste.md).
