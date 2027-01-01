# Ausgeschiedene Personen entfernen

Eine Person löscht ihre Zugänge selbst. Hat sie das Unternehmen verlassen,
kann sie das nicht mehr. Dann entfernt der Betreiber sie mit dem Befehl
`remove-person`. Danach kann kein Dienst ihre Zugangsdaten mehr nutzen, auch
nicht mit einer Vollmacht ohne Ende (`CONNECT_MANDATE_DAYS=0`).

## Wann

Nachdem die Person beim Anmeldedienst deaktiviert ist. Das Deaktivieren ist
ein eigener Schritt des Betreibers und nicht Teil dieses Befehls. Wer die
Person zuerst entfernt und sie erst danach deaktiviert, lässt eine Lücke:
Meldet sie sich dazwischen noch einmal an, ist sie wieder bekannt (siehe
„Was die Entfernung bewirkt“).

Hat die Person vorher eine Auskunft oder einen Export ihrer Daten verlangt,
zuerst den Export erstellen (`export-exit --out DATEI`, enthält keine
Zugangsdaten) und erst danach entfernen.

## Was entfernt wird und was bleibt

Entfernt werden in einem Schritt:

- jeder eigene Zugang der Person (Eigentümer `person:<subjekt>`) mit seinen
  Zugangsdaten (verschlüsselter Datensatz und sein umschlossener
  Datenschlüssel) und seinen Vollmachten;
- jeder Gruppenzugang, den die Person angelegt hat, in einer Gruppe, der
  sonst keine bekannte Person angehört;
- ihr Eintrag in der Tabelle `persons` (Subjekt und Gruppen).

Es bleiben:

- **Gruppenzugänge, die andere Personen nutzen.** Gehört eine weitere
  bekannte Person der Gruppe an, bleibt der Zugang mit Zugangsdaten und
  Vollmachten, auch wenn die ausgeschiedene Person ihn angelegt hat.
  Gruppenzugänge, die eine andere Person angelegt hat, entfernt der Befehl
  nie. Bekannt ist eine Person, sobald das Register ein Token von ihr geprüft
  hat. Die Gruppen der ausgeschiedenen Person stammen aus ihrem letzten
  geprüften Token.
- **Die Einträge im Journal** bis zum Ablauf ihrer Frist (180 Tage Vorgabe,
  siehe [Aufbewahrung des Journals](journal-aufbewahrung.md)), auch die Kopie
  auf einmal beschreibbarem Speicher mit ihrer eigenen Frist.
- **Audit-Zeilen** beim Audit-Dienst nach dessen Frist.
- **Sicherungen** der Datenbank enthalten die Daten bis zu ihrer Vernichtung
  nach dem Sicherungsplan.

## Ablauf

Der Befehl braucht die Anmeldung des Schema-Eigentümers
(`CONNECT_MIGRATE_DB_URL`), wie `migrate`, und den Schlüssel der
Journalmarken. Er läuft deshalb im Container des Registers, dem die
Eigentümer-Anmeldung nur für diesen Aufruf mitgegeben wird. Das Kennwort
steht nicht auf der Kommandozeile, sondern kommt aus der Datei:

```sh
CONNECT_MIGRATE_DB_URL="postgresql://connect_owner:$(cat secrets/connect-owner-db-password)@connect-db:5432/connect" \
  docker compose exec -e CONNECT_MIGRATE_DB_URL connect \
  python -m papaia_connect.main remove-person <subjekt>
```

`<subjekt>` ist das Subjekt (`sub`) der Person beim Anmeldedienst. Erlaubt
sind Buchstaben, Ziffern und `. _ @ : -`, höchstens 255 Zeichen, ohne
Leerzeichen; ein anderes Subjekt lehnt der Befehl mit Rückgabewert 2 ab.

1. **Probelauf.** Ohne weitere Angabe (oder mit `--dry-run`) entfernt der
   Befehl nichts. Er nennt die Anzahlen je Art und die Kennungen der Zugänge,
   die entfernt würden, und die Gruppenzugänge, die bleiben. Er nennt keine
   Zugangsdaten, keine Benutzernamen und keine Bezeichnungen. Beispiel:

   ```text
   dry run, nothing removed: 3 accounts, 3 credentials, 6 mandates, 1 person entry
     remove account <kennung>
     ...
     kept team account <kennung> (shared or added by another person)
   to remove: add --confirm --operator NAME --reason TEXT
   ```

   Die bleibenden Gruppenzugänge mit den übrigen Mitgliedern der Gruppe
   klären, bevor bestätigt wird.
2. **Bestätigen.** Derselbe Aufruf mit
   `--confirm --operator <name> --reason "<grund>"`. `--operator` nennt die
   ausführende Person (Kennung wie ein Subjekt, höchstens 64 Zeichen),
   `--reason` den Grund in einer Zeile (höchstens 200 Zeichen, ohne
   Personendaten Dritter). Ohne beide Angaben entfernt der Befehl nichts
   (Rückgabewert 2). Ausgabe:
   `removed: 3 accounts, 3 credentials, 6 mandates, 1 person entry; kept team accounts: 1`.
3. **Prüfen.** `python -m papaia_connect.main verify-journal` meldet
   `journal ok`.

Der Befehl ist wiederholbar: Ein zweiter Lauf findet nichts, meldet
`nothing to remove for <subjekt>`, schreibt nichts und endet mit 0.
Rückgabewert 1 bedeutet, dass nichts entfernt wurde (Datenbank nicht
erreichbar, Eigentümer-Anmeldung fehlt, Schlüssel der Journalmarken nicht
verfügbar); die Meldung nennt die Einstellung, nie eine Adresse mit Kennwort.

## Was die Entfernung bewirkt

- Ein Dienst, der danach Zugangsdaten für diese Person abruft, erhält
  `CONNECT-FORBIDDEN`; das Register entschlüsselt dabei nichts. Das gilt
  für jeden Zugang, auch für Gruppenzugänge, die bleiben.
- Die Ablehnung gilt, solange das Journal den Eintrag `person-removed` hält
  und die Person sich nicht wieder anmeldet. Wird sie beim Anmeldedienst
  wieder aktiviert und meldet sich an, ist sie wieder bekannt; ihre
  entfernten Zugänge bleiben entfernt.

## Nachweis im Journal

Die Entfernung, ihr Journaleintrag und ihre Audit-Zeile werden gemeinsam
geschrieben: Lässt sich der Eintrag nicht schreiben, wird nichts entfernt.

- **Journal:** genau ein Eintrag `person-removed` mit Subjekt, Anzahl und
  Kennungen der entfernten Zugänge, Anzahl der Zugangsdaten, Vollmachten und
  bleibenden Gruppenzugänge, ausführender Person und Grund. Er ist wie jeder
  Eintrag verkettet und mit dem HMAC markiert; `verify-journal` prüft ihn.
  Die früheren Einträge `account.added` derselben Kennungen zeigen, welche
  Zugänge es waren. Zugangsdaten stehen nie im Journal.
- **Audit:** eine Zeile `config_changed` des Schreibers
  `papaia-connect/remove-person` mit der Zahl der entfernten Zugänge
  und eigener Korrelationskennung.

## Verbindungen zu Microsoft 365

Hat die Person Microsoft 365 verbunden, nimmt `remove-person` die Verbindung samt Token und offene
Vorgänge mit; die Vorschau nennt sie (`connections`, `open processes`). Der Administrator des
Kunden ruft zusätzlich im Mandanten die Sitzungen der Person zurück; siehe
`microsoft-365-personen.md`.
