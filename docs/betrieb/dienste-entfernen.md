# Deinstallierte Dienste entfernen

Wird ein Dienst, etwa ein Add-on, endgültig deinstalliert, bleiben im Register
seine Zugänge, seine Bindungen an Konten von Personen und Gruppen und seine
Vollmachten zurück. Ein später unter demselben Namen installierter Dienst soll
davon nichts erhalten. Der Befehl `remove-service` entfernt sie.

## Wann

Nachdem der Dienst deinstalliert ist: Er steht nicht mehr in
`CONNECT_SERVICE_CLIENTS` und `CONNECT_DELEGATE_CLIENTS`, und das Register ist
mit dieser Konfiguration neu gestartet. Solange eine der beiden Einstellungen
den Dienst noch nennt, lehnt der Befehl das bestätigte Entfernen ab: Personen
und Verwaltung könnten ihm sonst sofort wieder Konten geben.

## Was entfernt wird und was bleibt

Entfernt werden in einem Schritt:

- jeder Zugang eines Dienstkontos des Dienstes (`service:<Dienstkonto>`) mit
  seinen Zugangsdaten (verschlüsselter Datensatz und sein umschlossener
  Datenschlüssel);
- der Dienst aus den Konten von Personen und Gruppen; die Konten selbst
  bleiben mit ihren Zugangsdaten;
- alle Vollmachten des Dienstes, auch beendete, und eine Sperre gegen ihn.

Es bleiben: die anderen Dienste, Personen, Ziele, Schlüssel und das Journal.

## Ablauf

Wie beim [Entfernen ausgeschiedener Personen](ausgeschiedene-personen.md)
braucht der Befehl die Anmeldung des Schema-Eigentümers
(`CONNECT_MIGRATE_DB_URL`) und den Schlüssel der Journalmarken; er läuft im
Container des Registers:

```sh
CONNECT_MIGRATE_DB_URL="postgresql://connect_owner:$(cat secrets/connect-owner-db-password)@connect-db:5432/connect" \
  docker compose exec -e CONNECT_MIGRATE_DB_URL connect \
  python -m papaia_connect.main remove-service <dienst>
```

`<dienst>` ist der Name aus `CONNECT_SERVICE_CLIENTS` (etwa `flow`), nicht der
Name des Moduls (`papaia-flow`); ein Modulname wird mit Rückgabewert 2
abgelehnt. Ein Name, zu dem das Register nichts hält, meldet
`nothing to remove for service <dienst>` und endet mit 0.

1. **Probelauf.** Ohne weitere Angabe (oder mit `--dry-run`) entfernt der
   Befehl nichts. Er nennt die Anzahlen und die Kennungen der Zugänge, die
   entfernt bzw. vom Dienst gelöst würden, nie Zugangsdaten, Benutzernamen
   oder Bezeichnungen:

   ```text
   dry run, nothing removed: 1 accounts, 1 credentials, 2 mandates, 2 accounts unbound, 1 hold
     remove account <kennung>
     take the service from account <kennung>
     ...
   to remove: add --confirm --operator NAME --reason TEXT
   ```
2. **Bestätigen.** Derselbe Aufruf mit
   `--confirm --operator <name> --reason "<grund>"`; ohne beide Angaben
   entfernt der Befehl nichts (Rückgabewert 2).
3. **Prüfen.** `python -m papaia_connect.main verify-journal` meldet
   `journal ok`.

Rückgabewert 1 bedeutet, dass nichts entfernt wurde (Dienst noch
konfiguriert, Datenbank nicht erreichbar, Eigentümer-Anmeldung fehlt,
Schlüssel der Journalmarken nicht verfügbar).

## Nachweis im Journal

Die Entfernung, ihr Journaleintrag und ihre Audit-Zeile werden gemeinsam
geschrieben. Das Journal erhält genau einen Eintrag `service-removed` mit dem
Dienst, den Anzahlen, den Kennungen der entfernten Zugänge, der ausführenden
Person und dem Grund; das Audit eine Zeile `config_changed` des Schreibers
`papaia-connect/remove-service`. Zugangsdaten stehen nie darin.
