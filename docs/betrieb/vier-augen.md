# Vier-Augen-Prinzip bei der Freigabe von Zielen

Ob eine zweite Person ein neues Ziel (Mailserver, Kalender, Datenbank)
freigibt, entscheidet eine einzige Einstellung der Plattform:
`approvals.four_eyes` (`on` oder `off`, Vorgabe `off`). Die Verwaltung schaltet
sie im Kern um; sie gilt dann für alle Module. Das Verbindungsregister liest
sie aus dem Plattformkatalog (`platform/services.json`) und hat keine eigene
Einstellung. Eine Änderung wirkt spätestens nach 60 Sekunden.

| Lage | Wer gibt frei | Audit |
|---|---|---|
| `off` | Die Verwaltungsperson, die das Ziel anlegt, gibt es selbst frei. | Die Audit-Zeile trägt `selbstfreigabe: true`. |
| `on` | Eine zweite Person: eine andere Person mit `connections-admin` oder eine Person mit der Rolle „Bestätigung“ (`papaia-confirm`). | Die eigene Freigabe wird mit `CONNECTIONS-FOUR-EYES` abgelehnt; die Ablehnung steht im Audit. |
| Profil `kritis` | Immer eine zweite Person, gleich was der Katalog sagt. | wie `on` |
| Kein gültiger Katalog | Immer eine zweite Person. | wie `on` |

Die Datenbank des Registers führt die Einstellung mit (`settings.four_eyes`)
und lehnt die Freigabe durch die anlegende Person auch bei einem direkten
Schreibzugriff ab. Der Dienst setzt den Wert mit seiner eigenen Anmeldung
über eine einzige Funktion (`set_four_eyes`), die nur diesen Wert ändert; die
Eigentümer-Anmeldung der Datenbank braucht er dafür nicht
([Anmeldungen der Datenbank](datenbank-anmeldungen.md)). Jede Übernahme steht
als `config_changed` im Audit.

## Prüfen

- Den Katalog bindet der Kern schreibgeschützt ein; der Pfad steht in
  `CONNECTIONS_PLATFORM_CATALOG` (Vorgabe `/etc/papaia/platform/services.json`).
- Fehlt der Katalog oder ist er ungültig, meldet das Dienstprotokoll
  `catalog services.json` mit dem Grund; bis dahin gilt das Vier-Augen-Prinzip.
- Das Protokoll nennt jede Übernahme in die Datenbank
  (`four eyes in the database: on|off`).
