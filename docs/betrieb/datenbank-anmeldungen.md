# Anmeldungen der Datenbank

Das Verbindungsregister arbeitet mit zwei Anmeldungen an seiner Datenbank.

| Anmeldung | Einstellung | Wer nutzt sie | Rechte |
|---|---|---|---|
| Eigentümer des Schemas | `CONNECTIONS_MIGRATE_DB_URL` | nur der Init-Container `connections-migrate` | legt Tabellen, Trigger und Rollen an |
| Anmeldung des Dienstes | `CONNECTIONS_DB_URL` | der laufende Dienst | nur Daten; das Journal nur lesen und anhängen; den Vier-Augen-Wert über eine Funktion setzen |

## Ablauf beim Start und nach einem Update

1. Der Init-Container `connections-migrate` (`python -m papaia_connections.main
   migrate`) spielt die Migrationen als Eigentümer ein und nimmt die
   Anmeldung des Dienstes in die Rolle `connections_app` auf. Von
   `CONNECTIONS_DB_URL` liest er nur den Namen der Anmeldung. Danach endet er.
2. Erst wenn er erfolgreich beendet ist, startet der Dienst
   (`depends_on` mit `service_completed_successfully`, Beispiel in der README).

Die Anmeldung des Dienstes legt die Datenbankverwaltung einmal an, ohne
weitere Attribute: `CREATE ROLE connections_service LOGIN PASSWORD '…';`.
Sie darf auf dem Schema `public` nichts anlegen (ab PostgreSQL 15 die
Vorgabe).

## Wann der Dienst nicht startet

Der Dienst startet nicht und meldet `not started: …`, wenn

- `CONNECTIONS_MIGRATE_DB_URL` in seiner Umgebung steht (die Einstellung gehört
  nur zum Init-Container),
- seine Anmeldung das Schema ändern könnte (Eigentümer, Superuser,
  `CREATEROLE` oder `CREATE` auf dem Schema),
- eine Migration fehlt (zuerst `connections-migrate` laufen lassen).

`migrate` lehnt gleiche Anmeldungen für Eigentümer und Dienst ab
(`not migrated: …`). Die Meldungen nennen die Einstellung, nie eine Adresse
oder ein Passwort.

## Entwicklung

Nur in der Entwicklung erlaubt `CONNECTIONS_DEV_OWNER_LOGIN=true` eine einzige
Anmeldung für beides: Der Dienst spielt die Migrationen dann selbst ein und
warnt bei jedem Start. Im Profil `kritis` wird die Einstellung abgelehnt.
