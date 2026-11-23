# Sicherung, Wiederherstellung und Aktualisierung des Verbindungsregisters

Gilt für eine eigenständige Installation mit Docker Compose (README,
„Installation“). Im Kernprofil `connections` von papaia sichert und
wiederherstellt der Kern Datenbank und Schlüssel-Volume gemeinsam; dort gilt
die Anleitung des Kerns.

## Was zusammengehört

- Die Datenbank hält die versiegelten Zugangsdaten und die eingepackten
  Datenschlüssel.
- Das Volume `connections-keys` hält die Hauptschlüssel und den
  Journal-Schlüssel.

Eine Datenbank ohne ihre Schlüssel ist nicht lesbar, Schlüssel ohne Datenbank
sind wertlos. Beide werden immer zusammen und vom selben Zeitpunkt gesichert
und wiederhergestellt. Mit dem Schlüsseldienst `openbao` oder einem Token
(`pkcs11`) liegt der Hauptschlüssel dort und wird nach dessen eigenem Verfahren
gesichert; das Volume gehört trotzdem zur Sicherung.

## Sicherung

1. Register anhalten, damit zwischen beiden Kopien weder geschrieben noch ein
   Schlüssel getauscht wird: `docker compose stop connections`.
2. Datenbank sichern:
   `docker compose exec -T connections-db pg_dump --username connections_owner
   --dbname connections --format custom > connections-db.dump`.
3. Schlüssel-Volume sichern:
   `docker compose run --rm --no-deps -T --entrypoint tar connections
   -C /var/lib/connections/keys -cf - . > connections-keys.tar`.
4. Register wieder starten: `docker compose start connections`.

Beide Dateien enthalten Geheimnisse: verschlüsselt und getrennt von den
Passwortdateien der Datenbank aufbewahren. Zwischen einer Sicherung und ihrer
Wiederherstellungsprobe kein `rotate-keys` ausführen; es löscht
Hauptschlüssel, die die ältere Sicherung noch braucht.

## Wiederherstellung

In eine Installation mit neuen, leeren Volumes und denselben Passwortdateien:

1. `docker compose up -d connections-db`
2. `docker compose run --rm connections-migrate` (legt die Rollen des Schemas
   an)
3. `docker compose exec -T connections-db pg_restore --username
   connections_owner --dbname connections --clean --if-exists
   --single-transaction < connections-db.dump`
4. `docker compose run --rm --no-deps -T --entrypoint tar connections
   -C /var/lib/connections/keys -xf - < connections-keys.tar`
5. `docker compose run --rm --no-deps connections verify-journal` meldet ein
   intaktes Journal (Kette und Marken mit dem wiederhergestellten
   Journal-Schlüssel).
6. `docker compose up -d connections`, danach einen Dienst ein Konto einmal
   nutzen lassen: Das öffnet einen Zugang mit dem wiederhergestellten
   Hauptschlüssel.

## Aktualisierung

1. CHANGELOG aller Zwischenversionen lesen und eine Sicherung anlegen.
2. Signatur des neuen Images prüfen (README, „Verifying the image“) und
   `CONNECTIONS_IMAGE` auf Version und Digest setzen.
3. `docker compose up -d`: Der Init-Container `connections-migrate` spielt die
   neuen Migrationen als Eigentümer des Schemas ein; das Register wartet darauf
   und startet nicht auf einem Schema mit fehlender oder geänderter Migration.
4. Prüfen: `docker compose logs connections-migrate` nennt die eingespielten
   Migrationen; `verify-journal` wie oben.

**Zurück zur Vorversion.** Migrationen laufen nur vorwärts, und ein älteres
Image bemerkt ein neueres Schema nicht. Deshalb: Register anhalten, die
Sicherung aus Schritt 1 (Datenbank und Schlüssel-Volume) wiederherstellen und
`CONNECTIONS_IMAGE` auf den vorherigen Digest setzen. Nutzungen und Änderungen
nach der Sicherung fehlen danach im Register; ihre Audit-Zeilen bleiben beim
Audit-Dienst.
