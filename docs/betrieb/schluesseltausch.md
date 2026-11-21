# Schlüsseltausch im Verbindungsregister

Gilt für die Ablage `connections/credentials` (gespeicherte Zugangsdaten). Der
Tausch läuft im Betrieb. Eine Nutzung, die genau in den Augenblick des Tauschs
fällt, kann einmal mit einem Fehler enden und gelingt bei der Wiederholung.

## Wann

- planmäßig nach dem Schlüsselplan der Installation,
- sofort, wenn ein Schlüssel oder eine Sicherung des Schlüssel-Volumes in
  fremde Hände gelangt sein kann,
- nach dem Ausscheiden einer Person mit Zugriff auf das Schlüssel-Volume.

## Ablauf mit Schlüsseldateien (`CONNECTIONS_KEY_PROVIDER=file`)

1. Sicherung von Datenbank und Schlüssel-Volume anlegen (beide gehören
   zusammen; eine Datenbank ohne ihre Schlüssel ist nicht lesbar).
2. Im Container des Registers ausführen:

   ```sh
   python -m papaia_connections.main rotate-keys
   ```

   Der Befehl legt einen neuen Hauptschlüssel an, verschlüsselt jeden
   gespeicherten Zugang neu (neuer Datenschlüssel, neuer Zufallswert) und
   löscht die Schlüsseldateien, die nichts mehr brauchen. Ausgabe, Beispiel:
   `12 credentials re-encrypted under k2, retired: k1`. Die Ausgabe nennt nur
   Anzahlen und Schlüsselkennungen.
3. Prüfen: `python -m papaia_connections.main verify-journal` meldet
   `journal ok`; im Journal stehen `keys.rotated` und `keys.retired`, im Audit
   eine Zeile `config_changed` des Schreibers
   `papaia-connections/rotate-keys`. Eine Nutzung eines Kontos funktioniert
   weiter.
4. Neue Sicherung von Datenbank und Schlüssel-Volume anlegen. Ältere
   Sicherungen enthalten den alten Schlüssel und die alten Daten; sie nach dem
   Sicherungsplan vernichten, wenn der Tausch wegen eines Verdachts erfolgte.

Danach öffnet der alte Hauptschlüssel keinen gespeicherten Zugang mehr, auch
nicht aus einer Kopie der Schlüsseldatei.

Meldet der Befehl `keys not changed`, ist nichts verloren: Der bisherige
Schlüssel bleibt gültig, der Befehl kann wiederholt werden. Bleibt eine alte
Schlüsseldatei stehen, wurde während des Tauschs ein Konto angelegt; den Befehl
erneut ausführen.

## Ablauf mit Schlüsseldienst (`openbao`) oder Hardwaremodul (`pkcs11`)

1. Neue Schlüsselversion im Schlüsseldienst erzeugen bzw. den neuen Schlüssel
   im Hardwaremodul in der Schlüsselzeremonie anlegen.
2. `python -m papaia_connections.main rotate-keys` ausführen; alle Zugänge
   werden unter dem aktiven Schlüssel neu verschlüsselt.
3. Die alte Schlüsselversion im Schlüsseldienst für die Entschlüsselung
   sperren bzw. den alten Schlüssel im Hardwaremodul nach dessen Verfahren
   entfernen.
4. Prüfen wie oben.

## Was der Tausch nicht abdeckt

Der Schlüssel der Journalmarken (`journal.hmac` bzw. der Schlüssel im
Schlüsseldienst) bleibt unverändert; ein Tausch würde die Prüfung der
bisherigen Einträge brechen. Zertifikate des Dienstes werden über die PKI der
Plattform getauscht.
