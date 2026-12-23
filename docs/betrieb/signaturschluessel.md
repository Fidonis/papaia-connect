# Signaturschlüssel für das Ziel `m365`

Für Microsoft 365 meldet sich das Add-on (Modul `papaia-m365`) an Entra ID als
Anwendung mit einem Zertifikat an. Der Beweis ist eine kurzlebige signierte
Zusicherung (Client Assertion). Der private Schlüssel dazu liegt im
Schlüsseldienst (OpenBao Transit oder ein PKCS#11-Hardwaremodul) und verlässt
ihn nie; das Register und das Modul sehen nur Signaturen und das öffentliche
Zertifikat. Diese Seite beschreibt Schlüssel, Rollen, Policies und die
Schlüsselzeremonie. Ziel, Konto und Übergabe folgen mit dem Ziel `m365`
selbst; Entscheidung und Begründung: `docs/adr/0004-target-m365-signed-client-assertions.md`.

## Was geschützt wird und was nicht

- Der Schlüssel ist RSA-2048 und im Schlüsseldienst erzeugt. Bei OpenBao ist
  er mit `exportable=false` angelegt, im Hardwaremodul mit `SENSITIVE`,
  `EXTRACTABLE=false`, `NEVER_EXTRACTABLE`, `ALWAYS_SENSITIVE` und `LOCAL`.
  Der Anbieter lehnt einen Schlüssel ab, der diese Merkmale nicht hat
  (Hardwaremodul: vor jeder Signatur; OpenBao: bei der Prüfung `check`, die der
  Dienst mit dem Ziel `m365` vor der Nutzung eines Schlüssels aufruft; bis dahin
  ist sie nicht im Start verdrahtet).
- **Bei OpenBao schützt die Policy, nicht das Merkmal.** `exportable` lässt
  sich von `false` auf `true` umstellen, wenn jemand die Konfiguration des
  Schlüssels schreiben darf, und nie zurück (die Rückstellung antwortet mit 200
  und ändert nichts). Ein einmal umgestellter Schlüssel gilt als verbrannt: neue
  Schlüsselversion, neues Zertifikat, neu beim Kunden hochladen. Wer Policies
  schreiben darf, ein Root-Token oder `sudo` besitzt oder die Zugangsdaten des
  Verwalters erreicht, hebt den Schutz auf; das merkt das Register nicht. Das
  Register prüft beim Zugriff nur das Merkmal.
- Ein Hardwaremodul schützt durch die Merkmale des Objekts. Deshalb erlaubt das
  Profil `kritis` für Signaturschlüssel nur `CONNECT_KEY_PROVIDER=pkcs11`. Der
  Anbieter `file` kann solche Schlüssel nicht halten (eine Datei ist lesbar)
  und wird mit `CONNECT-KEYS` abgelehnt.
- Eine Zusicherung ist ein Inhaber-Token ohne Bindung: wer sie in ihren zwei
  Minuten besitzt, löst sie von überall ein. Deshalb gehört **kein `log_raw`**
  an die Audit-Geräte des Schlüsseldienstes.

## Zwei Zugänge, getrennt

| Zugang | Wer | Darf | Variable |
|---|---|---|---|
| Dienst-Token | das laufende Register | signieren, öffentlichen Schlüssel lesen | `CONNECT_M365_SIGN_TOKEN_FILE` |
| Verwalter-Token | der Befehl `m365-key` auf dem Betriebsrechner | Schlüssel anlegen, neue Version, sperren, kürzen, signieren (für das Zertifikat) | `CONNECT_M365_MANAGER_TOKEN_FILE` |

Das Dienst-Token ist nicht das des AES- und HMAC-Pfades
(`CONNECT_OPENBAO_TOKEN_FILE`), und das Verwalter-Token liegt nie im Dienst:
Die Fabrik der Schlüsselanbieter (`assertion_keys_from_env`) lehnt eine
Umgebung des Dienstes ab, in der `CONNECT_M365_MANAGER_TOKEN_FILE` oder
`CONNECT_M365_MANAGER_PKCS11_PIN_FILE` gesetzt ist. Der Start des Dienstes ruft
sie erst mit dem Ziel `m365` selbst auf; bis dahin ist diese Sperre nicht im
Start verdrahtet. Die
Token-Dateien sind für Gruppe und andere nicht lesbar (Modus 0600).

## OpenBao: Policies und Token

Die Policies liegen als Dateien unter `deploy/openbao/`. Der Schlüsselname
steht darin ausgeschrieben, ohne Glob: Ein Glob über Schlüsselnamen erfasste
auch `…/config` und `…/export`. Je Anwendung eine Policy je Rolle; der Schlüssel
heißt `m365-<Anwendung>`:

```sh
sed 's/m365-example/m365-acme/g' deploy/openbao/connect-m365-sign.hcl \
  | bao policy write connect-m365-sign-acme -
sed 's/m365-example/m365-acme/g' deploy/openbao/connect-m365-manage.hcl \
  | bao policy write connect-m365-manage-acme -
bao token create -policy=connect-m365-sign-acme -no-default-policy -period=24h
bao token create -policy=connect-m365-manage-acme -no-default-policy -ttl=1h
```

Die Token nicht auf dem Bildschirm stehen lassen; sie gehören in Dateien mit
Modus 0600 (`-format=json`, Feld `auth.client_token`). Das Dienst-Token ist
erneuerbar (`-period`) und muss vor Ablauf erneuert werden; läuft es ab, schlägt
jede Signatur mit `CONNECT-KEYS` fehl.

**Dienst-Policy.** `update` auf `transit/sign/<Schlüssel>` und `read` auf
`transit/keys/<Schlüssel>`. Erlaubte Parameter beim Signieren: `input`,
`hash_algorithm` = `sha2-256`, `signature_algorithm` = `pss` oder `pkcs1v15`,
`salt_length` = `hash`, `key_version`. `batch_input` (viele Signaturen in einem
Aufruf), andere Hashes, `prehashed`, `context` und `marshaling_algorithm` sind
gesperrt, ebenso der Pfad mit dem Hash darin. Die Policy erzwingt Algorithmus
und Salt nicht; das Register setzt `signature_algorithm`, `hash_algorithm` und
`salt_length` in jedem Aufruf selbst (ohne Angabe signiert Transit PSS mit dem
größten Salt, den Entra nicht annimmt).

**Verwalter-Policy.** Anlegen und Lesen des Schlüssels (nur Typ `rsa-2048`),
`config` (nur `min_decryption_version` und `min_encryption_version`), `rotate`,
`trim` und Signieren mit denselben Grenzen wie oben (das selbstsignierte
Zertifikat wird vom Schlüssel selbst signiert). Auf dem Schlüssel und auf
`config` lehnt `denied_parameters` die Parameter `exportable` und
`allow_plaintext_backup` mit **leerer Liste** ab, also in jedem Wert; eine Liste
wie `["true"]` ließe sich mit JSON `true` oder `"1"` umgehen. Deshalb wird der
Schlüssel ohne diese Parameter angelegt (`false` ist der Standard) und danach
gelesen und geprüft. Nicht erlaubt: `export`, `backup`, `restore`, `import`,
`import_version`, `csr`, Löschen, `sudo`.

Prüfung nach dem Einspielen (jeweils mit dem Token der Rolle): Export, Backup
und `config` mit dem Dienst-Token → 403; `config` mit `exportable=true` mit dem
Verwalter-Token → 403. Die Tests des Registers (`make test-live`) tun genau
das gegen einen echten OpenBao mit diesen Dateien.

## PKCS#11

Der Schlüssel wird im Token erzeugt, als Objektpaar mit dem Label
`m365-<Anwendung>.v<Version>`. Der Anbieter verlangt beim Öffnen des Tokens `SHA256_RSA_PKCS`
und `SHA256_RSA_PKCS_PSS` (der Befehl zusätzlich `RSA_PKCS_KEY_PAIR_GEN`) und
lehnt ein Modul ohne sie ab; es gibt keinen Rückfall auf einen Schlüssel
außerhalb. Vor jeder Nutzung müssen am privaten Schlüssel `SENSITIVE`,
`NEVER_EXTRACTABLE`, `ALWAYS_SENSITIVE` und `LOCAL` gesetzt und `EXTRACTABLE`
nicht gesetzt sein: Ein importierter oder zeitweise extrahierbarer Schlüssel
wird abgelehnt. Ob ein Hardwaremodul PSS mit der Salt-Länge 32 signiert, ist
auf diesem Modul zu zeigen; SoftHSM2 tut es.

Der Befehl kann mit einer eigenen PIN-Datei laufen
(`CONNECT_M365_MANAGER_PKCS11_PIN_FILE`, sonst `CONNECT_PKCS11_PIN_FILE`). Ob
sich Dienst und Verwalter im Modul durch getrennte Benutzer oder Partitionen
trennen lassen, bestimmt das Modul.

## Die Zeremonie

Der Befehl läuft im Container des Registers oder auf dem Betriebsrechner mit
dem Login des Schemaeigentümers (`CONNECT_MIGRATE_DB_URL`, wie
`remove-person`), dem Verwalter-Zugang des Schlüsseldienstes und dem Schlüssel
der Journalmarken. Er ist **kein** Teil des laufenden Dienstes.

```sh
python -m papaia_connect.main m365-key list [ANWENDUNG]
python -m papaia_connect.main m365-key create ANWENDUNG
python -m papaia_connect.main m365-key certificate ANWENDUNG VERSION
python -m papaia_connect.main m365-key activate ANWENDUNG VERSION
python -m papaia_connect.main m365-key retire ANWENDUNG VERSION
python -m papaia_connect.main m365-key csr ANWENDUNG VERSION
```

`create`, `activate`, `retire` und `csr` sind ein **Probelauf**, solange
`--confirm` fehlt: Sie sagen, was sie täten, und ändern nichts. Ausgeführt wird
mit `--confirm --operator NAME --reason TEXT`; `NAME` ist die Person, die den
Schritt verantwortet (kein Leerzeichen, höchstens 64 Zeichen), `TEXT` die
Begründung (höchstens 200 Zeichen). Jeder bestätigte Schritt schreibt einen
Journaleintrag mit dem Betreiber als Akteur und eine Auditzeile
(`config_changed`, Schreiber `papaia-connect/m365-key`) in einer Transaktion mit
der Zustandsänderung. Die Einträge nennen Anwendungs-ID, Schlüsselname, Version
und den SHA-256-Fingerabdruck des Zertifikats, sonst nichts: kein Schlüssel,
kein Token.

| Schritt | Journal | Wirkung |
|---|---|---|
| `create` | `m365.key.created` | neue Schlüsselversion im Schlüsseldienst, selbstsigniertes Zertifikat (12 Monate), Zustand `successor`; gibt Zertifikat (PEM) und Fingerabdrücke aus |
| `activate` | `m365.key.activated` | macht die Version zur verwendeten (`active`); die bisherige bleibt als `previous` signierfähig |
| `retire` | `m365.key.retired` | die Version signiert nicht mehr und kommt nicht zurück (`retired`) |
| `csr` | `m365.csr.issued` | Zertifikatsanforderung für eine Stelle des Kunden, vom Schlüssel signiert |
| `certificate`, `list` | – | zeigen nur Gespeichertes (öffentlich) an |

Das Zertifikat trägt den Namen `CN=papaia-m365-<Anwendung>`. Ausgegeben werden
der SHA-1-Fingerabdruck in Hex (so zeigt ihn das Entra-Portal), `x5t` und
`x5t#S256` (Base64URL, wie im Kopf der Zusicherung). Das öffentliche Zertifikat
ist keine Zugangsinformation und darf weitergegeben werden.

## Schlüsseltausch mit zwei überlappenden Schlüsseln

Zustände einer Version: `successor` (angelegt, signiert, noch nicht verwendet),
`active` (die verwendete), `previous` (abgelöst, signiert noch) und `retired`.
Höchstens eine ist `active`, höchstens eine `successor`, höchstens zwei
signieren. Beide signieren während der ganzen Überlappung; das Umschalten
ändert nur, welche das Register nimmt, und erzeugt keinen Ausfall.

1. `m365-key create ANWENDUNG --confirm …` legt Version 2 an; das Zertifikat
   ausgeben lassen.
2. Der Kunde lädt das neue Zertifikat in der Anwendung hoch (die bisherige
   bleibt). Die **Wirkzeit** des neuen Zertifikats bei Entra abwarten; sie
   ist länger als die zwei Minuten einer Zusicherung.
3. `m365-key activate ANWENDUNG 2 --confirm …`. Schlägt die Anmeldung mit dem
   neuen Zertifikat fehl, schaltet `activate ANWENDUNG 1` zurück.
4. Nach einer Überlappung, die länger ist als die Wirkzeit und die Laufzeit
   bereits ausgegebener Zugriffstoken, den Kunden das alte Zertifikat entfernen
   lassen und `m365-key retire ANWENDUNG 1 --confirm …` ausführen. Das Entfernen
   des alten Zertifikats macht ausgegebene Zugriffstoken nicht ungültig.

Besonderheiten beim Sperren:

- **OpenBao** sperrt nur durch eine Untergrenze (`min_decryption_version` und
  `min_encryption_version`) und kürzt danach mit `trim`. Es lässt sich daher
  nur die **niedrigste** noch signierende Version ausmustern, und nur, solange
  eine höhere bleibt. Meldet die Ausgabe `removed: false`, ist die Version
  gesperrt, aber nicht entfernt.
- **Grenze bei OpenBao:** Eine höhere Version lässt sich nicht ausmustern.
  Wurde nach `activate 2` auf Version 1 zurückgeschaltet, kann Version 2 nicht
  ausgemustert werden; und eine Version 2, deren Zertifikat der Kunde nie
  hochlädt, bleibt `successor`. Solange sie steht, legt `create` keine neue
  Version an (höchstens eine `successor`, höchstens zwei signierend). Der
  einzige Weg heraus ist dann, die Version doch zu verwenden, sobald ihr
  Zertifikat beim Kunden wirkt. Vor einem Rückschalten oder einem Anlegen ohne
  gesicherten Upload also bedenken, dass es bei OpenBao nicht zurückgenommen
  wird; ein Schlüssel im Hardwaremodul hat diese Grenze nicht. Offen für die
  Entscheidung (ADR 0004, Ausmustern einer Version).
- **PKCS#11** vernichtet das Schlüsselpaar im Token. Das ist nicht umkehrbar.
- Ein Befehl, der den Schlüssel angelegt, aber nicht in die Datenbank
  geschrieben hat (etwa bei einem Datenbankfehler), nennt Schlüsselname und
  Version in der Meldung; diese Version im Schlüsseldienst von Hand sperren,
  bevor ein neuer Versuch folgt.

## Ausfall und Fehlerbild

Ist der Schlüsseldienst nicht erreichbar oder verweigert er, endet der Aufruf
mit `CONNECT-KEYS` (HTTP 503) nach einer begrenzten Zeit (3 Sekunden je
Versuch, höchstens zwei Versuche; Hardwaremodul: 10 Sekunden). Es gibt keinen
lokalen Rückfall. Der Fehlertext nennt nur den Vorgang, nie ein Token, eine
Signatur oder einen Schlüsselwert. Zwischengespeichert wird nur Öffentliches
(der öffentliche Schlüssel). Fehlgeschlagene Aufrufe werden gezählt und mit dem
Vorgang im Log vermerkt (`papaia_connect.keys`).

## Sicherung

Ein privater Schlüssel wird weder gesichert noch exportiert, auch nicht über
den Austrittsexport. Die Datenbank enthält nur Zustand und öffentliche
Zertifikate. Nach einer Wiederherstellung braucht das Register denselben
Schlüsseldienst mit seinen Schlüsseln; sonst legt die Zeremonie eine neue
Version an und der Kunde lädt ein neues Zertifikat hoch.
