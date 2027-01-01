# Signaturschlüssel für das Ziel `m365`

Für Microsoft 365 meldet sich das Add-on (`m365-connect`) an Entra ID als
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
  Dienst vor der Nutzung eines Schlüssels aufruft, beim Start und danach alle
  fünf Minuten).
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
  und wird mit `CONNECT-KEYS` abgelehnt, auch beim Anlegen einer Anwendung.
- Eine Zusicherung ist ein Inhaber-Token ohne Bindung: wer sie in ihren zwei
  Minuten besitzt, löst sie von überall und beliebig oft ein. Deshalb gehört
  **kein `log_raw`** an die Audit-Geräte des Schlüsseldienstes.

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
sie beim Start auf, sobald es eine Microsoft-Anwendung gibt; dann endet der
Start mit Fehler (Exit 1), wenn ein Verwalter-Zugang gesetzt ist. Ohne
Anwendung liest der Dienst diese Variablen nicht. Die Token-Dateien sind für Gruppe und andere nicht lesbar (Modus 0600).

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
Modus 0600 (`-format=json`, Feld `auth.client_token`). Das Dienst-Token ist mit
`-period` erneuerbar, und **das Register erneuert es selbst** (`auth/token/renew-self`,
siehe „Betrieb des laufenden Dienstes“). Das gilt nur, solange der Dienst läuft und
eine Anwendung existiert. Steht der Dienst länger als die Periode (24 Stunden),
ist das Token abgelaufen; dann schlägt jede Signatur mit `CONNECT-KEYS` fehl, bis
ein neues Token in der Datei liegt.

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
`trim` und Signieren, aber **nur PKCS#1 v1.5 über SHA-256**: Das selbstsignierte
Zertifikat signiert der Schlüssel selbst, mehr braucht der Verwalter nicht.
`signature_algorithm` ist ein Pflichtparameter (`required_parameters`) und darf
nur `pkcs1v15` sein; ohne Angabe signierte Transit mit `pss`, deshalb genügt
das Weglassen nicht. `salt_length`, `prehashed`, `context`, `marshaling_algorithm`
und `batch_input` sind nicht erlaubt. Eine PS256-Zusicherung (das Standardformat)
kann das Verwalter-Token damit nicht signieren; ein Test gegen einen echten
OpenBao zeigt das. **Verbleibende Lücke, für jede Anwendung:** Eine
RS256-Zusicherung ist dieselbe Operation wie die Signatur des Zertifikats; mit
dem Verwalter-Token lässt sie sich technisch nicht ausschließen. Das betrifft
nicht nur Anwendungen im Format RS256: Entra prüft gegen das hochgeladene
Zertifikat, nicht gegen das Format, das das Register für die Anwendung
eingestellt hat. Auch das Journal sieht eine solche Signatur nicht (es hält nur
die Schritte der Zeremonie fest); das Audit-Gerät von OpenBao sieht sie.
Dagegen stehen ein kurz gültiges Verwalter-Token (`-ttl=1h`), das nur während
der Zeremonie auf dem Betriebsrechner liegt und nie im Dienst, und das
eingeschaltete Audit-Gerät (siehe unten, „Was das Register nicht verhindert“).
Auf dem Schlüssel und auf
`config` lehnt `denied_parameters` die Parameter `exportable` und
`allow_plaintext_backup` mit **leerer Liste** ab, also in jedem Wert; eine Liste
wie `["true"]` ließe sich mit JSON `true` oder `"1"` umgehen. Deshalb wird der
Schlüssel ohne diese Parameter angelegt (`false` ist der Standard) und danach
gelesen und geprüft; die Prüfung (`check`) verlangt außerdem, dass der Schlüssel
nicht importiert ist (`imported_key` ist `false`), vom Typ `rsa-2048` ist und
nicht von selbst rotiert (`auto_rotate_period` ist 0). Nicht erlaubt: `export`, `backup`, `restore`, `import`,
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
wird abgelehnt. Beim Anlegen setzt der Befehl außerdem `CKA_ALLOWED_MECHANISMS`
auf die beiden gebrauchten Mechanismen (`SHA256_RSA_PKCS`,
`SHA256_RSA_PKCS_PSS`) und `SIGN_RECOVER` auf falsch; `check` prüft beides bei
jeder Nutzung. Kann das Modul die Einschränkung nicht, gilt: Im Profil `kritis`
lehnt der Dienst den Schlüssel ab; in anderen Profilen nutzt er ihn und warnt
(`papaia_connect.keys`). Ob ein Hardwaremodul PSS mit der Salt-Länge 32
signiert, ist auf diesem Modul zu zeigen; SoftHSM2 tut es.

**Trennung von Dienst und Verwalter.** Der Befehl kann mit einer eigenen
PIN-Datei laufen (`CONNECT_M365_MANAGER_PKCS11_PIN_FILE`, sonst
`CONNECT_PKCS11_PIN_FILE`). Eine eigene Datei trennt aber nichts, wenn beide
PINs denselben Benutzer des Moduls öffnen: Dann kann der Dienst dasselbe wie der
Verwalter, darunter Schlüssel erzeugen und vernichten. Nur ein Modul mit
getrennten Rollen (verschiedene Benutzer oder Partitionen, der Dienst darf nur
signieren) trennt die beiden. Für das Profil `kritis` ist ein solches Modul eine
**Betriebsvoraussetzung**; das Register kann sie nicht prüfen. Ob `kritis` das
verlangt oder anders gelöst wird, ist vor dem Einsatz festzulegen.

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
python -m papaia_connect.main m365-key resume ANWENDUNG adopt|retire
python -m papaia_connect.main m365-key lost ANWENDUNG
```

`create`, `activate`, `retire`, `csr` und `resume` sind ein **Probelauf**, solange
`--confirm` fehlt: Sie sagen, was sie täten, und ändern nichts. Ausgeführt wird
mit `--confirm --operator NAME --reason TEXT`; `NAME` ist die Person, die den
Schritt verantwortet (kein Leerzeichen, höchstens 64 Zeichen), `TEXT` die
Begründung (höchstens 200 Zeichen). **Ausgabe von `create`, `certificate` und `csr`:**
Auf der Standardausgabe steht nur der PEM-Block, sodass sich
`m365-key certificate ANWENDUNG VERSION > zertifikat.pem` ohne Nacharbeit
hochladen lässt. Hinweise, Probelauf und die Fingerabdrücke stehen auf der
Fehlerausgabe: SHA-1 und SHA-256 hexadezimal (so zeigt sie das Portal) sowie
`x5t` und `x5t#S256` (Base64url, so stehen sie im Kopf der Zusicherung).
Fingerabdrücke sind öffentlich; vergleichen Sie sie im Portal und in der
Einrichtung des Kunden. Jeder bestätigte Schritt schreibt einen
Journaleintrag mit dem Betreiber als Akteur und eine Auditzeile
(`config_changed`, Schreiber `papaia-connect/m365-key`) in einer Transaktion mit
der Zustandsänderung. Die Einträge nennen Anwendungs-ID, Schlüsselname, Version
und den SHA-256-Fingerabdruck des Zertifikats, sonst nichts: kein Schlüssel,
kein Token.

| Schritt | Journal | Wirkung |
|---|---|---|
| `create` | `m365.key.created` | neue Schlüsselversion im Schlüsseldienst, selbstsigniertes Zertifikat (12 Monate), Zustand `successor`; gibt Zertifikat (PEM) und Fingerabdrücke aus |
| `activate` | `m365.key.activated` | macht die Version zur verwendeten (`active`); die bisherige bleibt als `previous` signierfähig |
| `retire` | `m365.key.retired` | die Version signiert nicht mehr und kommt nicht zurück (`retired`); mit `--db-only` nur in der Datenbank (siehe unten) |
| `resume` | `m365.key.adopted` oder `m365.key.retired` | nimmt eine Version auf, die der Schlüsseldienst kennt und die Datenbank nicht (siehe unten) |
| `csr` | `m365.csr.issued` | Zertifikatsanforderung für eine Stelle des Kunden, vom Schlüssel signiert |
| `certificate`, `list` | – | zeigen nur Gespeichertes (öffentlich) an |

Das Zertifikat trägt den Namen `CN=m365-connect-<Anwendung>`. Ausgegeben werden
der SHA-1-Fingerabdruck in Hex (so zeigt ihn das Entra-Portal), `x5t` und
`x5t#S256` (Base64URL, wie im Kopf der Zusicherung). Das öffentliche Zertifikat
ist keine Zugangsinformation und darf weitergegeben werden.

**Ein Schritt je Anwendung zur Zeit.** Jeder bestätigte Schritt hält eine
Sperre der Datenbank (`pg_advisory_lock`, je Anwendung) über den ganzen Schritt
einschließlich der Aufrufe an den Schlüsseldienst und liest den Zustand unter
der Sperre neu. Ein zweiter Schritt für dieselbe Anwendung wird sofort mit
`CONNECT-KEYS` abgelehnt, nicht aufgereiht. Dadurch entstehen weder zwei
Versionen aus zwei gleichzeitigen `create` noch ein Zustand ohne verwendete
Version (die verwendete Version wird nie ausgemustert).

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

- **Schreibende Aufrufe an den Schlüsseldienst werden nie wiederholt.** Bleibt
  die Antwort auf `rotate` aus, ist unbekannt, ob die Version entstand; der
  Befehl schaut nach, er wiederholt nicht. Gelesen wird bis zu zweimal.
- **OpenBao** sperrt nur durch eine Untergrenze (`min_decryption_version` und
  `min_encryption_version`) und kürzt danach mit `trim`. Es lässt sich daher
  nur die **niedrigste** noch signierende Version ausmustern, und nur, solange
  eine höhere bleibt. Meldet die Ausgabe `removed: false`, ist die Version
  gesperrt, aber nicht entfernt.
- **Grenze bei OpenBao und der Ausgang `--db-only`:** Eine höhere Version lässt
  sich nicht ausmustern (Transit sperrt nur unterhalb einer Untergrenze). Für
  eine solche Version gibt es `m365-key retire ANWENDUNG VERSION --db-only
  --confirm …`, **erst nachdem das Zertifikat der Version bei Microsoft entfernt
  ist**. Der Schritt ändert nur die Datenbank (Zustand `retired`, Journal mit
  `db_only: true`, `removed: false`): Der Dienst nimmt die Version nie wieder,
  aber der Schlüssel bleibt im Schlüsseldienst signierfähig. Ungültig wird eine
  damit gebildete Zusicherung allein dadurch, dass das Zertifikat bei Microsoft
  fehlt; der Schlüsseldienst verhindert es nicht. Der Befehl verlangt `--db-only`
  ausdrücklich und lehnt es ab, wo der Schlüsseldienst die Version selbst
  ausmustern kann. Ein Schlüssel im Hardwaremodul hat diese Grenze nicht.
  (ADR 0004, Ausmustern einer Version.)
- **PKCS#11** vernichtet das Schlüsselpaar im Token. Das ist nicht umkehrbar.
- **Unterbrochener Schritt.** Hat `create` die Version im Schlüsseldienst
  angelegt, aber nicht in die Datenbank geschrieben (Datenbankfehler,
  verlorene Antwort, abgebrochener Befehl), lehnt jedes weitere `create` ab, bis
  die Version geklärt ist; es dreht den Schlüssel nie ein zweites Mal. Das
  Zertifikat dieser Version hat noch niemand erhalten. `m365-key resume
  ANWENDUNG adopt` nimmt sie als `successor` auf (Journal `m365.key.adopted`),
  `resume ANWENDUNG retire` mustert sie aus (Journal `m365.key.retired`). Bei
  einem Hardwaremodul wird das Paar dabei vernichtet; Transit kann die höchste
  Version nicht sperren, sie bleibt im Schlüsseldienst signierfähig, ohne dass
  irgendwo ein Zertifikat von ihr bekannt ist. Beides steht im Journal.

## Ausfall und Fehlerbild

Ist der Schlüsseldienst nicht erreichbar oder verweigert er, endet der Aufruf
mit `CONNECT-KEYS` (HTTP 503) nach einer begrenzten Zeit (3 Sekunden je
Versuch; Hardwaremodul: 10 Sekunden). Lesen wird höchstens einmal wiederholt.
Eine **Signatur** wird nur wiederholt, wenn die Verbindung gar nicht zustande
kam (dann kann nichts signiert worden sein), nie nach einem Lesefehler, einer
Zeitüberschreitung der Antwort oder einem 5xx; ein Aufruf erzeugt so höchstens
eine Signatur, und keine zwei Zusicherungen tragen dieselbe `jti`. Schreibende
Aufrufe werden nie wiederholt. Es gibt keinen
lokalen Rückfall. Der Fehlertext nennt nur den Vorgang, nie ein Token, eine
Signatur oder einen Schlüsselwert. Zwischengespeichert wird nur Öffentliches
(der öffentliche Schlüssel). Fehlgeschlagene Aufrufe werden gezählt und mit dem
Vorgang im Log vermerkt (`papaia_connect.keys`).

## Sicherung und Verlust des Schlüssels

Ein privater Schlüssel wird weder gesichert noch exportiert, auch nicht über
den Austrittsexport. Die Datenbank enthält nur Zustand und öffentliche
Zertifikate. Nach einer Wiederherstellung der Datenbank braucht das Register
denselben Schlüsseldienst mit seinen Schlüsseln.

**Hat der Schlüsseldienst den Schlüssel verloren** (neue oder zurückgesetzte
Instanz, gelöschter Schlüssel), gilt: Eine neue Version desselben Schlüssels
gibt es nicht mehr, und `create` sagt das auch: Es meldet einen Verlust („fewer
versions … prüfen Sie mit `m365-key lost`“) und legt **keinen** Schlüssel
still unter dem alten Namen an. Der Weg ist:

1. `m365-key lost ANWENDUNG` ohne `--confirm` zeigt, welche Versionen der
   Schlüsseldienst selbst als verschwunden meldet. Das Register markiert nur,
   was der Schlüsseldienst bestätigt (Version fehlt oder der öffentliche
   Schlüssel passt nicht zum Zertifikat). Ist der Schlüsseldienst nur nicht
   erreichbar, bricht der Befehl ab und markiert nichts. Die aktive Version
   muss verschwunden sein, sonst ist es kein Verlust.
2. Mit `--confirm --operator NAME --reason TEXT` werden die Versionen als
   `lost` markiert (nie wieder benutzt, nie wieder vergeben) und der Journal-
   eintrag `m365.key.lost` geschrieben.
3. `m365-key create ANWENDUNG` legt dann einen Schlüssel unter einem neuen
   Namen an (`m365-<Anwendung>-g2`, danach `-g3`). **Der neue Name braucht
   eigene Zeilen in den Policies des Schlüsseldienstes** (Dienst und
   Verwalter); die Dateien in `deploy/openbao` nennen nur einen Namen.
4. Das Zertifikat der neuen Version beim Kunden hochladen, dann `activate`.
   Bis dahin gibt das Register keine Zusicherung aus (`CONNECT-KEYS`).

Die Spalte `version` ist die Nummer der Anwendung und wird nie wiederverwendet;
`key_version` ist die Nummer im Schlüsseldienst und beginnt mit einer neuen
Erzeugung wieder bei 1. `list` zeigt beide.

## Was das Register nicht verhindert: der Verwalter kann signieren

Das Token des Verwalters darf signieren (es signiert das Zertifikat), und
Entra prüft eine Zusicherung gegen das Zertifikat, nicht gegen den Aufrufer
des Schlüsseldienstes. Wer das Verwalter-Token oder die PIN hat, kann deshalb
eine Zusicherung **jeder** Anwendung signieren, deren Schlüssel er erreicht,
mit Behauptungen nach eigener Wahl. Microsoft begrenzt die Laufzeit einer
Zusicherung nach der eigenen Dokumentation nicht; 25 Stunden wurden
angenommen. Es nimmt eine `jti` mehrfach an; eine so signierte Zusicherung ist
daher so lange beliebig oft einlösbar, wie ihr Aussteller wählt (gemessen sind
25 Stunden), bis der Kunde das Zertifikat entfernt. Das gilt für `RS256` und
`PS256` gleich;
dass der Verwalter nur `pkcs1v15` darf, schmälert nur, was er im Namen des
Dienstes signiert, nicht, was Entra annimmt. Das Register sieht eine solche
Signatur nicht.

Dagegen stehen: ein kurzlebiges Verwalter-Token, das nur für eine Zeremonie
ausgestellt wird und weder im Dienst noch auf dem Betriebsrechner liegt; das
Journal, das jeden Schritt der Zeremonie mit dem Namen des Verantwortlichen
festhält (nicht aber eine einzelne Signatur des Verwalters); und das
**Audit-Gerät von OpenBao**, das jede Signatur aufzeichnet und deshalb
eingeschaltet sein muss (ohne `log_raw`). Ob ein Verwalter, der nur eine
Zertifikatsanfrage stellen darf, die Lücke schließt, ist eine offene Frage
(ADR 0004, Offene Frage 4) und wird im Test mit einem Testmandanten geklärt.

## Betrieb des laufenden Dienstes

- **Start.** Gibt es eine Microsoft-Anwendung, baut der Dienst den
  Schlüsselzugang auf. Verwalter-Zugang in der Umgebung oder ein fehlendes
  Token beenden den Start mit Fehler. Kann der Anbieter keine Signaturschlüssel
  halten (`file`, unter `kritis` auch `openbao`), beendet das den Start nicht: Das
  Register läuft weiter, meldet den Grund im Log, zeigt
  `connect_m365_signing_configured 0` und lehnt jede Übergabe für `m365` mit
  `CONNECT-KEYS` ab, bis der Anbieter umgestellt und der Dienst neu gestartet ist.
  Eine Anwendung legt Connect bei einem solchen Anbieter gar nicht erst an. Ein Schlüssel, der seine Prüfung nicht
  besteht, beendet den Start nicht: Er wird bei jeder Nutzung abgelehnt, gezählt
  und alle fünf Minuten neu geprüft. Gibt es noch keine Anwendung, ändert sich
  nichts am Start. Wird die erste Anwendung im Betrieb angelegt, baut der
  Dienst den Zugang bei der ersten Nutzung auf; ist die Umgebung nicht
  vorbereitet, antwortet er mit `CONNECT-KEYS`, bis sie es ist.
- **Welche Version signiert.** Nur die aktive, und nur nach dem Stand der
  Datenbank. Eine Version, die nur in der Datenbank gesperrt ist, wird nie
  benutzt, auch wenn der Schlüsseldienst mit ihr noch signieren würde.
- **Dienst-Token erneuern.** Das Register erneuert sein Token selbst
  (`auth/token/renew-self`, in der Policy des Dienstes erlaubt) nach der halben
  Laufzeit, spätestens alle sechs Stunden (mindestens im Abstand von 60 Sekunden). Das Token muss dafür **periodisch**
  ausgestellt sein (`-period`). Scheitert die Erneuerung, wird sie nach einer
  Minute wiederholt und gezählt (`connect_m365_token_renew_failures_total`).
- **Ablauf des Zertifikats.** 30 Tage vorher steht eine Warnung im Log (alle
  fünf Minuten), und `connect_m365_certificate_days_left{application=…}` zeigt
  die Resttage. Neues Zertifikat anlegen, hochladen, aktivieren.
- **Alarm.** Beispielregeln stehen in `deploy/alerts/m365.rules.yaml`
  (Schlüsseldienst gestört, Schlüsselprüfung scheitert, Erneuerung scheitert,
  Zertifikat läuft ab, Aufrufe durch die Rate abgelehnt). Es sind Beispiele ohne
  abgestimmte Schwellen.
