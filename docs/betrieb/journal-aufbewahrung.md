# Aufbewahrung des Journals und gespeicherte Personendaten

Das Verbindungsregister erklärt im Katalogeintrag
([`deploy/catalog/exposes.yaml`](../../deploy/catalog/exposes.yaml), Block
`storage`), welche Personendaten es speichert, wozu, wie lange und wie sie
gelöscht werden. Diese Seite erklärt die Angaben für den Betrieb.

## Gespeicherte Kategorien

| Kategorie | Inhalt | Zweck | Frist | Löschweg |
|---|---|---|---|---|
| `accounts` | Konten einer Person, einer Gruppe oder eines Dienstkontos: Ziel, Benutzername, verschlüsselte Zugangsdaten | Nutzung freigegebener Ziele durch die Dienste der Plattform | bis die Person das Konto löscht oder der Betreiber die ausgeschiedene Person entfernt; Konten eines Dienstkontos, bis eine Person mit der Rolle `connect-admin` sie löscht | die Person selbst (`DELETE /api/v1/me/accounts/{id}`); für ausgeschiedene Personen der Betreiber ([`remove-person`](ausgeschiedene-personen.md)); Konten eines Dienstkontos `connect-admin` (`DELETE /api/v1/service-owned/accounts/{id}`) |
| `journal` | Wer wann ein Ziel eingerichtet, ein Konto angelegt oder genutzt hat; ohne Zugangsdaten | Nachweis der Nutzung | 180 Tage (Vorgabe) | abschnittsweise nach Fristablauf, siehe unten; Anfragen an den Betreiber |
| `persons` | Subjekt und Gruppen aus dem letzten geprüften Token einer Person und dessen Zeitpunkt (Tabelle `persons`) | Rechteprüfung und Zuordnung von Gruppenkonten | bis der Betreiber die Person entfernt (Verfahren für ausgeschiedene Personen) | durch den Betreiber ([`remove-person`](ausgeschiedene-personen.md)) |
| `mandates` | Konto, Dienst, Ablauf und Ende einer Vollmacht (Tabelle `mandates`) | Nachweis der Zustimmung der Person zur Nutzung eines Kontos durch einen Dienst | bis das Konto gelöscht oder der Dienst aus dem Konto entfernt wird; eine beendete Vollmacht bleibt mit ihrem Ende (`ended_at`) als Nachweis der Entscheidung der Person erfasst | gelöscht mit dem Konto (`DELETE /api/v1/me/accounts/{id}`) oder wenn der Dienst aus dem Konto entfernt wird. Beenden einer Vollmacht (`DELETE /api/v1/me/mandates/{account}/{service}`) stoppt nur ihre Nutzung und löscht nicht: der Eintrag bleibt mit seinem Ende |

In Beispielen und Prüfungen stehen nur Platzhalter wie `<subjekt>`, nie echte
Personen.

## Frist des Journals: 180 Tage

Vorgabe ist eine Aufbewahrung von 180 Tagen. Begründung: Die Nutzung
gespeicherter Zugangsdaten, auch ein spät bemerkter Missbrauch, soll über
einen halbjährlichen Prüfzyklus nachvollziehbar bleiben. Ein Zugriffsnachweis ist
weder Handels- noch Steuerunterlage; eine längere gesetzliche Frist gilt für
ihn nicht. Eine längere Frist legt nur der Betreiber fest und dokumentiert
die Begründung.

## Kopie auf einmal beschreibbarem Speicher

`CONNECT_WORM_RETENTION_DAYS` legt fest, wie lange der Bucket jeden
kopierten Abschnitt im Modus COMPLIANCE hält. Vorgabe: 180 Tage, passend zur
Frist des Journals. Ein größerer Wert ist möglich und eine Entscheidung des
Betreibers; 0, negative und nicht ganzzahlige Werte lehnt das Register ab.

Wichtig vor dem ersten Export: Im Modus COMPLIANCE lässt sich die Frist
eines geschriebenen Objekts nicht verkürzen, auch nicht durch den Eigentümer
des Buckets. Den Wert deshalb vor dem ersten `export-journal` festlegen. Ein
später gesenkter Wert gilt nur für neue Abschnitte; bereits geschriebene
behalten ihre Frist.

## Entfernen nach Ablauf der Frist

Die Einträge sind verkettet (Prüfsumme und HMAC je Eintrag) und werden nicht
einzeln entfernt. Nach Ablauf der Frist wird die Kette abschnittsweise
gekürzt:

1. Ein Prüfpunkt-Eintrag schließt den Abschnitt ab. Er enthält Folgenummer,
   Prüfsumme und HMAC des letzten entfernten Eintrags, die Zahl der
   entfernten Einträge und das Datum.
2. Danach werden die Einträge vor dem Prüfpunkt aus der Datenbank entfernt.
3. `verify-journal` beginnt die Prüfung beim neuesten Prüfpunkt.
4. Die Abschnitte der Kopie auf einmal beschreibbarem Speicher laufen mit
   ihrer eigenen Frist ab.

Die automatische Kürzung kommt mit einer späteren Version, spätestens 90 Tage
nach diesem Release. Bis dahin wird nichts automatisch entfernt: Das Journal
wächst weiter, Kette und HMAC bleiben vollständig.

## Verantwortlicher und Rechtsgrundlage

Verantwortlicher für diese Verarbeitung ist der Betreiber der Installation.
Die Erklärung nennt Art. 6 Abs. 1 lit. f DSGVO als Vorlage; dafür dokumentiert
der Betreiber die Interessenabwägung. Bei Beschäftigtendaten prüft er als
Rechtsgrundlage Art. 6 Abs. 1 lit. b DSGVO bzw. § 26 BDSG. Er führt die
Verarbeitung im Verzeichnis der Verarbeitungstätigkeiten nach Art. 30 DSGVO.
Die rechtliche Prüfung bleibt Sache des Betreibers.
