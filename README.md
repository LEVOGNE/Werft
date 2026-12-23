# Werft

**Eine KI-Produktionsstraße: durchdacht und ein völlig neuer Ansatz.**

Werft ist eigens für Claude von Anthropic gebaut und arbeitet mit API-Guthaben. Sie lässt Projekte automatisch arbeiten, entstehen und wachsen.

## Die Grundphilosophie: vier Karten

Die ganze Produktionsstraße steckt in vier Karten. Darum ist sie abgespeckt und völlig einfach gehalten.

1. **Projekt**: was gebaut wird, mit Sprache, Budget und dem Stand der Prüfungen.
2. **Regeln**: wie gebaut wird. Die Gesetze des Projekts, an die sich jede KI hält.
3. **Momentaufnahme**: wo das Projekt gerade steht und welche Version aktuell ist.
4. **Auftrag**: was als Nächstes entstehen soll. Werft zerlegt den Auftrag, baut, prüft, repariert, bis alles grün ist, und veröffentlicht selbst.

## So einfach ist der Start

**Einen alten Computer nehmen, Ubuntu Server installieren, Werft draufgeben. Der Rest passiert von selbst.**

```sh
sudo apt-get install -y git
git clone https://github.com/LEVOGNE/Werft.git
sudo python3 Werft/strecke/strecke.py installieren
```

Die Werft richtet alles selbst ein: Benutzer, Ordner und Rechte, Rust, uv, Node, Claude Code, das Startpaket mit Gesetzen und Riegeln, die Dienste und die Firewall fürs Heimnetz. Adresse und Netz erkennt sie selbst. Danach öffnest du die Seite der Werft im Browser und legst im Tresor deinen Claude-Schlüssel und deinen GitHub-Token ab.

Mit `--pruefen` am Ende zeigt der Installer nur, was noch fehlt, und ändert nichts.

## Werft in Rust

Die Werft zieht gerade nach Rust um. Der Quelltext liegt in sechs Dateien unter `src/`, geordnet von unten nach oben: `fundament.rs` → `leser.rs` → `speicher.rs` → `fach.rs` → `server.rs` → `main.rs` (Schaltzentrale). Jede Datei trägt ihre Tests selbst. Das Programm `werft` kann schon zeigen, welche Einstellungen gelten:

```sh
werft einstellungen            # liest /etc/werft/einstellungen.json
werft einstellungen <Datei>    # liest eine andere Datei
```

Ausgegeben wird JSON. Fehlt die Datei, ist sie kaputt oder verletzt sie eine Regel (Adresse ist keine IP, Netze fehlen oder sind ungültig), gelten vollständig die Standardwerte.

Hinter einem Reverse Proxy kennt die Werft zwei weitere, freiwillige Einstellungen:

```json
{"oeffentlich": "https://werft.example", "proxy": "10.8.0.1"}
```

- `oeffentlich` ist die Adresse, unter der die Seite von außen erreichbar ist (`https://` ohne Pfad). Neben der eigenen Adresse gilt sie als erlaubte Herkunft (`Origin`) für schreibende Anfragen.
- `proxy` ist die IP-Adresse des vertrauten Proxys. Nur wenn die Verbindung von genau dieser Adresse kommt, zählt der letzte Eintrag von `X-Forwarded-For` als Adresse des Kunden. Von jeder anderen Gegenstelle wird der Kopf ignoriert. Ist der Kopf leer oder keine IP-Adresse, gilt die Gegenstelle.
- Ist ein Wert ungültig, gelten wie sonst vollständig die Standardwerte. Jede Entscheidung steht im Protokoll (`journalctl`, Quellen `Client` und `Herkunft`).
- Für den allgemeinen Server in `main.rs` nimmt `APP_PROXY` jetzt dieselbe IP-Adresse statt `1`, `true` oder `ja`.

Passkeys (webauthn-rs) brauchen die öffentliche Adresse. Die Relying-Party-ID ist deren Rechnername; mit der freiwilligen Einstellung `rp_id` (ein Rechnername, der ein Teil der öffentlichen Adresse sein muss, etwa `example.org` für `https://werft.example.org`) lässt sie sich ändern. Ohne öffentliche Adresse oder bei unpassender ID sind die Passkey-Routen aus und antworten mit 501; der Grund steht im Protokoll.

```sh
werft passkey-code             # als Benutzer der Seite: einmaliger Code für den ersten Passkey
```

Der Code hat 10 Zeichen, gilt 10 Minuten und genau einmal; gespeichert wird nur sein Hash. Es gibt immer höchstens einen offenen Code, ein neuer ersetzt den alten, und sobald ein Passkey existiert, gibt der Befehl keinen Code mehr aus. Die Passkeys liegen atomar als JSON in `/srv/seite/passkeys.json` (Recht 0600).

- `POST /api/anmeldung/registrieren/start` (Befehl `anmeldung.registrieren_start`) nimmt `{"code": "…", "name": "Handy"}`. Der erste Passkey geht nur mit dem Code, weitere nur mit gültiger Sitzung (Cookie `werft_sitzung`). Antwort: `{"ticket": "…", "optionen": {…}}` für `navigator.credentials.create`.
- `POST /api/anmeldung/registrieren/ende` (Befehl `anmeldung.registrieren_ende`) nimmt `{"ticket": "…", "credential": {…}}`. Das Ticket gilt 5 Minuten und einmal. Antwort: `{"ok": true, "anzahl": n}`.
- Fehlt der Code oder die Sitzung, antwortet die Seite mit 401; Herkunft und Netz werden vorher wie bei jeder schreibenden Anfrage geprüft.

Anmeldung mit dem Passkey und Sitzung:

- `POST /api/anmeldung/start` (Befehl `anmeldung.start`) nimmt `{}`. Antwort: `{"ticket": "…", "optionen": {…}}` für `navigator.credentials.get`. Gibt es noch keinen Passkey, antwortet die Seite mit 409; sind die Passkeys nicht eingerichtet (siehe oben), mit 503.
- `POST /api/anmeldung/ende` (Befehl `anmeldung.ende`) nimmt `{"ticket": "…", "credential": {…}}`. Das Ticket gilt 5 Minuten, genau einmal und nur für die Adresse, die es geholt hat. Bei Erfolg antwortet die Seite mit `{"ok": true}` und setzt das Cookie `werft_sitzung` (`HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`, `Max-Age=43200`). Die Sitzung ist 12 Stunden gültig; der Ablauf steht auch auf dem Server, gespeichert wird nur der Hash des Tokens. Sonst 401.
- `POST /api/anmeldung/abmelden` (Befehl `anmeldung.abmelden`) nimmt `{}`, beendet die Sitzung auf dem Server und löscht das Cookie. Ohne Sitzung ist es harmlos.
- Jede andere Route verlangt eine gültige Sitzung und antwortet sonst mit 401 und `{"error": {"code": "unauthorized", …}}`. Ohne Sitzung erreichbar sind nur die drei Anmelde-Routen, die zwei Registrier-Routen (mit eigener Prüfung auf Code oder Sitzung) und GET oder HEAD auf alles außerhalb von `/api/` (Seite, Skript, Stile, Symbole, Manifest, Zertifikat der Werft).
- Sperre: Jeder Start einer Anmeldung und jedes unbekannte Ticket zählt je Adresse des Kunden (hinter dem vertrauten Proxy die Adresse aus `X-Forwarded-For`); eine gelungene Anmeldung gibt ihren Platz zurück. Nach 8 Versuchen in 15 Minuten antwortet die Seite mit 429 und `too_many`, bis das Fenster vorbei ist. Andere Adressen bleiben frei.
- Das Protokoll (`journalctl`, Quelle `Einlass`) nennt Adresse, Befehl und Ausgang, nie ein Token, ein Ticket oder die Anmeldedaten.
- Nur für den Vergleichstest mit Python schaltet die Umgebungsvariable `WERFT_OHNE_ANMELDUNG=nur-vergleichstest` die Sitzungspflicht ab; jeder andere Wert lässt sie an. Die Seite schreibt dann eine Warnung ins Protokoll. In keine Unit gehört diese Variable.

Eilmeldungen aufs Handy (Web Push mit VAPID, Crate `web-push`):

- Das VAPID-Schlüsselpaar entsteht beim Einrichten einmal (Schritt „VAPID-Schlüssel für Eilmeldungen“ von `strecke.py installieren`) und liegt in `/srv/seite/vapid.json` (Recht 0600, Besitzer `seite`). Ein vorhandenes oder unlesbares Paar wird nie überschrieben, denn damit würden alle Abos ungültig. Der private Schlüssel steht nie im Protokoll und verlässt den Server nie. Der Absender der Nachrichten (`sub`) ist die öffentliche Adresse aus den Einstellungen.
- Die Abos liegen atomar als JSON in `/srv/seite/push.json` (Recht 0600), je Gerät eines, höchstens 32. Ein Gerät ist durch seinen Endpunkt bestimmt; ein erneutes Abonnieren ersetzt den Eintrag. Der Endpunkt muss eine https-Adresse einer öffentlichen Push-Stelle sein (kein Rechner im Heimnetz, keine IP-Adresse, kein Benutzer, kein Port). Im Protokoll stehen nur Gerätekennung und Rechnername der Push-Stelle.
- `POST /api/push/schluessel` (Befehl `push.schluessel`) nimmt `{}`. Antwort: `{"schluessel": "…"}`, der öffentliche Schlüssel als base64url für `applicationServerKey`. Ohne eingerichtetes Paar 503.
- `POST /api/push/abonnieren` (Befehl `push.abonnieren`) nimmt das Abo des Browsers (`{"endpoint": "…", "keys": {"p256dh": "…", "auth": "…"}}`, optional `"name"`). Antwort: `{"ok": true, "geraet": "…", "anzahl": n}`. Ungültiges Abo 422, ab dem 33. Gerät 409.
- `POST /api/push/abmelden` (Befehl `push.abmelden`) nimmt `{"endpoint": "…"}`. Antwort: `{"ok": true, "entfernt": true|false}`.
- Alle drei Routen verlangen eine gültige Sitzung und antworten sonst mit 401.
- Gemeldet werden sieben Ereignisse: Auftrag fertig, gescheitert, angehalten, Warteschlange angehalten, Prüfung rot, Budget fast leer, Dienst ausgefallen. Die Nachricht ist verschlüsselt (aes128gcm) und trägt Ereignis, Titel, Text und Projekt. Antwortet die Push-Stelle mit 404 oder 410, wird das Abo entfernt; jeder andere Fehler lässt es stehen.
- Die Seite (`strecke/seite`) ist als App installierbar: `manifest.webmanifest` mit Namen, Farben, Symbolen und `display: standalone`, dazu der Service Worker `sw.js` (ohne Anmeldung ausgeliefert, Typ `text/javascript`). Er zeigt jede Eilmeldung als Benachrichtigung, dringende bleiben stehen, und ein Klick holt die offene Seite nach vorn oder öffnet sie.
- Die Anmeldeansicht (`/anmelden`) erscheint nur, wenn der Server eine Sitzung verlangt (401 `unauthorized`): ein Knopf zum Anmelden mit dem Passkey und ein Feld für den einmaligen Code, um einen Passkey einzurichten. Nach dem Einrichten folgt die Anmeldung gleich. In der Leiste links steht dann „Abmelden“ (Befehl `anmeldung.abmelden`).
- Der Knopf „Eilmeldungen: an/aus“ (Befehl `eilmeldung.umschalten`) steht nur in der Leiste, wenn der Browser Push kann und `POST /api/push/schluessel` einen Schlüssel liefert. Die Python-Werft kennt beides nicht, deshalb zeigt die Seite dort weder Anmeldung noch Knopf.

Briefe in einem Briefkasten-Ordner zeigt:

```sh
werft briefe <Ordner>          # z. B. /srv/auftrag/wunsch
```

Je Brief erscheint eine Zeile: Dateiname, dann der Inhalt als JSON oder der Lesefehler. Gelesen werden alle `*.json` sortiert nach Namen, versteckte Zwischendateien nie. Ein fehlender Ordner hat keine Briefe.

Die Standardprüfung eines Projekts startet man im Projektordner:

```sh
werft standard
```

Sie wählt die Schritte nach der Projektsprache (Rust: Format, Clippy, Tests; Python: Syntax, Tests), dazu `node --check` für JavaScript und den Wächter `tests/ordnung.test.mjs`, falls vorhanden; jeden Befehl mit einer Stunde Zeitgrenze. Je Schritt erscheint „grün“ oder „rot“ mit Verweis auf das Log und den letzten 40 Zeilen. Logs liegen unter `target/strecke/logs/`, der Stand in `target/strecke/status.json`, genau wie bei der Python-Werft. Der Rückgabewert ist 0 bei grün, 1 bei rot und 2, wenn die Werft für die Sprache keine Prüfung kennt.

Den Tresor bedient man wie bei der Python-Werft (als root, weil die Schlüssel ihren Benutzern übergeben werden):

```sh
werft tresor                   # Briefe aus /srv/auftrag/schluessel einlagern
werft tresor-bestand           # jeden gespeicherten Schlüssel neu prüfen
```

`werft tresor` liest jeden Brief, legt den Schlüssel ab (Ordner 0700, Datei 0600, Besitzer `freigabe`, `pruef` oder `seite`), prüft ihn bei GitHub oder Anthropic und vermerkt das Ergebnis in `/srv/auftrag/tresor.json` (Recht 0644). Briefe mit `"art": "entfernen"` räumen die Schlüssel eines abgemeldeten Projekts weg, Briefe mit `"nachpruefen": true` prüfen einen gespeicherten Schlüssel erneut. Jeder Brief wird danach gelöscht, auch ein abgelehnter. Schlüssel erscheinen nie im Protokoll.

Die Kosten der Anthropic Console holt man wie bei der Python-Werft:

```sh
werft console
```

Der Befehl liest den Admin-Schlüssel aus `/srv/freigabe/.config/freigabe/admin-key`, fragt Kosten und Nutzung des laufenden Monats ab und schreibt das Ergebnis nach `/srv/auftrag/console.json` (Recht 0644, Format wie Python). Ohne Admin-Schlüssel wird die Abfrage übersprungen. Der Rückgabewert ist 0, auch wenn die Console einen Fehler meldet; der Fehler steht dann in `console.json`.

Das Startpaket mit Gesetzen und Riegeln für die KI richtet man als root im Ordner des Startpakets ein:

```sh
werft startpaket
```

Kopiert wird alles außer `target`, `node_modules`, `.venv`, `__pycache__`, `.DS_Store`, `.git`, `*.db` und `*.sqlite*` nach `/srv/pruef/claude` (Ordner und Skripte 0755, sonst 0644). Der Ordner wird als Ganzes ausgetauscht. Danach stehen der Tower-Vorspann in `/srv/pruef/.claude/CLAUDE.md` und die Riegel in `/srv/pruef/.claude/settings.json`. Der Rückgabewert ist 0 bei Erfolg und 2, wenn die Quelle kein Startpaket ist oder der Befehl nicht als root läuft.

Die Vorschau der Projekte bedient man wie bei der Python-Werft:

```sh
werft vorschau                 # als root: Briefe aus /srv/auftrag/vorschau abarbeiten
werft zeigen <Projekt>         # startet die Vorschau eines Projekts (ruft die systemd-Einheit auf)
```

`werft vorschau` schreibt zuerst die Einheit `/etc/systemd/system/werft-vorschau@.service` (nur bei Änderung, mit allen Schutzzeilen und den gesperrten Ordnern aus `gesperrt` der Einstellungen). Danach liest es jeden Brief und löscht ihn; je Projekt zählt nur der neueste. Ein Brief mit `"art": "entfernen"` hält die Vorschau an und räumt Code, Daten und Stand weg. Sonst holt die Werft das Projekt von GitHub, baut es als Benutzer `vorschau` mit Zeitgrenze, startet es auf einem Port von 9001 bis 9020 und wartet bis zu 90 Sekunden auf eine Antwort. Antwortet die neue Fassung nicht, läuft die alte weiter. Der Stand steht in `/srv/vorschau/werft/stand.json` (Recht 0644), genau wie bei der Python-Werft. `werft zeigen` gibt 2 zurück, wenn für das Projekt keine Vorschau eingerichtet ist.

Die Freigabe ohne KI bedient man wie bei der Python-Werft (als Benutzer `freigabe`):

```sh
werft freigabe                 # Briefe aus /srv/auftrag/vorschlag und /srv/auftrag/entscheidung abarbeiten
```

`werft freigabe` arbeitet unter der Sperre `/srv/auftrag/freigabe.lock`. Vorschläge (`neu`, `nacharbeit`) werden eingespielt: Eine Änderung unter `.github` wird abgelehnt, bei geändertem Paketinhalt steigt die Version in `Cargo.toml`, `Cargo.lock` und den Abhängigkeiten, `CHANGELOG.md` bekommt einen Eintrag, und der Pull Request entsteht mit Autor und Mail aus den Einstellungen. Danach wartet die Werft auf die GitHub-Checks: Sind sie grün, wird zusammengeführt, auf crates.io veröffentlicht (Schlüssel aus dem Tresor) und ein Release angelegt; sind sie rot, wird der Pull Request geschlossen. Entscheidungen (`freigeben`, `ablehnen`, `nochmal`, `verwerfen`) ändern den Stand in `/srv/auftrag/stand.json` (Recht 0644). Briefe, die die KI oder Python brauchen (`gruenden`, `entfernen`, `frage`), bleiben für Python liegen. Eilmeldungen stehen vorerst nur im Protokoll.

```sh
werft aktualisieren            # als root: neues Paket der Werft aus /srv/auftrag/aktualisierung einspielen
werft installieren             # als root: den Rechner Schritt für Schritt einrichten (im Repo-Ordner aufrufen)
werft installieren --pruefen   # nur prüfen, ändert nichts; Rückgabe 1, wenn Schritte offen sind
```

`werft aktualisieren` nimmt nur den neuesten Brief, räumt ältere weg und löscht Pakete, die älter als ein Tag sind. Das Paket wird geprüft ausgepackt: Pfade außerhalb des Ziels, Verweise und kaputte Köpfe werden abgewiesen. Die neue Fassung startet probeweise auf Port 8443 als Benutzer `seite`; erst wenn `/api/status`, `/`, `/app.js` und `/styles.css` antworten, wird `/opt/strecke` umgeschaltet. Läuft die neue Fassung danach nicht, kommt die alte zurück. Stand, Tagebuch und Rückmeldung gehen an dieselben Dateien wie bei Python. `werft installieren` geht dieselben zwölf Schritte wie `strecke.py installieren`; Adresse, Netze, gesperrte Ordner, Startpaket und die Versionen von Node (`node`) und pnpm (`pnpm`) kommen aus `/etc/werft/einstellungen.json`.

Den Lauf mit KI bedient man wie bei der Python-Werft (als Benutzer `pruef`):

```sh
werft lauf                     # Briefe, Prüfung, Reparatur, Planen und Bauen aller Projekte
werft nacharbeit               # Nacharbeit nach abgelehnten Vorschlägen
```

`werft lauf` arbeitet unter der Sperre `/srv/pruef/strecke/lauf.lock`. Hält schon ein anderer Lauf die Sperre, endet der Befehl sofort mit 0. Jedes Projekt wird höchstens alle 110 Minuten geprüft, ein Prüfwunsch ignoriert den Takt. Eine rote Prüfung ruft die KI-Hilfe einmal je neuer Fehlerspur; die Reparatur geht als Vorschlag an die Freigabe. Aufträge werden geplant und Teil für Teil gebaut: kein Teil wird übersprungen, jeder neue Versuch macht beim gesicherten Stand des vorigen weiter, und nach je 10 Versuchen geht eine Eilmeldung raus. Eine Grenze setzt nur das Budget, es gibt keine Tagesgrenze für Reparaturen und Bauversuche. Das Modell des Bauens wählt die Leiter Haiku, Sonnet, Opus und Fable nach Aufwand und Versuch; Fable baut höchstens bei 5 % der Bauten. Ein geplanter Neustart des Servers pausiert den Auftrag, ein Signal beim Beenden pausiert ihn sauber. `werft nacharbeit` bearbeitet nur die Nacharbeit und endet ebenfalls mit 0, wenn schon ein Lauf aktiv ist. Beide Befehle protokollieren jede Aktion mit Ort, Dauer, Kosten und Ergebnis, nie einen Schlüssel.

Die Seite in Rust ist im Aufbau und noch nicht umgeschaltet; Python bedient die Seite weiter:

```sh
WERFT_PORT=8472 werft seite    # liefert strecke/seite über TLS aus (Standardport 443, gebunden an 0.0.0.0)
WERFT_TLS=/pfad/tls werft seite    # anderer Ordner für ca.crt, server.crt und server.key (Standard /srv/seite/tls)
WERFT_WURZEL=/pfad/wurzel werft seite    # liest alle Daten für /api/status und die Einstellungen (etc/werft/einstellungen.json) unter diesem Ordner statt unter / (Standard /, nur für Tests)
```

`werft seite` liefert die Dateien der Oberfläche mit denselben Pfaden, Typen und Sicherheitsköpfen wie `strecke.py seite` aus, schickt jeden anderen Pfad außerhalb von `/api/` an `index.html`, beantwortet HEAD und antwortet bei unbekannter `/api/`-Route mit 404 und bei einem Absturz mit 500 im Fehlerformat `{"error": {"code", "message"}}`. Jede Anfrage steht mit Adresse, Methode, Pfad, Status und Dauer im Protokoll (journald). Verbindungen kommen nur über TLS ab Version 1.2 an (HTTP/1.1); `werft seite` legt die eigene Zertifizierungsstelle und das Serverzertifikat mit `openssl` an oder erneuert es (wie `strecke.py seite`, dieselben Dateien und Argumente), prüft es einmal am Tag, lädt es neu, sobald sich der Zeitstempel von `server.crt` ändert, und lässt fehlgeschlagene Handschläge (Klartext, Müll, Stille) ohne Absturz fallen und protokolliert sie. `GET /api/status` liefert den vollständigen Status wie die Python-Seite (Schlüssel `stand`, `tower`, `projekte`, `freigaben`, `ki` mit `verlauf`, dann `fassung`, `tagebuch`, `gespraech`, `tresor`, `gesamt`, `anweisungen`) mit denselben Schlüsseln, Reihenfolgen, Zahlen- und Textformaten, mit `Cache-Control: no-store`: `fassung` ist der SHA-256 über `index.html`, `app.js` und `styles.css` (16 Zeichen), `tagebuch` die 60 neuesten Einträge der Python-Arten (neueste zuerst), `gespraech` das laufende Gespräch, `ki.verlauf` die letzten 80 Schritte aus dem neuesten `verlauf.jsonl`, `tresor` die Plätze mit Console-Stand und Besitzern der Console-Schlüssel, `gesamt` Budget, Verbrauch (Console oder Tower), Modellanteile, Kostenbuch und Abrechnungszeitraum (Tag 1–28 und Uhrzeit aus der Projektliste). Verdorbene Dateien fallen wie in Python auf leere Werte zurück; schlägt das Lesen der Tower-Zahlen fehl, antwortet sie mit 500 im Fehlerformat und läuft weiter. `GET /api/bericht/<name>` (Name nur `a-z`, `0-9`, `-`) liefert `name`, `bericht` (`bericht.md`) und `patch` (`reparatur.patch`) des Berichtsordners, fehlt der Ordner, 404 mit „Diesen Bericht gibt es nicht.“. `GET /api/live` ist ein Live-Kanal (`text/event-stream`, `Cache-Control: no-store`, mit allen Sicherheitsköpfen): zuerst `retry: 3000`, dann bei jeder Änderung `event: neu` mit dem laufenden Stand (Zähler) und nach 20 Sekunden ohne Änderung den Herzschlag `: puls`. Die Klasse `Puls` misst dafür alle 2 Sekunden den Fingerabdruck (SHA-256 über den Status ohne `stand`, mit verkürzten Diensten und Arbeiten, Schlüssel sortiert), aber nur solange jemand zuhört; höchstens 16 Hörer, der 17. bekommt 503 `busy` im Fehlerformat, ein abgebrochener Hörer wird abgemeldet. Jede `POST`-Anfrage läuft durch die Herkunftsprüfung wie `Anfrage.pruefen` in Python: 403 für Tower-Adressen (`127.0.0.1`, `::1`, die eigene Adresse) und Adressen außerhalb der Netze der Einstellungen, 403 bei fremder `Origin` oder `Sec-Fetch-Site`, 415 ohne JSON, 413 außerhalb von 1 bis 131072 Bytes, 400 bei unlesbarem Inhalt oder wenn es kein JSON-Objekt ist. Danach nimmt sie alle Befehle der Python-Seite an (`auftrag.geben`, `auftrag.abbrechen`, `auftrag.bauen`, `auftrag.verwerfen`, `regeln.verbessern`, `regeln.uebernehmen`, `regeln.verwerfen`, `regeln.speichern`, `regeln.auslagern`, `regeln.ordnen`, `moment.aufnehmen`, `roadmap.pflegen`, `chronik.einrichten`, `anweisung.merken`, `anweisung.loeschen`, `freigabe.entscheiden`, `ki.aktion`, `ki.neu`, `ki.fragen`, `regeln.helfen`, `tresor.hineinlegen`, `projekt.anlegen`, `projekt.entfernen`, `projekt.pruefen`, `projekt.aendern`, `kasse.budget`) mit denselben Pfaden, Briefen in denselben Briefkästen, Tagebuchzeilen, Status und Texten wie Python. `ki.fragen` und `regeln.helfen` fragen die KI über `Gespraech` und `RegelHelfer` (Status 503 mit Code `ki`, wenn der Schlüssel fehlt oder die Kasse sperrt), `projekt.pruefen` prüft Schlüssel gegen GitHub, Anthropic und die Console (bei einem GitHub-Token samt Paketen aus `Cargo.toml`, ohne Wert wartet es höchstens 30 Sekunden auf den Tresor), `projekt.anlegen` gründet mit `neu` ein Projekt, `projekt.aendern`, `projekt.entfernen` und `kasse.budget` ändern Projektliste, Kasse und Briefe unter der Sperre der Projektliste; ein Schlüssel steht nie im Protokoll. Unbekannte Pfade beantwortet sie mit 404; andere Methoden als GET, HEAD und POST (zum Beispiel PUT, DELETE, OPTIONS, PATCH) beantwortet sie wie Python mit 501 und der HTML-Fehlerseite der Standardbibliothek (`text/html;charset=utf-8`, ohne Sicherheitsköpfe), noch vor jeder Prüfung. Den Inhalt einer POST-Anfrage liest sie wie `json.loads` in Python: UTF-8 mit oder ohne Byte-Order-Mark, UTF-16 und UTF-32 werden erkannt; ein einzelnes Ersatzzeichen oder ungültiges UTF-8 ergibt 400. `tests/vergleich.test.mjs` vergleicht auch jede Ablehnung beider Seiten, soweit die Einstellungen des Rechners die Adresse `127.0.0.2` ins Heimnetz stellen, dazu die Fehlerfälle von KI und Protokoll (`ki.fragen` und `regeln.helfen` ohne Schlüssel und mit gesperrter Kasse, andere Methoden, falsche `Content-Length`, genau 131072 und 131073 Bytes mit gleicher Antwort, Byte-Order-Mark, UTF-16, ungültiges UTF-8, doppelte Schlüssel). Wenige bewusste Unterschiede (zum Beispiel lehnt der HTTP-Leser von Rust eine ungültige `Content-Length` mit 400 ab, wo Python 413 sagt) stehen mit Grund in `TESTPLAN.md` und werden vom Test festgehalten. `node tests/vergleich.test.mjs` startet Python (Port 8471) und Rust (Port 8472) auf einem Beispielbaum (`tests/beispiele/lage/wurzel`) und vergleicht Status, Köpfe, Inhalt, vorhandene und fehlende Berichte und den ganzen `/api/status` (Zeit- und Messwerte vereinheitlicht, Zahlenformat genau); `tests/beispiele/lage/erzeugen.py` erzeugt aus Python die erwartete Lage `erwartet.json`, die neuen Statusteile `erwartet-status.json` und die Berichte `erwartet-bericht.json`, gegen die `tests::server` prüft (die Prüfstatusdatei des Beispielprojekts kommt aus `projekt-status.json`, weil `target/`-Ordner in Arbeitskopien weggeräumt werden); `node tests/vertrag.test.mjs <Adresse> seite` prüft den Vertrag der Seite.

## Für alle

Eine neue Alternative, um KI-Projekte in Hülle und Fülle zu erstellen.
