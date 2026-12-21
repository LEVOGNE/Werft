# Werft

Name seit 2026-12-08: **Werft**. Sie baut Projekte, prüft sie hart und lässt sie vom Stapel (Veröffentlichung). Im Code heißt sie noch `strecke` (`strecke.py`, Dienste `pruef-*`).

Sprachen: Python 3 nur mit der Standardbibliothek (`strecke/strecke.py`, Server und ganze Logik), Vanilla JavaScript, CSS und HTML aus dem Startpaket (`strecke/seite/`), dazu systemd-Units.

Der Tower (ein Linux-Rechner im Heimnetz) holt jedes Projekt von GitHub, prüft es, baut Aufträge mit Claude und veröffentlicht grüne Ergebnisse vollautomatisch auf GitHub und crates.io. Die Statusseite läuft unter https://192.168.178.38. Gesetze in `CLAUDE.md`, Zugang in `ZUGANG.md`. Ab jetzt nach dem Startpaket geordnet (Entscheidung 2026-12-08).

## Idee

Ein Projekt wird einmal eingerichtet. Danach läuft alles im Kreis:

Karte 1 Projekt → Karte 2 Regeln → Karte 3 Momentaufnahme → Karte 4 Auftrag → bauen → zurück zu Karte 1: Format, Clippy, Tests, Miri, Fuzz → GitHub-Checks → veröffentlichen → Karte 3 meldet die neue Version.

## Grundfragen

| Frage | Antwort |
| --- | --- |
| Kernobjekte und Abläufe | Projekt, Regelwerk, Momentaufnahme, Roadmap, Auftrag, Prüfung, Veröffentlichung |
| Nutzer und Rechte | eine Person, kein Passwort. Die Benutzer `pruef` (KI und Prüfung), `seite` und `freigabe` (Schlüssel, Veröffentlichung) sind getrennt |
| Plattform und Geräte | Webseite als PWA, Schreibtisch 2 × 2, Handy untereinander |
| Daten und Sprache | Zustand als JSON unter `/srv/pruef/strecke` und `/srv/auftrag`, Schlüssel nur im Tresor von `freigabe`. Oberfläche Deutsch |

## Kernobjekte

| Objekt | Heimat | Regeln |
| --- | --- | --- |
| Projekt | `Projekt`, `Projektliste` | Quelle ist GitHub |
| Regelwerk (CLAUDE.md) | `Projekt.regelwerk`, `RegelHelfer` | Kästen Projekt, Muss, Verboten, Befehle, Wächter |
| Momentaufnahme | `Momentaufnahme` | einmal voll, danach nur Neues |
| Roadmap | `Roadmap` | Einschätzung, Gabelungen, nächste Schritte |
| Auftrag | `Lauf`, `Einschaetzung` | erst einschätzen, dann bauen |
| Veröffentlichung | `Freigabe`, `Stand` | nur nach grüner Tower-Prüfung und grünen GitHub-Checks |
| Changelog | `Chronist` | Haiku schreibt Punkte nur für grüne Versuche |

## Ordnung

| Schicht | Klassen |
| --- | --- |
| `Foundation` | Python: `Ort`, `Uhr`, `Melder`, `Befehl`, `Modelltafel`, `Git`, `GitHub`, `Zertifikat`. JS: `Rule`, `Log`, `Dom`, `Tokens`, `Media`, `Device`, `Compat`, `BackGesture`, `Env`, `BrowserLock`, `Animate`, `Format`, `Clipboard` |
| `Storage` | Python: `Zustand`, `Tagebuch`, `Raeumer`, `Briefkasten`, `Crates`, `Startpaket`, `Stand`, `Anweisungen`, `Projektliste`, `KiKasse`. JS: `Store`, `ApiError`, `Api`, `Connection`, `Live` |
| `Domain` | Python: `Projekt`, `Standardpruefung`, `Tresor`, `Console`, `KiHilfe`, `Gespraech`, `RegelHelfer`, `Momentaufnahme`, `Chronist`, `Roadmap`, `Einschaetzung`, `Meldung`, `Lauf`, `Freigabe`, `Tower` |
| `Interface` | Python: `Seite`, `Puls`, `Anfrage`, `Bedienung`. JS: `Layout`, `Theme`, `Layer`, `Modal`, `Toast`, `View`, `Router`, `Popover`, `Select`, `DatePicker`, `Form`, `List`, `Auth`, `UI`, `Table`, `TowerView` und die Seiten |
| `Control` | Python: `Strecke`. JS: `App` |

| Ich will … | Zentrale | Wirkung |
| --- | --- | --- |
| ein Modell für eine Aufgabe tauschen | `Modelltafel.AUFGABEN` | alle KI-Aufrufe dieser Aufgabe |
| der Tower-KI Gesetze oder Riegel geben | Startpaket (`LEVOGNE/Startpaket`), dann `strecke.py startpaket` | jeder KI-Aufruf auf dem Tower |
| eine Karte ändern | `TowerView` | nur diese Karte |

## Entscheidungen

- 2026-12-08: Oberfläche geleert und Karte für Karte neu aufgebaut.
- 2026-12-08: Vier Karten: Projekt, Regeln, Momentaufnahme, Auftrag. Keine Freigabe-Karte, alles vollautomatisch.
- 2026-12-08: Das Startpaket ist Standard für alle Projekte und für den Tower selbst. Die Tower-KI bekommt es gespiegelt (`/srv/pruef/claude`, Gesetze in `/srv/pruef/.claude/CLAUDE.md`, Riegel in `/srv/pruef/.claude/settings.json`).
- 2026-12-08: Der Tower legt noch keine neuen Projekte aus dem Startpaket an. Das kommt später.
- 2026-12-08: `Tresor` ist eine Fachklasse (`Domain`), weil er Projekte kennt.
- 2026-12-08: Projektsprache mit Badge und echtem Logo in jeder Karte. Die KI bekommt die Arbeitsregeln der Sprache (`Sprache.TAFEL`). Auf dem Tower stehen Rust, Python mit uv und pyright, Node mit pnpm und Playwright mit Chromium Headless bereit.
- 2026-12-08: Feste Kartenköpfe aus schwarzem Glas. Tower-Zustand (CPU, RAM, Temperatur, Speicher) unten in der Leiste.

## Umbau nach Rust (Entscheidung 2026-12-08)

Die Werft baut sich selbst nach Rust um. Am Ende ersetzt Rust Python vollständig.

- **Ziel:** Ein Rust-Programm `werft` (`src/main.rs`) ersetzt `strecke/strecke.py`. Es hat dieselben Befehle (`werft lauf`, `werft nacharbeit`, `werft seite`, `werft freigabe`, `werft tresor`, `werft console`, `werft standard`, `werft startpaket`, `werft aktualisieren`, `werft vorschau`, `werft zeigen`). Es nutzt dieselben Dateien und Briefkästen unter `/srv`, dieselben Benutzer und Rechte und dieselbe Oberfläche (`strecke/seite`). Fachlich bleibt alles gleich, nur die Sprache wechselt.
- **Grundlage:** `src/main.rs` stammt aus dem Startpaket (Weg 2, `server-rust`): Wurzel `Part`, Schicht-Traits, die der Compiler prüft, Sicherheitskopf, CSRF, Fehlerformat. Es wird erweitert, nie neu geschrieben. Ab etwa 8 000 Zeilen gilt der Multi-Monolith nach Bereichen. Zuschnitt (Entscheidung 2026-12-09): `src/fundament.rs`, `src/leser.rs`, `src/speicher.rs`, `src/fach.rs`, `src/server.rs`, `src/main.rs` als Schaltzentrale. Stand: `src/fundament.rs` ist herausgelöst (Schicht `Foundation`, `Part`, `parts!`, `Dice`, gemeinsame Attrappen, `tests::fundament`); `src/leser.rs` ist herausgelöst (die Fundament-Leser `TomlLeser`, `Benutzerdatenbank`, `Fassung`, `Aenderung`, `Eintrag`, `Archiv` mit `leser::tests::leser`, 36 Tests); `src/speicher.rs` ist herausgelöst (alle `Storage`-Klassen von `Database` bis `Kostenbuch` mit `speicher::tests::speicher`, 43 Tests); `src/fach.rs` ist herausgelöst (alle `Domain`-Klassen von `Projekt` bis `Ampel`, das Untermodul `fach::tests::fach` mit 153 Tests liegt ebenfalls dort); `src/server.rs` ist herausgelöst (alle `Interface`-Klassen von `Admin` bis `TlsListener` mit `server::tests::server`, 90 Tests); `src/main.rs` ist nur noch Schaltzentrale (`Server`, `Werft` mit dem Befehlsregister, `main`, `#![forbid(unsafe_code)]`). Kette: fundament → leser → speicher → fach → server → main. Kein Test außerhalb von `<bereich>::tests::<bereich>` in einer der sechs Dateien.
- **Prüfen:** Teststeuerung nach RUST-TESTSTEUERUNG: Plan in [`TESTPLAN.md`](TESTPLAN.md), Steuerung `uv run --no-project pruefen.py quick|nightly|full`, Laufstatus in `pruefstand/` (nicht im Git). Leser von JSON, Briefen und HTTP bekommen Eigenschafts- und Fuzz-Tests, jedes `unsafe` bekommt Miri. Der Vertragstest `tests/vertrag.test.mjs` läuft gegen den Rust-Server. Bis zum Umschalten prüft die Werft beide Sprachen.
- **Übergang:** Python läuft auf dem Tower weiter, bis Rust alles kann und grün ist. Umgeschaltet wird über `Aktualisierung`: erst probeweise starten, bei Fehlern zurück. Dafür lernt die Aktualisierung, ein Rust-Programm statt `strecke.py` einzuspielen.
- **Versionen und Veröffentlichen (Entscheidung 2026-12-09):** Jede Fassung hat überall dieselbe Nummer: im Pull Request, in `Cargo.toml`, als Tag `vX.Y.Z` mit GitHub-Release und auf crates.io. Jede übernommene Fassung bekommt Tag und Release, auch die Werft selbst. Lücken in der Reihe sind auf crates.io erlaubt, umnummeriert wird nie. Die Werft selbst geht erst auf crates.io, wenn das Rust-Programm sie ersetzen kann (nach Abschnitt 4); bis dahin nur GitHub-Release und Einspielen auf dem Rechner. Die Rust-Freigabe bildet genau das nach.
- **Einstellbar statt fest:** Nichts über einen bestimmten Rechner, ein Netz oder einen Menschen steht im Code. Adressen, Netze, Pfade, Autor, zusätzliche Dienste, gesperrte Ordner und Werkzeuge für den eigenen Rechner (etwa ein Hilfsprogramm, das vom Arbeitsrechner aus Projekte schickt) kommen aus `/etc/werft/einstellungen.json` oder werden beim Einrichten erkannt. Das öffentliche Repo bleibt allgemein, jeder kann es unverändert benutzen.
- **Danach:** `strecke/strecke.py` und `pyproject.toml` werden gelöscht, die systemd-Units rufen `werft` auf. Die Projektsprache der Werft ist dann nur noch Rust.

## Offene Fragen

- Veröffentlichen für Python und Vanilla JS (PyPI, npm oder nur GitHub) ist noch offen. Heute veröffentlicht der Tower nur Rust auf crates.io.

## Betrieb

| Zweck | Befehl (aus dem Repo) |
| --- | --- |
| Prüfen nach jeder Änderung (Format, Clippy, Rust-Tests, Ordnung), Plan in `TESTPLAN.md` | `uv run --no-project pruefen.py quick` |
| Wächtertest Ordnung, nach jeder Änderung | `node tests/ordnung.test.mjs` |
| Syntax prüfen | `python3 -m py_compile strecke/strecke.py && node --check strecke/seite/app.js` |
| Einrichtung prüfen, ohne etwas zu ändern (zeigt, ob der Rechner vollständig eingerichtet ist) | `sudo python3 /opt/strecke/strecke.py installieren --pruefen` |
