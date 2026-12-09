# TESTPLAN

Teststeuerung der Werft nach RUST-TESTSTEUERUNG (Gesetze) und `ORDNUNG.md` §8. Stand 2026-12-08, gilt für den Umbau nach Rust (siehe `PROJEKT.md` → Umbau nach Rust).

Geprüft wird nur über das Steuerskript, nie von Hand alles erneut:

| Zweck | Befehl |
| --- | --- |
| nach jeder Änderung | `uv run --no-project pruefen.py quick` |
| jede Nacht | `uv run --no-project pruefen.py nightly` |
| wöchentlich und vor Releases | `uv run --no-project pruefen.py full` |
| nur planen, nichts ausführen | `uv run --no-project pruefen.py <profil> --trocken` |
| nur einen Bereich | `uv run --no-project pruefen.py quick --bereich leser` |
| Selbsttest der Steuerung | `uv run --no-project pruefen.py selbsttest` |

Rückgabe 0 nur ohne Befund (rot, abgebrochen, unsicher, nicht möglich, beschädigt). Rückgabe 2: ein anderer Lauf hält die Sperre.

## Bestand

| Was | Stand |
| --- | --- |
| Crates | eine: `werft` (`src/main.rs`, Binärprogramm), keine Features, keine `build.rs`, kein `rust-toolchain.toml` |
| Plattform | Linux x86_64 (Tower), Toolchain stable über rustup |
| Modulabhängigkeiten | eine Datei, Kette `Foundation` → `Storage` → `Domain` → `Interface` → `Control`, der Compiler prüft die Schicht-Traits |
| Vorhandene Tests | Rust: `tests::fundament` (Befehlsnamen, Regeln von `Command`, `Ort`, `Uhr`, `Dice`, JSON-Leser und -Schreiber, `Log`, `Befehl`, `Git`, `Sprache`), `tests::speicher` (Rundreise der Beispieldateien Byte für Byte, `Zustand`, `Tagebuch` und `Briefkasten` in temporären Ordnern, Briefe nebeneinander eingeworfen, Befehl `werft briefe`, `Projektliste` mit jeder Regel einmal erfüllt und einmal gebrochen, Rechenwegen und Schreibwegen Byte für Byte gegen Python, Recht 0644 mit Gegenprobe, Rundreise mit `projekte.json`, `KiKasse` mit Monatswechsel nach Berliner Zeit, kaputten Kassen, Summen und `lage` gegen Python-Werte, jeder Grenze einmal knapp darunter und einmal erreicht einschließlich 30 Reparaturen, Buchen und Streichen Byte für Byte, Rundreise mit `ki-kasse.json`), `tests::leser` (Eigenschaftstests über `Dice`: zufällige und kaputte Eingaben, Kommazahlen, Tiefe, zufällige Tagebücher, Briefordner mit zufälligen Namen und Bytes, `kennung`, `slug` und `betrag` der Projektliste auf beliebigen Eingaben, zufällige und verdorbene Kassendateien für `KiKasse`, zufällige und verdorbene Dateien für `Anweisungen` und `Warteschlange`, zufällige Ausgaben von Claude Code für `KiAntwort::strom`), `tests::fach` (`Projekt`, `TomlLeser`, `Standardpruefung`, Befehlsregister `werft.<verb>`, Rundreise mit `tests/beispiele/status.json`; `tests::fach::ki`: `Modelltafel`, `KiFrage`, `Claude` hinter `Ki`, `Anweisungen`, `Warteschlange`, `werft console`). JavaScript: `tests/ordnung.test.mjs` (Wächter), `tests/vertrag.test.mjs` (Vertrag gegen laufenden Server) |
| Kritische Bereiche | Antwort-Leser für GitHub und crates.io (fremde Eingabe aus dem Netz), JSON-Leser `JsonLeser` und -Schreiber `JsonSchreiber` (einziger Schreibweg für Dateien der Werft, Ausgabe wie Pythons `json.dumps`), Leser von Einstellungen und Netzen (`Einstellungen`, `Netz`), TOML-Leser `TomlLeser` (fremde `Cargo.toml` aus Projekten), Statusdatei `target/strecke/status.json`, Leser von Briefen (`Briefkasten`, `Brief`), Persistenz (atomares Schreiben von Briefen ohne Überschreiben, Zustand, Tagebuch), Sitzungen und CSRF im Server |
| `unsafe`, FFI | keines. Mit dem ersten `unsafe` entsteht der Bereich `miri` (`cargo +nightly miri test -- <bereich>::`, nur über diesen Bereich, mit Zeitgrenze) |
| Eigene Synchronisation | keine eigene; `Throttle` nutzt `Mutex` aus der Standardbibliothek |

## Bereiche

Rust-Tests liegen in `src/main.rs` unter `mod tests` mit je einem Untermodul je Bereich (`tests::fundament`, `tests::speicher`, `tests::leser`, `tests::server`). Der Filter des Bereichs wählt genau dieses Untermodul. Ein Test außerhalb dieser Untermodule wird von keinem Bereich gezählt und ist deshalb verboten. Diese Regel hält noch kein Wächter.

| Bereich | Prüft | Befehle | Eingaben (Abdruck) | Hängt ab von | Höchstalter |
| --- | --- | --- | --- | --- | --- |
| `form` | Format und Lint der ganzen Crate | `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` | Rust-Eingaben | Toolchain | 7 Tage |
| `fundament` | `Foundation`: `Command`, `Rule`, `Ort`, `Uhr`, `Dice`, `JsonWert`, `JsonLeser`, `JsonSchreiber` (Zahlen, Maskierung, Einzug und Trenner wie Python, atomares Ablegen, Anhängen), `Netz` (IPv4/IPv6 und CIDR wie Pythons `ipaddress`), `Einstellungen` (Mischen, Regeln, Zurückfallen, `im_netz`), Befehl `werft einstellungen`, `Log` (Felder was, wo, Dauer, Ergebnis über `tracing`; Regel „kein Schlüssel und kein Token im Protokoll“ mit Gegenprobe am ungereinigten Eintrag), `Secret::base64` wie Python, `Befehl` mit `Prozesse` (Ordner, Umgebung, Eingabe, Zeitgrenze, Code, Signal, Startfehler, Meldung wie Python) und Attrappe hinter `Prozess`, `Git` (Umgebung mit extraheader wie Python, Token nie in Argumenten oder Protokoll, `holen` gegen ein lokales Repo in einem temporären Ordner, ohne Netz), `Sprache` (TAFEL wortgleich gegen `strecke/strecke.py`, `alle`, `erkennen`, `sicht`, `vorspann`), `Gesuch` (Regeln Methode, `https://` oder `http://127.0.0.1:<Port>` für die Antwortprüfung der Vorschau, Zeitgrenze; gesperrte Gesuche erreichen das Netz nie; Protokoll was, wo, Dauer, Ergebnis ohne Token), `GitHub` hinter der Schnittstelle `Anfrage` mit `Netzattrappe` (Kopfzeilen und Reihenfolge, Bearer nur mit Schlüssel und Anmeldung, Inhalt wie `json.dumps`, leere Antwort `{}`, Fehlertext `GitHub <Methode> <Pfad>: <Code> <300 Bytes>` wie Python), `Crates::adresse` wie `urllib.parse.quote`. Die echte Umsetzung `Https` (ureq) wird in Tests nie angesprochen. `Modelltafel`, `KiFrage`, `KiAntwort` und `Claude` hinter der Schnittstelle `Ki` werden unter `tests::fach::ki` geprüft (siehe `fach`), der Leser `KiAntwort::strom` unter `leser` | `cargo test -- tests::fundament::` | Rust-Eingaben | Toolchain | 7 Tage |
| `speicher` | `Storage`: `Zustand` (atomar, Python-Format), `Tagebuch` (Zeilen, Kürzen, Lesen der letzten 400 Zeilen, Filter, Sortierung), `Briefkasten` (Namen wie Python, Zwischendatei, kein Überschreiben, nebeneinander, sortiertes Lesen ohne versteckte Dateien), `Uhr::stempel`, Befehl `werft briefe`, `Projektliste` mit Prüffall `Anmeldung` (acht Regeln, Budgets, Schreibwege wie Python, atomar mit Recht 0644), `KiKasse` (Kassen je Heim wie `Ort::KASSEN`, Monatswechsel über `Uhr`, Buchen unter derselben Sperrdatei `ki-kasse.lock` wie Python, Summen wie Pythons `sum`, Tages-, Wochen-, Monats- und Gesamtgrenze, 30 Reparaturen je Tag), `Crates` gegen `Netzattrappe` (Felder version, downloads, zeit mit Pythons `str` und `int`, 600 Sekunden Zwischenspeicher auch für Fehlschläge, Sperre über mehrere Fäden), Rundreise schreiben/lesen. `Anweisungen` und `Warteschlange` werden unter `tests::fach::ki` und `tests::leser` geprüft | `cargo test -- tests::speicher::` | Rust-Eingaben | `fundament` | 7 Tage |
| `leser` | Leser von JSON, Tagebüchern, Briefen, Einstellungen und Kassen, Kennungen und Beträge der Projektliste, Antwort-Leser von GitHub (`GitHub::antwort`) und crates.io (`Crates::lesen`, `zahltext`, `adresse`), Leser der Benutzerdatenbank (`Benutzerdatenbank::suchen` über `/etc/passwd` und `/etc/group`), Leser der Console-Antworten (`Console::antwort`, `Console::seite` mit zufälligen und verdorbenen Seiten), Leser von `/proc` und Systemausgaben (`Tower::speicher`, `kerne`, `platten`, `taetigkeiten`, `zeitpunkt`, `Startpaket::effektiv`, `herkunft`), Leser der Vorschau-Standdatei (`Vorschau::stand`, `port`, `zeigen`, `merken` mit zufälligen und verdorbenen Ständen, Rundreise), Leser von `anweisungen.json` und `warteschlange.json` (`Anweisungen`, `Warteschlange` mit zufälligen und verdorbenen Dateien: nie ein Absturz, Rundreise Byte für Byte, kein fremdes Projekt geht verloren, abgewiesene Anweisungen ändern die Datei nicht), Leser der Ausgabe von Claude Code (`KiAntwort::strom` mit zufälligen und verdorbenen Strömen: nie eine leere Antwort, Kosten immer endlich, Code ungleich 0 immer gescheitert), tar-Leser `Archiv` (`tests::leser::archiv`: erweiterte Köpfe wie bei `git archive`, Ausbruch über `..` abgewiesen, zufällige, abgeschnittene und verdorbene Archive, nie ein Pfad außerhalb des Ziels): Eigenschafts- und Fuzz-Tests über `Dice`, Beispieldateien gemeinsam mit Python | `cargo test -- tests::leser::` | Rust-Eingaben | `fundament`, `speicher` | **7 Tage** |
| `fach` | `Domain`: `Projekt` (Eintrag aus `Projektliste` plus EIGENE, Titel, Budget, Befehl, Statusdatei, Prüfungen, Repo, `selbst`, `holen` nur mit Repo, `regeln_lesen`, `regeln_einspielen`, `regeln_sichern`, Muster wie `fnmatch`, Pakete aus `Cargo.toml` mit Workspace-Mitgliedern), `TomlLeser` (volles Manifest, kaputte Eingaben, Eigenschaftstests mit zufälligen und verdorbenen Eingaben über `Dice`, Rundreise zufälliger Werte), `Standardpruefung` mit Attrappe hinter `Prozess` (Schritte je Sprache, unbekannte Sprache rot, Zeitlimit und Startfehler wie Python, letzte 40 Zeilen, Logs, `target/strecke/status.json` Byte für Byte wie Python, Rundreise mit `tests/beispiele/status.json`, Eigenschaftstest Schreiben und Lesen), `Uhr::minute` wie `strftime`, Befehlsregister `werft.<verb>` mit `werft standard`; `tests::fach::tresor`: `Schluesselbrief` (drei Regeln wie Python, auch `$` vor einem letzten Zeilenende), `Tresor` mit `Netzattrappe` und Attrappe hinter `Besitzer` (`platz`, `ziele`, `gleich`, Standdatei Byte für Byte gegen `tests/beispiele/tresor.json` und das von Python erzeugte `tests/beispiele/tresor-vermerkt.json`, Recht 0644, Gesuche mit Kopfzeilen wie Python, Ablage mit Ordnern 0700 und Dateien 0600 über Zwischendatei ohne Link-Folgen, Besitzer aus der Benutzerdatenbank, jeder Brief gelöscht, `entfernen` über `Raeumer`, `nachpruefen`, `bestand`, kein Schlüssel im Protokoll mit Gegenprobe), `werft tresor` und `werft tresor-bestand`; `tests::fach::betrieb`: `Console` mit `Netzattrappe` (Seitenwechsel, Gruppen, Monatsgrenzen nach Berliner Zeit, Adressen wie `urllib.parse.urlencode`, `console.json` Byte für Byte gegen das von Python erzeugte `tests/beispiele/console.json` aus `console-antworten.json`, Fehler wie Python, kein Schlüssel im Protokoll), `Uhr::mitternacht` und `Uhr::utc_text` über Sommer- und Winterzeit, `Startpaket` in einem temporären Ordner (WEG-Muster, Herkunft ersetzt, Rechte, Zeiten, Austausch, Verweise ausgelassen, root-Regel mit Gegenprobe, `settings.json` und Vorspann Byte für Byte gegen `tests/beispiele/startpaket-settings.json` und `startpaket-vorspann.md`), `werft startpaket`, `Tower` mit nachgebautem `/proc` und `/sys` und Attrappe hinter `Prozess` (Zahlen, Fühlerreihenfolge, Dienste mit Einstellungen, Arbeit, nächster Lauf, Fehlerwege); `tests::fach::vorschau`: `Vorschaubrief` (zwei Regeln wie Python, je einmal gebrochen und erfüllt), `Vorschau` in einem temporären Ordner mit Attrappen hinter `Prozess` und `Anfrage` (Einheit Byte für Byte gegen das von Python erzeugte `tests/beispiele/vorschau-einheit.service`, auch ohne gesperrte Ordner; Standdatei Byte für Byte gegen `tests/beispiele/vorschau-stand.json` mit Recht 0644; Portwahl 9001 bis 9020; Art und Programm; `systemd-run` als `vorschau` mit Schutzzeilen und Zeitgrenze, Meldung wie Python; Warten auf Antwort; Einspielen, Rückfall auf den alten Stand mit Gegenprobe ohne alten Stand; Briefe mit root-Regel und Gegenprobe, nur der neueste je Projekt, `entfernen`; `zeigen` je Art), `werft vorschau` und `werft zeigen`; `tests::fach::werft`: `Aktualisierungsbrief` (Paketnamen wie Pythons Muster, zwei Regeln mit Gegenprobe), `Aktualisierung` mit Attrappen hinter `Prozess`, `Anfrage` und `Besitzer` (Auspacken, Probestart auf 8443, Umschalten, Rückfall, Stand, Tagebuch und Rückmeldung, kaputtes Paket und fremder Brief ändern nichts), `Einrichtung` (`--pruefen` berührt nachweislich keine Datei und ruft nur lesende Befehle, Abbruchregeln mit Gegenprobe, Schritte, Dienste, Firewall und Einstellungen aus `ip -j`), `werft aktualisieren` und `werft installieren`; `tests::fach::ki`: `Modelltafel` (AUFGABEN wortgleich gegen `strecke/strecke.py`, Haiku klein, Sonnet mittel, Opus bauen, unbekannte Aufgabe mit Regel abgewiesen), `KiFrage` (drei Regeln mit Gegenprobe), Attrappe `Kiattrappe` hinter `Ki` mit festen Antworten (kein echter KI-Aufruf in Tests), `Claude` mit Attrappe hinter `Prozess` (Argumente, Werkzeuge und Verbote, Umgebung mit `ANTHROPIC_API_KEY` wie `dict(os.environ, …)`, 45 Minuten Zeitgrenze, Strom-Ergebnis, Rundenlimit, Zeitlimit, Startfehler, `is_error`, gebrochene Frage startet nichts, Kosten und Dauer im Protokoll, kein Schlüssel im Protokoll), `Anweisungen` (Kennung, Text und Datei Byte für Byte wie Python, Grenzen 3 bis 500 Zeichen und 30 Einträge je einmal knapp erfüllt und gebrochen, `als_text`, `entfernen`), `Warteschlange` (Datei Byte für Byte wie Python, Sperrdatei `warteschlange.lock`, Grenze 20, vorn heraus), `werft console` (ohne Admin-Schlüssel übersprungen, mit Schlüssel `console.json` Byte für Byte gegen `tests/beispiele/console.json`) | `cargo test -- tests::fach::` | Rust-Eingaben | `fundament`, `speicher` | 7 Tage |
| `server` | Schnittstelle: Sicherheitskopf, CSRF, Fehlerformat, Routen als Befehle | `cargo test -- tests::server::` | Rust-Eingaben | alle darunter | 7 Tage |
| `ordnung` | Wächter der GOLDENEN REGEL 5 über Rust, Python und JavaScript | `node tests/ordnung.test.mjs` | `tests/ordnung.test.mjs`, `src/main.rs`, `strecke/strecke.py`, `strecke/seite/app.js` | Node | 7 Tage |

Rust-Eingaben: `src/`, `Cargo.toml`, `Cargo.lock`, `rustfmt.toml`, `build.rs`, `rust-toolchain.toml`, `tests/beispiele/` (Beispieldateien im Python-Format, die Python und Rust gemeinsam lesen; der Rust-Test bindet sie mit `include_bytes!` ein). Fehlende Pfade gehen als „fehlt“ in den Abdruck ein, ein neuer Pfad macht den Bereich also fällig.

Konservativ auf Crate-Ebene: Alle Rust-Bereiche teilen dieselben Eingaben. Ändert sich irgendetwas an der Crate, werden alle Rust-Bereiche fällig. Ein funktionsgenauer Analysator ist bewusst nicht vorgesehen.

Ein Bereich ohne Test (Ergebnis `leer`) gilt nie als grün, bleibt fällig und wird im Bericht ausgewiesen. Ein Lauf, in dem insgesamt kein einziger Test grün gezählt ist, ist rot.

## Auslöser

| Änderung | Sofort (`quick`) | Nachts (`nightly`) |
| --- | --- | --- |
| jede abgeschlossene Änderung an der Crate | alle Rust-Bereiche, deren Abdruck sich geändert hat, dazu `form` | entfällt, wenn `quick` grün war und der Stand gleich ist |
| Leser, Decoder, Import (JSON, Briefe, Einstellungen) | `leser` mit Standardrunden | `leser` mit Rundenfaktor 16 und neuem Startwert |
| neue Klasse, neue Schicht, Modulgrenze | `ordnung` (Abdruck über `src/main.rs`) | entfällt |
| `strecke/strecke.py` oder `strecke/seite/app.js` | `ordnung` | entfällt |
| Speicherformat (Briefe, Zustand, Tagebuch) | `speicher` mit einem Datensatz im alten Format aus `tests/beispiele/` | entfällt |
| Toolchain oder `Cargo.lock` | alle Rust-Bereiche (Werkzeugversionen und `Cargo.lock` stehen im Abdruck) | alles Fällige |
| Node-Version | `ordnung` | entfällt |
| erstes `unsafe` | neuer Bereich `miri` vor dem Zusammenführen | Miri über die Fuzz-Tests des Bereichs |

## Profile und Budgets

| Profil | Auswahl | Budget | Zeitgrenze je Befehl | Ort |
| --- | --- | --- | --- | --- |
| `quick` | Bereiche mit geändertem Abdruck, nie grün, zuletzt rot oder leer | Ziel 1 bis 5 Minuten; Überschreitung wird gemeldet | 10 Minuten | Arbeitsordner (mit lokalen Änderungen) |
| `nightly` | nur Fälliges: zuerst rot, dann geänderter Abdruck, dann abgelaufenes Höchstalter (älteste zuerst). Unverändertes Grünes mit gültigem Alter läuft nicht | höchstens 90 Minuten inklusive Kompilieren; was nicht mehr passt, wird `verdrängt` und bleibt fällig | 30 Minuten | eigener `git worktree` auf `HEAD` |
| `full` | alle Bereiche, unabhängig vom Status | 180 Minuten | 60 Minuten | eigener `git worktree` auf `HEAD` |

- Alle Läufe bauen in `pruefstand/target`, nie in den `target/` der Entwicklung.
- Nur ein rechenintensiver Schwerpunkt gleichzeitig: Die Bereiche laufen nacheinander, die Sperre verhindert parallele Läufe.
- Zufall: Der Bereich `leser` bekommt `WERFT_FUZZ_ROUNDS` (quick 1, nightly 16, full 4). In `nightly` und `full` kommt `WERFT_FUZZ_SEED` dazu; das Skript zählt den Startwert nach jedem grünen Lauf fort, so wird auch unveränderter Code weiter untersucht. `Dice` (nur im Testbau, `#[cfg(test)]`) liest beide Werte: `Dice::new(basis)` startet ohne `WERFT_FUZZ_SEED` bitgleich bei `basis`, `Dice::rounds(basis)` multipliziert mit `WERFT_FUZZ_ROUNDS` (Standard 1). Ungültige Werte oder 0 Runden lassen den Test scheitern, nie still überspringen.
- Benches gibt es noch nicht. Sie laufen getrennt, nie in diesen Profilen.

## Laufstatus

`pruefstand/laufstatus.json`, atomar geschrieben (Temporärdatei, `fsync`, `rename`), nicht im Git (`.gitignore`). Pro Bereich: letzter Versuch, letzter Erfolg, geprüfter Stand (SHA-256 über Eingaben, Befehle, Konfiguration und Werkzeugversionen), versuchter Stand, Konfiguration, Befehle, Werkzeugversionen, Profil, Zeitpunkt, Laufzeit, Ergebnis, Zahl der Tests, Log (`pruefstand/logs/<bereich>.log`), nächste Fälligkeit. Dazu der fortlaufende Startwert für `leser`.

- Fehlender, beschädigter oder fremder Status: alle Bereiche fällig, der Bericht meldet `beschädigt`.
- Ändern sich Eingaben während eines Laufs, zählt das Ergebnis als `unsicher`, nie als Erfolg.
- Sperre: `pruefstand/sperre` mit der Prozessnummer. Eine verwaiste Sperre (Prozess beendet) wird übernommen.
- Für CI: `pruefstand/laufstatus.json` zwischen Läufen sichern und vor dem Lauf zurücklegen.

## Bericht

Das Skript trennt: `grün` (neu ausgeführt), `übernommen` (mit Zeitpunkt und Stand), `leer` (keine Tests, bleibt fällig), `verdrängt` (Budget, bleibt fällig), `geplant` (Trockenlauf), `budget` (Überschreitung), `rot`, `abgebrochen`, `unsicher`, `nicht möglich` (Werkzeug fehlt), `beschädigt` (Status). Begrenztes Fuzzing heißt „im Budget nichts gefunden“, nicht „korrekt“.

## Offen

- Der Vertragstest `tests/vertrag.test.mjs` braucht einen laufenden Rust-Server mit eigener Datenbank und ist noch kein Bereich. Er kommt in `server`, sobald die Steuerung den Server in `pruefstand/` starten kann.
- Zeitplan für `nightly` und `full` (systemd-Timer auf dem Tower) ist noch nicht eingerichtet und gilt erst als aktiv, wenn er nachweislich läuft.
- `server` ist noch `leer`. `speicher` und `leser` prüfen JSON, die Beispieldateien, `Netz`, `Einstellungen`, `Zustand`, `Tagebuch`, `Briefkasten`, `Projektliste` und `KiKasse`.
- Echte Fuzz-Ziele (`cargo-fuzz`) für `JsonLeser` gibt es noch nicht; die Eigenschaftstests in `leser` laufen über `Dice` und den Rundenfaktor.
