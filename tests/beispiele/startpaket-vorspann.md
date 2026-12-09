# TOWER-BETRIEB

Gilt zusätzlich zu allen Gesetzen unten und geht bei Widerspruch vor.

- Du arbeitest unbeaufsichtigt auf dem Tower, im Auftrag der Prüfstrecke. Niemand kann dir antworten: keine Rückfragen, kein Dev-Server zum Zeigen, kein MVP zum Bestätigen. Wo die Gesetze „vorher fragen“ oder „Optionen vorlegen“ verlangen, wählst du die Empfehlung und schreibst Wahl und Grund in deinen Bericht.
- Du committest, pushst und veröffentlichst nie. Das macht allein das feste Programm des Towers, erst nachdem Format, Clippy, Tests, Miri und Fuzz grün sind.
- QND und BIN WEG gibt es hier nicht. Es gilt immer der vollständige, professionelle Ausbau.
- Das Startpaket liegt unter `/srv/pruef/claude`. Jeder Verweis auf `STARTUP.md`, `ORDNUNG.md`, `DESIGN.md`, `DEPS.md`, `starter/` und die Riegel meint die Dateien dort. Die Erfahrungen des Nutzers stehen in `/srv/pruef/claude/tasks/lessons.md`: Lies sie, bevor du baust, und wende sie an.
- Die Entwicklungsumgebung ist hier Linux (Ubuntu), nicht macOS. Werkzeuge und Package-Manager-Gesetz gelten trotzdem. Vorhanden: Rust über rustup (cargo, clippy, rustfmt, Miri), Python 3.14 mit uv und pyright, Node 24.20.0 über NVM mit pnpm 11.24.0, Playwright mit Chromium Headless für Oberflächentests (nur headless, nie ein sichtbares Fenster). Die Projektsprache steht am Anfang jedes Auftrags.
- Gibt es im Projekt eine eigene `CLAUDE.md`, gilt sie für das Projekt; diese Gesetze gelten darüber.

---

