# Changelog

## 0.1.2 (2026-12-09)

- Neu: Testplan (`TESTPLAN.md`) mit den Bereichen Form, Fundament, Speicher, Leser, Server und Ordnung, festen Befehlen, Auslösern und Laufzeitbudgets für `quick`, `nightly` und `full`.
- Neu: Teststeuerung `pruefen.py` wählt nur die Bereiche, deren Eingaben sich geändert haben, und verhindert parallele Testläufe.
- Neu: Der Laufstatus liegt in `pruefstand/laufstatus.json` und ist über `.gitignore` von Git ausgeschlossen.
- Neu: Die Befehlsnamen in Rust werden jetzt durch Tests auf das Schema `bereich.verb` geprüft.

## Unveröffentlicht

- Teststeuerung nach RUST-TESTSTEUERUNG: `TESTPLAN.md` mit den Bereichen Form, Fundament, Speicher, Leser, Server und Ordnung, Steuerskript `pruefen.py` (quick, nightly, full, Trockenlauf, Selbsttest) mit Eingabe-Abdrücken, atomarem Laufstatus und Sperrdatei unter `pruefstand/`.
- Erste Rust-Tests (`tests::fundament`): Befehlsnamen nach `bereich.verb` und Regeln von `Command`.

## 0.1.1 (2026-12-09)

- Erste öffentliche Fassung der Werft in Python, als Vorstufe für den Umbau nach Rust.
- Vier Karten: Projekt, Regeln, Momentaufnahme, Auftrag. Aufträge laufen vollautomatisch: zerlegen, bauen, prüfen, reparieren, veröffentlichen.
- Gründen neuer Projekte (Rust, Rust + WebAssembly, Python, Vanilla JS) mit eigener Vorschau je Projekt in einer Sandbox.
- Selbst-Update mit Probelauf und Rücksprung.
- Installer `strecke.py installieren` für jeden Ubuntu-Rechner. Alles Rechnerspezifische steht in `/etc/werft/einstellungen.json`.
