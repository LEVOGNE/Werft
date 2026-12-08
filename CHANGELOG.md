# Changelog

## 0.1.1 (2026-12-09)

- Erste öffentliche Fassung der Werft in Python, als Vorstufe für den Umbau nach Rust.
- Vier Karten: Projekt, Regeln, Momentaufnahme, Auftrag. Aufträge laufen vollautomatisch: zerlegen, bauen, prüfen, reparieren, veröffentlichen.
- Gründen neuer Projekte (Rust, Rust + WebAssembly, Python, Vanilla JS) mit eigener Vorschau je Projekt in einer Sandbox.
- Selbst-Update mit Probelauf und Rücksprung.
- Installer `strecke.py installieren` für jeden Ubuntu-Rechner. Alles Rechnerspezifische steht in `/etc/werft/einstellungen.json`.
