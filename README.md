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

Die Werft zieht gerade nach Rust um. Das Programm `werft` kann schon zeigen, welche Einstellungen gelten:

```sh
werft einstellungen            # liest /etc/werft/einstellungen.json
werft einstellungen <Datei>    # liest eine andere Datei
```

Ausgegeben wird JSON. Fehlt die Datei, ist sie kaputt oder verletzt sie eine Regel (Adresse ist keine IP, Netze fehlen oder sind ungültig), gelten vollständig die Standardwerte.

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

Das Startpaket mit Gesetzen und Riegeln für die KI richtet man als root im Ordner des Startpakets ein:

```sh
werft startpaket
```

Kopiert wird alles außer `target`, `node_modules`, `.venv`, `__pycache__`, `.DS_Store`, `.git`, `*.db` und `*.sqlite*` nach `/srv/pruef/claude` (Ordner und Skripte 0755, sonst 0644). Der Ordner wird als Ganzes ausgetauscht. Danach stehen der Tower-Vorspann in `/srv/pruef/.claude/CLAUDE.md` und die Riegel in `/srv/pruef/.claude/settings.json`. Der Rückgabewert ist 0 bei Erfolg und 2, wenn die Quelle kein Startpaket ist oder der Befehl nicht als root läuft.

## Für alle

Eine neue Alternative, um KI-Projekte in Hülle und Fülle zu erstellen.
