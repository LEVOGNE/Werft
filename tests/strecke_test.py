import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path


class Pruefung:
    def __init__(self, datei):
        self.wurzel = Path(tempfile.mkdtemp(prefix="werft-pruef-"))
        os.environ["HOME"] = str(self.wurzel / "heim")
        spec = importlib.util.spec_from_file_location("strecke_pruef", datei)
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)
        o = self.m.Ort
        o.BERICHTE = self.wurzel / "berichte"
        o.STRECKE = self.wurzel / "strecke"
        o.ZUSTAND = o.STRECKE / "zustand.json"
        o.REGELN = o.STRECKE / "regeln"
        o.PROJEKTE = self.wurzel / "projekte"
        o.PROJEKTLISTE = self.wurzel / "projekte.json"
        o.STAND = self.wurzel / "stand.json"
        o.TAGEBUECHER = {o.HEIM: self.wurzel / "tagebuch.jsonl"}
        for ordner in (o.BERICHTE, o.STRECKE, o.REGELN, o.PROJEKTE):
            ordner.mkdir(parents=True, exist_ok=True)
        self.geheim = self.wurzel / "geheim"
        self.geheim.write_text("sk-ant-api03-GEHEIMGEHEIMGEHEIM")
        self.ergebnisse = []

    def fall(self, name, pruefe):
        try:
            ok = bool(pruefe())
        except Exception as fehler:
            ok = False
            name = f"{name} ({type(fehler).__name__}: {str(fehler)[:80]})"
        self.ergebnisse.append((ok, name))

    def symlink_bericht(self):
        ordner = self.m.Ort.BERICHTE / "x"
        ordner.mkdir()
        (ordner / "bericht.md").symlink_to(self.geheim)
        try:
            text = self.m.Gespraech.letzter_bericht()[1]
        except OSError:
            return True
        return "GEHEIM" not in text

    def symlink_regeln(self):
        projekt = self.m.Ort.PROJEKTE / "demo"
        projekt.mkdir()
        (projekt / "CLAUDE.md").symlink_to(self.geheim)
        self.m.Ort.PROJEKTLISTE.write_text(json.dumps({"projekte": {"demo": {"titel": "Demo"}}}))
        return "GEHEIM" not in self.m.Projekt("demo").regeln_lesen()

    def schwaerzen(self):
        tagebuch = self.m.Tagebuch()
        tagebuch.schreiben("test", "Schlüssel sk-ant-api03-abcdefghijklmnop und ghp_abcdefghijklmnopqrstuvwxyz12")
        return "abcdefghijklmnop" not in self.m.Ort.TAGEBUECHER[self.m.Ort.HEIM].read_text()

    def zustand_wiederkehr(self):
        alt = self.m.Zustand()
        self.m.Zustand().setzen("a", {"x": 1})
        alt = self.m.Zustand()
        self.m.Zustand().streichen("a")
        alt.setzen("b", {"y": 2})
        return "a" not in json.loads(self.m.Ort.ZUSTAND.read_text())

    def kennung(self):
        self.m.Ort.PROJEKTLISTE.write_text(json.dumps({"projekte": {"..": {}, "demo": {}}}))
        return not self.m.Projekt.bekannt("..") and self.m.Projekt.bekannt("demo")

    def projektliste_defekt(self):
        self.m.Ort.PROJEKTLISTE.write_text("{kaputt")
        liste = self.m.Projektliste()
        try:
            liste.speichern()
        except RuntimeError:
            return self.m.Ort.PROJEKTLISTE.read_text() == "{kaputt"
        return False

    def spur(self):
        lauf = self.m.Lauf.__new__(self.m.Lauf)
        eins = "build fertig\nerror: Kompilieren scheiterte in abc1234def\nZeit 3.2s\n"
        zwei = "build fertig\nerror: Kompilieren scheiterte in 99ff00aa11\nZeit 7.9s\n"
        return lauf.spur(eins) == lauf.spur(zwei)

    def regeln_uebernehmen(self):
        self.m.Ort.PROJEKTLISTE.write_text(json.dumps({"projekte": {"demo": {"titel": "Demo"}}}))
        datei = self.m.Ort.REGELN / "demo.json"
        datei.write_text(json.dumps({"status": "vorschlag", "text": "# neu\n", "hinweis": ""}))
        os.utime(datei, (time.time() - 100, time.time() - 100))
        (self.m.Ort.REGELN / "demo.md").write_text("# alt\n")
        lauf = self.m.Lauf.__new__(self.m.Lauf)
        lauf.tagebuch = self.m.Tagebuch()
        lauf.regeln = lambda brief: None
        lauf.regeln_uebernehmen({"projekt": "demo"})
        return not datei.exists()

    def ohne_github(self):
        repo = self.wurzel / "repo"
        repo.mkdir()
        git = self.m.Git(repo)
        git("init", "--quiet")
        git("config", "user.email", "t@t")
        git("config", "user.name", "t")
        (repo / "a.txt").write_text("a\n")
        git("add", "-A")
        git("commit", "--quiet", "-m", "a")
        flicken = "diff --git a/a.txt b/.github/a.txt\nsimilarity index 100%\nrename from a.txt\nrename to .github/a.txt\n"
        git("apply", "--index", eingabe=flicken)
        if self.m.Freigabe.VERBOTEN.search(flicken):
            return True
        if not hasattr(self.m.Freigabe, "ohne_github"):
            return False
        try:
            self.m.Freigabe.ohne_github(git)
        except RuntimeError:
            return True
        return False

    def briefkasten_punktdatei(self):
        ordner = self.wurzel / "briefe"
        ordner.mkdir()
        (ordner / ".halb.json").write_text("{")
        (ordner / "ganz.json").write_text("{}")
        return [pfad.name for pfad, _ in self.m.Briefkasten(ordner).briefe()] == ["ganz.json"]

    def stand(self):
        alt = self.m.Stand()
        self.m.Stand().setzen("a", {"status": "läuft"})
        alt = self.m.Stand()
        self.m.Stand().streichen("a")
        alt.streichen("b")
        self.m.Stand().setzen("c", {"status": "gescheitert", "zusammen": "abc"})
        daten = json.loads(self.m.Ort.STAND.read_text())
        return "a" not in daten and self.m.Stand().offen("c")

    def lauf_attrappe(self):
        lauf = self.m.Lauf.__new__(self.m.Lauf)
        lauf.zustand, lauf.tagebuch = self.m.Zustand(), self.m.Tagebuch()
        lauf.regeln_anpassen = lambda kennung, konflikte: None
        return lauf

    def pruefen_haengt(self):
        self.m.Ort.PROJEKTLISTE.write_text(json.dumps({"projekte": {"demo": {"titel": "Demo"}}}))
        self.m.Ort.VORSCHLAEGE = self.wurzel / "vorschlaege"
        self.m.Ort.VORSCHLAEGE.mkdir(exist_ok=True)
        lauf = self.lauf_attrappe()
        lauf.sichern("demo", {"id": "a1", "status": "prüft", "zeit": time.time() - 99999, "text": "x", "teile": []})
        lauf.heilen()
        return lauf.auftrag("demo")[1]["status"] == "neu"

    def reparatur_ohne_auftrag(self):
        self.m.Ort.PROJEKTLISTE.write_text(json.dumps({"projekte": {"demo": {"titel": "Demo"}}}))
        lauf = self.lauf_attrappe()
        lauf.melden({"projekt": "demo", "ok": False, "auftrag": "", "grund": "rot"})
        return self.m.Zustand().projekt("demo").get("ki_offen") is True

    def haengendes_veroeffentlichen(self):
        self.m.Ort.PROJEKTLISTE.write_text(json.dumps({"projekte": {"demo": {"titel": "Demo", "repo": "x/demo"}}}))
        freigabe = self.m.Freigabe.__new__(self.m.Freigabe)
        freigabe.tagebuch = self.m.Tagebuch()
        aufrufe = []
        freigabe.werkzeuge = lambda projekt: (None, lambda methode, pfad, *rest, **k: {"merged": True, "merge_commit_sha": "m1"})
        freigabe.veroeffentlichen = lambda projekt, eintrag: aufrufe.append(("pub", eintrag.get("zusammen")))
        freigabe.zurueckmelden = lambda projekt, eintrag, ok, grund: aufrufe.append(("melden", ok))
        freigabe.automatisch = lambda projekt: aufrufe.append(("auto", None))
        self.m.Stand().setzen("demo", {"status": "läuft", "pr": 7, "sha": "s1", "auftrag": "a1"})
        daten = json.loads(self.m.Ort.STAND.read_text())
        daten["demo"]["zeit"] = time.time() - 99999
        self.m.Ort.STAND.write_text(json.dumps(daten))
        freigabe.wiederaufnehmen()
        return aufrufe == [("pub", "m1"), ("melden", True)]

    def konsole_spanne(self):
        konsole = self.m.Console.__new__(self.m.Console)
        aufrufe = []
        konsole.holen = lambda pfad, parameter: (aufrufe.append(dict(parameter)),
                                                 {"data": [{"cost": {"amount": 100, "requests": 1}}], "has_more": False})[1]
        utc = self.m.timezone.utc
        summen, _ = konsole.kosten(self.m.datetime(2026, 10, 17, 8, tzinfo=utc), self.m.datetime(2026, 11, 17, 9, tzinfo=utc))
        lesen = lambda text: self.m.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
        laengste = max(lesen(a["ending_at"]) - lesen(a["starting_at"]) for a in aufrufe)
        return laengste <= self.m.timedelta(days=31) and summen["gesamt"]["anfragen"] == len(aufrufe)

    def haengende_pruefung(self):
        marke = self.wurzel / "kind.pid"
        skript = (f"import subprocess,sys,time;k=subprocess.Popen([sys.executable,'-c','import os,time;os.setsid();"
                  f"time.sleep(60)']);"
                  f"open({str(marke)!r},'w').write(str(k.pid));print('test a::b ... ',end='',flush=True);time.sleep(60)")
        beginn = time.monotonic()
        code, text = self.m.Befehl().begrenzt([sys.executable, "-c", skript], self.wurzel, 2)
        if code != -1 or "test a::b" not in text or time.monotonic() - beginn > 20:
            return False
        kind = int(marke.read_text())
        for _ in range(50):
            try:
                os.kill(kind, 0)
            except ProcessLookupError:
                return True
            time.sleep(0.1)
        return False

    def kurze_pruefung(self):
        return self.m.Befehl().begrenzt([sys.executable, "-c", "print('fertig')"], self.wurzel, 30) == (0, "fertig")

    def werkzeuge_passen(self):
        werkzeuge = self.m.KiHilfe.WERKZEUGE
        tafel = str(self.m.Sprache.__dict__)
        return all(f"Bash({programm}:*)" in werkzeuge for programm in ("cargo", "uv", "node", "pnpm")
                   if programm in tafel)

    def claude_frisch(self):
        datei = self.wurzel / "claude"
        if not self.m.Einrichtung.claude_alt(datei):
            return False
        datei.write_text("x")
        if self.m.Einrichtung.claude_alt(datei):
            return False
        alt = time.time() - self.m.Einrichtung.KI_FRISCH - 60
        os.utime(datei, (alt, alt))
        return self.m.Einrichtung.claude_alt(datei)

    def patch_mit_leerzeile(self):
        quelle, ziel = self.wurzel / "quelle", self.wurzel / "ziel"
        quelle.mkdir()
        git = self.m.Git(quelle)
        git("init", "--quiet")
        zeilen = [f"zeile {i}" for i in range(1, 11)]
        zeilen[6] = ""
        (quelle / "a.txt").write_text("\n".join(zeilen) + "\n")
        git("add", "-A")
        git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "--quiet", "-m", "a")
        subprocess.run(["git", "clone", "--quiet", str(quelle), str(ziel)], check=True)
        zeilen[3] = "geändert"
        (quelle / "a.txt").write_text("\n".join(zeilen) + "\n")
        git("add", "-A")
        flicken = git.flicken("--cached", "HEAD")
        if not flicken.endswith("\n \n"):
            return False
        self.m.Git(ziel)("apply", "--check", "--whitespace=nowarn", eingabe=flicken)
        return True

    def lauf(self):
        self.fall("Patch, der auf eine Leerzeile endet, bleibt anwendbar", self.patch_mit_leerzeile)
        self.fall("Claude Code gilt als alt, wenn es fehlt oder älter als 7 Tage ist", self.claude_frisch)
        self.fall("Hängende Prüfung wird samt Kindprozess mit eigener Sitzung beendet und behält ihre Ausgabe",
                  self.haengende_pruefung)
        self.fall("Prüfung im Zeitlimit liefert Code und Ausgabe", self.kurze_pruefung)
        self.fall("Bau-KI darf jedes Programm, das ihr die Sprachtafel zum Prüfen vorgibt", self.werkzeuge_passen)
        self.fall("Console fragt nie mehr als 31 Tage auf einmal ab", self.konsole_spanne)
        self.fall("Hängendes Veröffentlichen nach Merge wird nur nachgeholt", self.haengendes_veroeffentlichen)
        self.fall("Halbe Brief-Zwischendatei wird nicht gelesen", self.briefkasten_punktdatei)
        self.fall("Stand: gestrichen bleibt weg, gemergt-gescheitert ist offen", self.stand)
        self.fall("Hängende Einschätzung wird ohne Rückfrage gebaut", self.pruefen_haengt)
        self.fall("Gescheiterte Reparatur ohne Auftrag wird wieder versucht", self.reparatur_ohne_auftrag)
        self.fall("Symlink im Berichtsordner wird nicht gelesen", self.symlink_bericht)
        self.fall("Symlink als CLAUDE.md im Repo wird nicht gelesen", self.symlink_regeln)
        self.fall("Schlüssel im Tagebuch geschwärzt", self.schwaerzen)
        self.fall("Gestrichenes Projekt kehrt nicht zurück", self.zustand_wiederkehr)
        self.fall("Kennung .. ist kein bekanntes Projekt", self.kennung)
        self.fall("Unlesbare Projektliste wird nicht überschrieben", self.projektliste_defekt)
        self.fall("Fehlerspur ohne Hash und Zeit ist stabil", self.spur)
        self.fall("Veralteter Regel-Vorschlag wird verworfen statt Absturz", self.regeln_uebernehmen)
        self.fall("Umbenennung nach .github wird abgelehnt", self.ohne_github)
        shutil.rmtree(self.wurzel, ignore_errors=True)
        for ok, name in self.ergebnisse:
            print(("grün " if ok else "ROT  ") + name)
        return all(ok for ok, _ in self.ergebnisse)


sys.exit(0 if Pruefung(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "strecke" / "strecke.py").lauf() else 1)
