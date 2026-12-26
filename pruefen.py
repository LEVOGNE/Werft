import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path


class Pruefen:
    STAND = "pruefstand"
    STATUS = "laufstatus.json"
    SPERRE = "sperre"
    FORMAT = 1
    RUST = ("src", "Cargo.toml", "Cargo.lock", "rustfmt.toml", "build.rs", "rust-toolchain.toml", "tests/beispiele")
    WERKZEUGE = {
        "cargo": ("cargo", "--version"),
        "rustc": ("rustc", "--version"),
        "rustfmt": ("rustfmt", "--version"),
        "clippy": ("cargo", "clippy", "--version"),
        "node": ("node", "--version"),
        "python3": ("python3", "--version"),
    }
    BEREICHE = {
        "form": {
            "eingaben": RUST,
            "werkzeuge": ("cargo", "rustc", "rustfmt", "clippy"),
            "befehle": (("cargo", "fmt", "--check"), ("cargo", "clippy", "--all-targets", "--", "-D", "warnings")),
            "zaehlt": False,
            "hoechstalter": 7,
        },
        "fundament": {
            "eingaben": RUST,
            "werkzeuge": ("cargo", "rustc"),
            "befehle": (("cargo", "test", "--", "tests::fundament::"),),
            "zaehlt": True,
            "hoechstalter": 7,
        },
        "speicher": {
            "eingaben": RUST,
            "werkzeuge": ("cargo", "rustc"),
            "befehle": (("cargo", "test", "--", "tests::speicher::"),),
            "zaehlt": True,
            "hoechstalter": 7,
        },
        "leser": {
            "eingaben": RUST,
            "werkzeuge": ("cargo", "rustc"),
            "befehle": (("cargo", "test", "--", "tests::leser::"),),
            "zaehlt": True,
            "hoechstalter": 7,
            "zufall": True,
        },
        "fach": {
            "eingaben": RUST,
            "werkzeuge": ("cargo", "rustc"),
            "befehle": (("cargo", "test", "--", "tests::fach::"),),
            "zaehlt": True,
            "hoechstalter": 7,
            "zufall": True,
        },
        "server": {
            "eingaben": RUST + ("tests/vergleich.test.mjs", "strecke/strecke.py", "strecke/seite"),
            "werkzeuge": ("cargo", "rustc", "node", "python3"),
            "befehle": (("cargo", "test", "--", "tests::server::"), ("node", "tests/vergleich.test.mjs")),
            "zaehlt": True,
            "hoechstalter": 7,
        },
        "ordnung": {
            "eingaben": ("tests/ordnung.test.mjs", "tests/strecke_test.py", "src/fundament.rs", "src/leser.rs",
                         "src/speicher.rs", "src/fach.rs", "src/server.rs", "src/main.rs", "strecke/strecke.py",
                         "strecke/seite/app.js"),
            "werkzeuge": ("node", "python3"),
            "befehle": (("node", "tests/ordnung.test.mjs"), ("python3", "-I", "-B", "tests/strecke_test.py")),
            "zaehlt": True,
            "hoechstalter": 7,
        },
    }
    PROFILE = {
        "quick": {"budget": 5 * 60, "zeitgrenze": 10 * 60, "runden": "1", "isoliert": False},
        "nightly": {"budget": 90 * 60, "zeitgrenze": 30 * 60, "runden": "16", "isoliert": True},
        "full": {"budget": 180 * 60, "zeitgrenze": 60 * 60, "runden": "4", "isoliert": True},
    }
    BAU = ("cargo", "test", "--no-run")
    BAUGRENZE = 60 * 60
    ZAEHLER = (re.compile(r"test result: \w+\. (\d+) passed"), re.compile(r"^OK: (\d+)/\d+ ", re.M))
    ROT = ("rot", "abgebrochen", "unsicher", "nicht möglich")

    def __init__(self, wurzel: Path, profil: str = "quick", trocken: bool = False, bereiche: tuple[str, ...] = ()):
        self.wurzel = wurzel.resolve()
        self.stand = self.wurzel / self.STAND
        self.profil = profil
        self.trocken = trocken
        self.auswahl = bereiche
        self.versionen: dict[str, str] = {}
        self.bericht: list[tuple[str, str, str]] = []
        self.status: dict = {}

    @staticmethod
    def jetzt() -> str:
        return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")

    @staticmethod
    def zeit(text: str) -> datetime.datetime:
        return datetime.datetime.fromisoformat(text)

    def werkzeug(self, name: str) -> str:
        if name not in self.versionen:
            befehl = self.WERKZEUGE[name]
            if shutil.which(befehl[0]) is None:
                self.versionen[name] = "fehlt"
            else:
                try:
                    lauf = subprocess.run(befehl, cwd=self.wurzel, capture_output=True, text=True, timeout=60)
                    self.versionen[name] = lauf.stdout.strip() if lauf.returncode == 0 else "fehlt"
                except (OSError, subprocess.TimeoutExpired):
                    self.versionen[name] = "fehlt"
        return self.versionen[name]

    def dateien(self, wurzel: Path, eingabe: str) -> list[tuple[str, Path | None]]:
        pfad = wurzel / eingabe
        if pfad.is_file():
            return [(eingabe, pfad)]
        if pfad.is_dir():
            return sorted((datei.relative_to(wurzel).as_posix(), datei) for datei in pfad.rglob("*") if datei.is_file() and "__pycache__" not in datei.parts)
        return [(eingabe, None)]

    def abdruck(self, wurzel: Path, name: str) -> str:
        bereich = self.BEREICHE[name]
        summe = hashlib.sha256()
        summe.update(json.dumps({"format": self.FORMAT, "bereich": name, "befehle": bereich["befehle"], "konfiguration": self.konfiguration(name)}, sort_keys=True).encode())
        for werkzeug in bereich["werkzeuge"]:
            summe.update(f"\0werkzeug\0{werkzeug}\0{self.werkzeug(werkzeug)}".encode())
        gesehen: set[str] = set()
        for eingabe in bereich["eingaben"]:
            for relativ, datei in self.dateien(wurzel, eingabe):
                if relativ in gesehen:
                    continue
                gesehen.add(relativ)
                summe.update(f"\0datei\0{relativ}\0".encode())
                summe.update(datei.read_bytes() if datei else b"\0fehlt")
        return summe.hexdigest()

    def konfiguration(self, name: str) -> dict:
        return {"profil": "debug", "features": "standard", "zufall": bool(self.BEREICHE[name].get("zufall"))}

    def lesen(self) -> dict:
        datei = self.stand / self.STATUS
        try:
            inhalt = json.loads(datei.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"format": self.FORMAT, "bereiche": {}, "zufall": {"seed": 0}}
        except (OSError, ValueError):
            self.melden("status", "beschädigt", "Laufstatus unlesbar, alle Bereiche fällig")
            return {"format": self.FORMAT, "bereiche": {}, "zufall": {"seed": 0}}
        if not isinstance(inhalt, dict) or inhalt.get("format") != self.FORMAT or not isinstance(inhalt.get("bereiche"), dict):
            self.melden("status", "beschädigt", "Laufstatus in falschem Format, alle Bereiche fällig")
            return {"format": self.FORMAT, "bereiche": {}, "zufall": {"seed": 0}}
        inhalt.setdefault("zufall", {"seed": 0})
        return inhalt

    def schreiben(self, inhalt: dict) -> None:
        self.stand.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(prefix=".laufstatus.", dir=self.stand)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as datei:
                json.dump(inhalt, datei, ensure_ascii=False, indent=2, sort_keys=True)
                datei.flush()
                os.fsync(datei.fileno())
            os.replace(name, self.stand / self.STATUS)
        except BaseException:
            Path(name).unlink(missing_ok=True)
            raise

    def sperren(self) -> bool:
        self.stand.mkdir(parents=True, exist_ok=True)
        sperre = self.stand / self.SPERRE
        for _ in range(2):
            try:
                fd = os.open(sperre, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
            except FileExistsError:
                if self.lebt(sperre):
                    return False
                sperre.unlink(missing_ok=True)
                continue
            with os.fdopen(fd, "w") as datei:
                datei.write(str(os.getpid()))
            return True
        return False

    @staticmethod
    def lebt(sperre: Path) -> bool:
        try:
            pid = int(sperre.read_text().strip())
        except (OSError, ValueError):
            return False
        if pid == os.getpid():
            return True
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True

    def entsperren(self) -> None:
        sperre = self.stand / self.SPERRE
        try:
            if int(sperre.read_text().strip()) == os.getpid():
                sperre.unlink()
        except (OSError, ValueError):
            pass

    def melden(self, bereich: str, ergebnis: str, text: str) -> None:
        self.bericht.append((ergebnis, bereich, text))

    def faellig(self, name: str, abdruck: str) -> tuple[bool, str, int]:
        alt = self.status["bereiche"].get(name)
        if self.profil == "full":
            return True, "full prüft alles", 0
        if not isinstance(alt, dict) or not alt.get("letzter_erfolg"):
            return True, "noch nie grün", 0
        if alt.get("ergebnis") in self.ROT or alt.get("ergebnis") == "leer":
            return True, f"zuletzt {alt.get('ergebnis')}", 0
        if alt.get("stand") != abdruck:
            return True, "Eingaben geändert", 1
        if self.profil == "nightly":
            try:
                faellig = self.zeit(alt["naechste_faelligkeit"])
            except (KeyError, TypeError, ValueError):
                return True, "Fälligkeit unlesbar", 2
            if faellig <= datetime.datetime.now(datetime.timezone.utc):
                return True, "Höchstalter erreicht", 2
        return False, f"übernommen vom {alt['letzter_erfolg']} (Stand {abdruck[:12]})", 3

    def plan(self, wurzel: Path) -> list[tuple[int, str, str, str]]:
        namen = self.auswahl or tuple(self.BEREICHE)
        plan = []
        for name in namen:
            abdruck = self.abdruck(wurzel, name)
            ja, grund, rang = self.faellig(name, abdruck)
            if ja:
                plan.append((rang, name, abdruck, grund))
            else:
                self.melden(name, "übernommen", grund)
        return sorted(plan, key=lambda eintrag: (eintrag[0], self.status["bereiche"].get(eintrag[1], {}).get("letzter_erfolg") or ""))

    def umgebung(self, name: str, profil: dict) -> dict[str, str]:
        umgebung = dict(os.environ)
        umgebung["CARGO_TARGET_DIR"] = str(self.stand / "target")
        umgebung["CARGO_TERM_COLOR"] = "never"
        if self.BEREICHE[name].get("zufall"):
            umgebung["WERFT_FUZZ_ROUNDS"] = profil["runden"]
            if self.profil != "quick":
                umgebung["WERFT_FUZZ_SEED"] = str(self.status["zufall"]["seed"])
        return umgebung

    def schritte(self, name: str, profil: dict) -> list[tuple[tuple[str, ...], float]]:
        schritte: list[tuple[tuple[str, ...], float]] = []
        for befehl in self.BEREICHE[name]["befehle"]:
            if befehl[:2] == self.BAU[:2] and (self.BAU, self.BAUGRENZE) not in schritte:
                schritte.append((self.BAU, self.BAUGRENZE))
            schritte.append((befehl, profil["zeitgrenze"]))
        return schritte

    def ausfuehren(self, wurzel: Path, name: str, abdruck: str, grund: str, profil: dict) -> float:
        bereich = self.BEREICHE[name]
        logs = self.stand / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        log = logs / f"{name}.log"
        beginn = time.monotonic()
        versuch = self.jetzt()
        ergebnis, tests, text = "grün", 0, grund
        with log.open("w", encoding="utf-8") as ausgabe:
            for befehl, grenze in self.schritte(name, profil):
                if shutil.which(befehl[0]) is None:
                    ergebnis, text = "nicht möglich", f"Werkzeug {befehl[0]} fehlt"
                    break
                ausgabe.write(f"$ {' '.join(befehl)}\n")
                ausgabe.flush()
                try:
                    lauf = subprocess.run(befehl, cwd=wurzel, env=self.umgebung(name, profil), capture_output=True, text=True, timeout=grenze)
                except subprocess.TimeoutExpired:
                    ergebnis, text = "abgebrochen", f"Zeitgrenze {int(grenze)} s bei {' '.join(befehl)}"
                    break
                ausgabe.write(lauf.stdout + lauf.stderr + f"\n[rückgabe {lauf.returncode}]\n")
                if lauf.returncode != 0:
                    ergebnis, text = "rot", f"{' '.join(befehl)} endete mit {lauf.returncode}"
                    break
                tests += sum(int(zahl) for muster in self.ZAEHLER for zahl in muster.findall(lauf.stdout))
        dauer = time.monotonic() - beginn
        if ergebnis == "grün" and bereich["zaehlt"] and tests == 0:
            ergebnis, text = "leer", "keine Tests im Bereich, bleibt fällig"
        if ergebnis == "grün" and self.abdruck(wurzel, name) != abdruck:
            ergebnis, text = "unsicher", "Eingaben während des Laufs geändert"
        if ergebnis == "grün" and bereich["zaehlt"]:
            text = f"{tests} Tests, {grund}"
        alt = self.status["bereiche"].get(name) if isinstance(self.status["bereiche"].get(name), dict) else {}
        eintrag = {
            "letzter_versuch": versuch,
            "letzter_erfolg": alt.get("letzter_erfolg"),
            "stand": alt.get("stand"),
            "versuchter_stand": abdruck,
            "konfiguration": self.konfiguration(name),
            "befehle": [" ".join(befehl) for befehl in bereich["befehle"]],
            "werkzeuge": {werkzeug: self.werkzeug(werkzeug) for werkzeug in bereich["werkzeuge"]},
            "profil": self.profil,
            "zeitpunkt": self.jetzt(),
            "laufzeit": round(dauer, 2),
            "ergebnis": ergebnis,
            "tests": tests,
            "log": log.relative_to(self.wurzel).as_posix() if log.is_relative_to(self.wurzel) else str(log),
            "naechste_faelligkeit": alt.get("naechste_faelligkeit") or self.jetzt(),
        }
        if ergebnis == "grün":
            eintrag["letzter_erfolg"] = eintrag["zeitpunkt"]
            eintrag["stand"] = abdruck
            eintrag["naechste_faelligkeit"] = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=bereich["hoechstalter"])).isoformat(timespec="seconds")
        else:
            eintrag["naechste_faelligkeit"] = self.jetzt()
        self.status["bereiche"][name] = eintrag
        self.schreiben(self.status)
        self.melden(name, ergebnis, f"{text} ({dauer:.1f} s, Log {eintrag['log']})")
        return dauer

    def stapel(self) -> Path | None:
        if not self.PROFILE[self.profil]["isoliert"] or self.trocken:
            return None
        ziel = Path(tempfile.mkdtemp(prefix="werft-pruefen-"))
        lauf = subprocess.run(("git", "worktree", "add", "--detach", str(ziel), "HEAD"), cwd=self.wurzel, capture_output=True, text=True)
        if lauf.returncode != 0:
            shutil.rmtree(ziel, ignore_errors=True)
            raise RuntimeError(f"git worktree fehlgeschlagen: {lauf.stderr.strip()}")
        return ziel

    def abbauen(self, ziel: Path | None) -> None:
        if ziel is None:
            return
        subprocess.run(("git", "worktree", "remove", "--force", str(ziel)), cwd=self.wurzel, capture_output=True)
        shutil.rmtree(ziel, ignore_errors=True)

    def lauf(self) -> int:
        if not self.trocken and not self.sperren():
            print("Ein anderer Prüflauf hält die Sperre. Kein Doppellauf.")
            return 2
        ziel = None
        try:
            self.status = self.lesen()
            ziel = self.stapel()
            wurzel = ziel or self.wurzel
            profil = self.PROFILE[self.profil]
            beginn = time.monotonic()
            for _, name, abdruck, grund in self.plan(wurzel):
                verbraucht = time.monotonic() - beginn
                schaetzung = float(self.status["bereiche"].get(name, {}).get("laufzeit") or 0)
                if self.trocken:
                    self.melden(name, "geplant", grund)
                elif verbraucht + schaetzung > profil["budget"] and self.profil != "quick":
                    self.melden(name, "verdrängt", f"Budget {profil['budget'] // 60} min reicht nicht, bleibt fällig")
                else:
                    self.ausfuehren(wurzel, name, abdruck, grund, profil)
            gesamt = time.monotonic() - beginn
            if not self.trocken and self.profil != "quick" and any(name == "leser" and ergebnis == "grün" for ergebnis, name, _ in self.bericht):
                self.status["zufall"]["seed"] = int(self.status["zufall"].get("seed", 0)) + 1
                self.schreiben(self.status)
            if not self.trocken and gesamt > profil["budget"]:
                self.melden(self.profil, "budget", f"{gesamt:.0f} s statt höchstens {profil['budget']} s")
            return self.ausgeben()
        except RuntimeError as fehler:
            self.melden(self.profil, "nicht möglich", str(fehler))
            return self.ausgeben()
        finally:
            self.abbauen(ziel)
            if not self.trocken:
                self.entsperren()

    def ausgeben(self) -> int:
        reihenfolge = ("grün", "übernommen", "leer", "verdrängt", "geplant", "budget", "rot", "abgebrochen", "unsicher", "nicht möglich", "beschädigt")
        print(f"Profil {self.profil}{' (Trockenlauf)' if self.trocken else ''}")
        for ergebnis in reihenfolge:
            for wert, bereich, text in self.bericht:
                if wert == ergebnis:
                    print(f"  {ergebnis:<13} {bereich:<10} {text}")
        befund = any(wert in self.ROT for wert, _, _ in self.bericht)
        gezaehlt = sum(int(eintrag.get("tests") or 0) for eintrag in self.status.get("bereiche", {}).values() if isinstance(eintrag, dict) and eintrag.get("ergebnis") == "grün")
        if not self.trocken and gezaehlt == 0:
            print("  rot           gesamt     kein einziger Test grün gezählt")
            befund = True
        print("ERGEBNIS:", "ROT" if befund else "GRÜN")
        return 1 if befund else 0

    def selbsttest(self) -> int:
        fehler: list[str] = []
        with tempfile.TemporaryDirectory(prefix="werft-selbsttest-") as ordner:
            wurzel = Path(ordner)
            (wurzel / "src").mkdir()
            (wurzel / "src" / "main.rs").write_text("fn main() {}\n")
            probe = Pruefen(wurzel)
            probe.versionen = {name: "test" for name in self.WERKZEUGE}
            erster = probe.abdruck(wurzel, "fundament")
            if erster != probe.abdruck(wurzel, "fundament"):
                fehler.append("Abdruck ist nicht stabil")
            (wurzel / "src" / "main.rs").write_text("fn main() { }\n")
            zweiter = probe.abdruck(wurzel, "fundament")
            if erster == zweiter:
                fehler.append("Abdruck sieht geänderte Quelle nicht")
            (wurzel / "Cargo.lock").write_text("x")
            if zweiter == probe.abdruck(wurzel, "fundament"):
                fehler.append("Abdruck sieht neues Cargo.lock nicht")
            probe.versionen["rustc"] = "neu"
            if probe.abdruck(wurzel, "fundament") == probe.abdruck(wurzel, "ordnung") or probe.abdruck(wurzel, "ordnung") != probe.abdruck(wurzel, "ordnung"):
                fehler.append("Abdruck trennt Bereiche nicht")
            vorher = probe.abdruck(wurzel, "fundament")
            probe.versionen["rustc"] = "neuer"
            if vorher == probe.abdruck(wurzel, "fundament"):
                fehler.append("Abdruck sieht Toolchain-Wechsel nicht")
            probe.status = probe.lesen()
            if probe.status["bereiche"]:
                fehler.append("leerer Status ist nicht leer")
            probe.schreiben({"format": self.FORMAT, "bereiche": {"fundament": {"letzter_erfolg": "2026-01-01T00:00:00+00:00", "ergebnis": "grün", "stand": probe.abdruck(wurzel, "fundament"), "naechste_faelligkeit": "2000-01-01T00:00:00+00:00"}}, "zufall": {"seed": 3}})
            if [datei.name for datei in probe.stand.iterdir() if datei.name.startswith(".laufstatus.")]:
                fehler.append("atomares Schreiben hinterlässt Reste")
            probe.status = probe.lesen()
            if probe.faellig("fundament", probe.abdruck(wurzel, "fundament"))[0]:
                fehler.append("quick wiederholt unveränderten grünen Bereich")
            if not probe.faellig("fundament", "anders")[0]:
                fehler.append("quick übersieht geänderten Stand")
            if not probe.faellig("speicher", "x")[0]:
                fehler.append("nie geprüfter Bereich gilt nicht als fällig")
            probe.profil = "nightly"
            if not probe.faellig("fundament", probe.abdruck(wurzel, "fundament"))[0]:
                fehler.append("nightly übersieht abgelaufenes Höchstalter")
            probe.profil = "quick"
            schnell = self.PROFILE["quick"]
            if probe.schritte("server", schnell)[:2] != [(self.BAU, self.BAUGRENZE), (("cargo", "test", "--", "tests::server::"), schnell["zeitgrenze"])]:
                fehler.append("kalter Bau zählt zur Zeitgrenze der Tests")
            if [befehl for befehl, _ in probe.schritte("ordnung", schnell)] != list(self.BEREICHE["ordnung"]["befehle"]):
                fehler.append("Bereich ohne cargo test bekommt einen Bauschritt")
            (probe.stand / self.STATUS).write_text("{kaputt")
            probe.bericht = []
            if probe.lesen()["bereiche"] or [wert for wert, _, _ in probe.bericht] != ["beschädigt"]:
                fehler.append("beschädigter Status wird nicht erkannt")
            if not probe.sperren():
                fehler.append("Sperre lässt sich nicht nehmen")
            zweite = Pruefen(wurzel)
            (probe.stand / self.SPERRE).write_text(str(os.getppid()))
            if zweite.sperren():
                fehler.append("Sperre verhindert keinen Doppellauf")
            (probe.stand / self.SPERRE).write_text("999999999")
            if not zweite.sperren():
                fehler.append("verwaiste Sperre wird nicht übernommen")
            zweite.entsperren()
            if (probe.stand / self.SPERRE).exists():
                fehler.append("Sperre wird nicht freigegeben")
        for zeile in fehler:
            print("FEHLER", zeile)
        print(f"Selbsttest: {'ROT' if fehler else 'GRÜN'} ({len(fehler)} Fehler)")
        return 1 if fehler else 0

    @classmethod
    def start(cls, argumente: list[str]) -> int:
        leser = argparse.ArgumentParser(prog="pruefen.py", description="Teststeuerung der Werft nach TESTPLAN.md")
        leser.add_argument("profil", choices=(*cls.PROFILE, "selbsttest"))
        leser.add_argument("--trocken", action="store_true", help="nur planen, nichts ausführen")
        leser.add_argument("--bereich", action="append", choices=tuple(cls.BEREICHE), default=[], help="nur diesen Bereich")
        werte = leser.parse_args(argumente)
        wurzel = Path(__file__).resolve().parent
        if werte.profil == "selbsttest":
            return cls(wurzel).selbsttest()
        return cls(wurzel, werte.profil, werte.trocken, tuple(werte.bereich)).lauf()


if __name__ == "__main__":
    sys.exit(Pruefen.start(sys.argv[1:]))
