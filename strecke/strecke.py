import base64
import difflib
import fcntl
import grp
import io
import ipaddress
import hashlib
import json
import os
import pwd
import re
import shutil
import signal
import ssl
import subprocess
import sys
import tarfile
import threading
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from zoneinfo import ZoneInfo


class Part:
    name = "part"
    level = 0
    commands = ()
    rules = ()

    def log(self, text):
        print(f"[{self.name}] {text}", file=sys.stderr, flush=True)

    def broken(self, case):
        return [text for text, check in self.rules if not check(case)]


class Foundation(Part):
    level = 1


class Storage(Part):
    level = 2


class Domain(Part):
    level = 3


class Interface(Part):
    level = 5


class Control(Part):
    level = 6


class Ort(Foundation):
    name = "ort"
    HEIM = Path(os.environ.get("HOME", "/srv/pruef"))
    PRUEF = Path("/srv/pruef")
    SEITENHEIM = Path("/srv/seite")
    FREIGABEHEIM = Path("/srv/freigabe")
    AUFTRAG = Path("/srv/auftrag")
    CODE = Path(__file__).resolve().parent
    PORT = int(os.environ.get("WERFT_PORT", "443"))
    PROJEKTE = PRUEF / "projekte"
    STRECKE = PRUEF / "strecke"
    BERICHTE = PRUEF / "berichte"
    KI = PRUEF / "ki"
    SEITE = CODE / "seite"
    CLAUDE = Path("/usr/local/lib/strecke/claude")
    ZUSTAND = STRECKE / "zustand.json"
    WARTESCHLANGE = STRECKE / "warteschlange.json"
    ANTHROPIC_SPERRE = STRECKE / "anthropic-sperre.json"
    REGELN = STRECKE / "regeln"
    MOMENT = STRECKE / "moment"
    ROADMAP = STRECKE / "roadmap"
    SPERRE = STRECKE / "lauf.lock"
    TLS = SEITENHEIM / "tls"
    ANWEISUNGEN = SEITENHEIM / "anweisungen.json"
    VORSCHLAEGE = AUFTRAG / "vorschlag"
    ENTSCHEIDUNGEN = AUFTRAG / "entscheidung"
    WUENSCHE = AUFTRAG / "wunsch"
    AKTUALISIERUNG = AUFTRAG / "aktualisierung"
    PAKETE = AUFTRAG / "pakete"
    VORSCHAUBRIEFE = AUFTRAG / "vorschau"
    VORSCHAU = Path("/srv/vorschau")
    VORSCHAUSTAND = VORSCHAU / "werft" / "stand.json"
    SCHLUESSELBRIEFE = AUFTRAG / "schluessel"
    TRESORSTAND = AUFTRAG / "tresor.json"
    CONSOLE = AUFTRAG / "console.json"
    PROJEKTLISTE = SEITENHEIM / "projekte.json"
    STAND = AUFTRAG / "stand.json"
    ARBEIT = FREIGABEHEIM / "arbeit"
    TRESOR = FREIGABEHEIM / ".config" / "freigabe"
    TAGEBUECHER = {PRUEF: STRECKE / "tagebuch.jsonl", SEITENHEIM: SEITENHEIM / "tagebuch.jsonl",
                   FREIGABEHEIM: AUFTRAG / "tagebuch.jsonl"}
    KASSEN = {PRUEF: STRECKE / "ki-kasse.json", SEITENHEIM: SEITENHEIM / "ki-kasse.json"}
    KOSTENBUECHER = {PRUEF: STRECKE / "kostenbuch.jsonl", SEITENHEIM: SEITENHEIM / "kostenbuch.jsonl"}
    NTFY = HEIM / ".config" / "ntfy.conf"
    SCHLUESSEL = HEIM / ".config" / "pruef" / "anthropic-key"

    @staticmethod
    def lesen(pfad, basis):
        pfad = Path(pfad)
        if not pfad.parent.resolve().is_relative_to(Path(basis).resolve()):
            raise OSError(f"{pfad.name} liegt nicht unter {basis}")
        with os.fdopen(os.open(pfad, os.O_RDONLY | os.O_NOFOLLOW), errors="replace") as datei:
            return datei.read()


class Einstellungen(Foundation):
    name = "einstellungen"
    DATEI = Path("/etc/werft/einstellungen.json")
    STANDARD = {"adresse": "127.0.0.1", "netze": ["127.0.0.0/8"], "autor": "Werft", "mail": "werft@localhost",
                "dienste": [], "gesperrt": [], "startpaket": "https://github.com/LEVOGNE/Startpaket.git"}
    rules = (
        ("Die Adresse ist eine IP-Adresse", lambda daten: Einstellungen.gueltig(ipaddress.ip_address, [daten.get("adresse")])),
        ("Die Netze sind gültige Netze", lambda daten: isinstance(daten.get("netze"), list) and bool(daten["netze"])
         and Einstellungen.gueltig(lambda netz: ipaddress.ip_network(netz, strict=False), daten["netze"])),
    )
    _daten = None

    @staticmethod
    def gueltig(pruefung, werte):
        try:
            for wert in werte:
                pruefung(str(wert))
        except ValueError:
            return False
        return True

    @classmethod
    def alle(cls):
        if cls._daten is None:
            try:
                gelesen = json.loads(cls.DATEI.read_text())
            except (OSError, ValueError):
                gelesen = {}
            daten = {**cls.STANDARD, **(gelesen if isinstance(gelesen, dict) else {})}
            cls._daten = daten if not cls().broken(daten) else dict(cls.STANDARD)
        return cls._daten

    @classmethod
    def wert(cls, schluessel):
        return cls.alle()[schluessel]

    @classmethod
    def im_netz(cls, adresse):
        try:
            ip = ipaddress.ip_address(adresse)
        except ValueError:
            return False
        return any(ip in ipaddress.ip_network(netz, strict=False) for netz in cls.wert("netze"))

    @classmethod
    def erkennen(cls):
        route = json.loads(subprocess.run(["ip", "-4", "-j", "route", "show", "default"], capture_output=True,
                                          text=True, timeout=10).stdout or "[]")
        if not route or not route[0].get("prefsrc"):
            raise RuntimeError("Keine Standardroute gefunden. Ist der Rechner im Netz?")
        geraet, adresse = route[0]["dev"], route[0]["prefsrc"]
        schnitt = json.loads(subprocess.run(["ip", "-4", "-j", "addr", "show", "dev", geraet], capture_output=True,
                                            text=True, timeout=10).stdout or "[]")
        laenge = next(eintrag["prefixlen"] for teil in schnitt for eintrag in teil.get("addr_info", [])
                      if eintrag.get("local") == adresse)
        return {**cls.STANDARD, "adresse": adresse,
                "netze": [str(ipaddress.ip_network(f"{adresse}/{laenge}", strict=False))]}


class Server(Foundation):
    name = "server"
    GEPLANT = Path("/run/systemd/shutdown/scheduled")
    NOETIG = Path("/run/reboot-required")
    VORLAUF = 45 * 60

    def neustart(self):
        try:
            for zeile in self.GEPLANT.read_text().splitlines():
                if zeile.startswith("USEC="):
                    return int(zeile[5:]) / 1_000_000
        except (OSError, ValueError):
            return None
        return None

    def bald(self):
        zeit = self.neustart()
        return zeit is not None and zeit - time.time() < self.VORLAUF

    def noetig(self):
        return self.NOETIG.exists()

    def abschied(self, wer, beim_ende=None):
        def beenden(nummer, rahmen):
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            Part.log(self, f"{wer}: vom Server beendet (Signal {nummer}), geht nach dem Start von selbst weiter")
            if beim_ende:
                beim_ende()
            sys.exit(0)
        signal.signal(signal.SIGTERM, beenden)


class Uhr(Foundation):
    name = "uhr"
    ZONE = ZoneInfo("Europe/Berlin")

    def text(self, sekunden):
        if not sekunden:
            return "–"
        return datetime.fromtimestamp(sekunden, self.ZONE).strftime("%d.%m. %H:%M")

    def dauer(self, sekunden):
        sekunden = int(sekunden or 0)
        if sekunden < 120:
            return f"{sekunden} s"
        if sekunden < 7200:
            return f"{sekunden // 60} min"
        if sekunden < 172800:
            return f"{sekunden // 3600} h"
        return f"{sekunden // 86400} Tage"


class Melder(Foundation):
    name = "melder"
    ALARM = ("high", "urgent")

    def senden(self, titel, text, prioritaet="default", marke="test_tube"):
        if prioritaet not in self.ALARM:
            self.log(f"keine Eilmeldung (nur Alarmstufe Rot): {titel}: {text[:300]}")
            return
        try:
            url = next(zeile.split("=", 1)[1].strip() for zeile in Ort.NTFY.read_text().splitlines()
                       if zeile.startswith("NTFY_URL="))
        except (OSError, StopIteration):
            self.log("kein ntfy-Kanal eingerichtet")
            return
        kopf = {"Title": "=?UTF-8?B?" + base64.b64encode(titel.encode()).decode() + "?=",
                "Priority": prioritaet, "Tags": marke}
        try:
            urllib.request.urlopen(urllib.request.Request(url, data=text[:3500].encode(), method="POST",
                                                          headers=kopf), timeout=15).read()
        except OSError as fehler:
            self.log(f"Push fehlgeschlagen: {fehler}")


class Befehl(Foundation):
    name = "befehl"

    def ausfuehren(self, befehl, ordner=None, umgebung=None, zeit=600, eingabe=None, roh=False):
        beginn = time.monotonic()
        try:
            fertig = subprocess.run(befehl, cwd=ordner, env=umgebung, input=eingabe, capture_output=True, text=True,
                                    errors="replace", timeout=zeit)
        except subprocess.TimeoutExpired:
            Part.log(self, f"{' '.join(befehl[:3])} in {ordner or '.'}: Zeitlimit {zeit} s überschritten")
            raise
        Part.log(self, f"{' '.join(befehl[:3])} in {ordner or '.'}: Code {fertig.returncode}, "
                       f"{time.monotonic() - beginn:.1f} s")
        if fertig.returncode != 0:
            raise RuntimeError(f"{' '.join(befehl[:3])} scheiterte: {(fertig.stderr or fertig.stdout).strip()[-1500:]}")
        return fertig.stdout if roh else fertig.stdout.strip()

    def begrenzt(self, befehl, ordner, zeit):
        beginn = time.monotonic()
        prozess = subprocess.Popen(befehl, cwd=ordner, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                   errors="replace", stdin=subprocess.DEVNULL, start_new_session=True)
        try:
            ausgabe, _ = prozess.communicate(timeout=zeit)
            code = prozess.returncode
        except subprocess.TimeoutExpired:
            self.faellen(prozess.pid)
            try:
                ausgabe, _ = prozess.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                prozess.kill()
                ausgabe = ""
            code = -1
        Part.log(self, f"{' '.join(befehl[:3])} in {ordner}: Code {code}, {time.monotonic() - beginn:.1f} s"
                       + (f", Zeitlimit {zeit} s überschritten, Prozessgruppe beendet" if code == -1 else ""))
        return code, (ausgabe or "").strip()

    @staticmethod
    def nachkommen(wurzel):
        gefunden, offen = [], [wurzel]
        while offen:
            try:
                kinder = subprocess.run(["pgrep", "-P", str(offen.pop())], capture_output=True, text=True,
                                        timeout=10).stdout.split()
            except (OSError, subprocess.TimeoutExpired):
                kinder = []
            neu = [int(kind) for kind in kinder if kind.isdigit() and int(kind) not in gefunden]
            gefunden.extend(neu)
            offen.extend(neu)
        return gefunden

    def faellen(self, wurzel):
        baum = self.nachkommen(wurzel)
        for ziel in [wurzel, *baum]:
            try:
                os.kill(ziel, signal.SIGSTOP)
            except ProcessLookupError:
                pass
        baum = list(dict.fromkeys([*baum, *self.nachkommen(wurzel)]))
        try:
            os.killpg(wurzel, signal.SIGKILL)
        except ProcessLookupError:
            pass
        for ziel in baum:
            try:
                os.kill(ziel, signal.SIGKILL)
            except ProcessLookupError:
                pass


class Modelltafel(Foundation):
    name = "modelltafel"
    AUFGABEN = {"sichten": "haiku", "regelhelfer": "haiku", "chronik": "haiku", "meldung": "haiku",
                "gespraech": "sonnet", "einschaetzung": "sonnet", "moment": "sonnet", "moment_nachtrag": "haiku",
                "roadmap": "sonnet",
                "regeln": "sonnet", "reparatur": "sonnet", "reparatur_schwer": "opus", "planen": "opus",
                "nacharbeit": "opus"}
    LEITER = (("haiku", 1), ("sonnet", 3), ("opus", 2), ("fable", 1))
    DANACH = "opus"
    START = {"klein": 0, "mittel": 1, "groß": 1}
    QUOTEN = {"haiku": 15, "sonnet": 55, "opus": 25, "fable": 5}
    rules = (("Jede Aufgabe hat ein festes Modell", lambda aufgabe: aufgabe in Modelltafel.AUFGABEN),)

    @classmethod
    def fuer(cls, aufgabe):
        return cls.AUFGABEN[aufgabe]

    @classmethod
    def bauer(cls, versuche, aufwand="", anteile=None):
        stufen = [modell for modell, mal in cls.LEITER[cls.START.get(aufwand, 1):] for _ in range(mal)]
        modell = stufen[versuche] if versuche < len(stufen) else cls.DANACH
        if modell == "fable" and (anteile or {}).get("fable", 0) >= cls.QUOTEN["fable"]:
            return "opus"
        return modell


class Sprache(Foundation):
    name = "sprache"
    TAFEL = (
        ("rust", "Rust", ("Cargo.toml",), (
            "Projektsprache: Rust. Arbeite nur mit rustup und cargo. Prüfe jede Änderung mit `cargo fmt --check`, "
            "`cargo clippy --all-targets -- -D warnings` und `cargo test`. Die Schichten sind Traits mit `Part` als "
            "Supertrait, der Compiler ist der erste Wächter. `unsafe`, Zeiger und FFI nur im Fundament, jede solche "
            "Stelle bekommt Miri-Tests über genau diesen Bereich. Leser, Decoder und Import bekommen Eigenschafts- "
            "und Fuzz-Tests über `Dice`. Keine Panics an Eingabegrenzen, Überläufe bewusst behandeln. Halte dich an "
            "`TESTPLAN.md` und die Teststeuerung des Projekts. Veröffentlicht auf crates.io wird nur vom Tower.")),
        ("python", "Python", ("pyproject.toml", "main.py"), (
            "Projektsprache: Python. Arbeite nur mit uv (`pyproject.toml`, `uv.lock`, `.venv`), nie mit pip, pyenv "
            "oder conda. Prüfe mit `uv run python -m unittest` und `pyright`. Alles ist eine Klasse mit genau einer "
            "Schicht unter `Part`, fremdes Erbe als Mehrfacherbe (`class Problem(Foundation, Exception)`). Server "
            "nach Weg 1 des Startpakets (`server-python`: FastAPI und SQLite, Sicherheit, CSRF, Migrationen). "
            "Leser und Import bekommen Fuzz- und Eigenschaftstests über `Dice`.")),
        ("javascript", "Vanilla JS", ("package.json", "static/app.js", "app.js"), (
            "Projektsprache: Vanilla JavaScript. Die Oberfläche beginnt mit den Dateien aus `starter/` und wird "
            "erweitert, nie neu geschrieben: eine `app.js`, eine `styles.css`, eine `index.html`, nur eigene Klassen, "
            "kein Fremdcode, kein CDN, kein Browser-Standard. Paketmanager nur pnpm. Prüfe mit `node --test`, "
            "`node tests/ordnung.test.mjs` und bei TypeScript `tsc --noEmit`. Oberflächen-Tests laufen auf dem "
            "Tower nur headless mit Playwright, nie mit sichtbarem Fenster.")),
    )

    @classmethod
    def alle(cls, ordner):
        return [{"kennung": kennung, "titel": titel, "hinweis": hinweis} for kennung, titel, marker, hinweis in cls.TAFEL
                if any((Path(ordner) / datei).is_file() for datei in marker)]

    @classmethod
    def erkennen(cls, ordner):
        return next(iter(cls.alle(ordner)), None)

    @classmethod
    def sicht(cls, ordner):
        sprache = cls.erkennen(ordner)
        return {"kennung": sprache["kennung"], "titel": sprache["titel"]} if sprache else None

    @classmethod
    def vorspann(cls, ordner):
        sprache = cls.erkennen(ordner)
        return f"{sprache['hinweis']}\n\n" if sprache else ""


class Git(Befehl):
    name = "git"

    def __init__(self, ordner, schluessel=None):
        self.ordner = ordner
        self.umgebung = dict(os.environ, GIT_TERMINAL_PROMPT="0")
        if schluessel:
            anmeldung = base64.b64encode(f"x-access-token:{schluessel}".encode()).decode()
            self.umgebung.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.https://github.com/.extraheader",
                                 GIT_CONFIG_VALUE_0=f"AUTHORIZATION: basic {anmeldung}")

    def __call__(self, *argumente, eingabe=None):
        return self.ausfuehren(["git", "-C", str(self.ordner), *argumente], umgebung=self.umgebung,
                               eingabe=eingabe)

    def flicken(self, *argumente):
        return self.ausfuehren(["git", "-C", str(self.ordner), "diff", "--binary", *argumente], umgebung=self.umgebung,
                               roh=True)

    def holen(self, repo, zweig="main"):
        if not (self.ordner / ".git").is_dir():
            self.ordner.parent.mkdir(parents=True, exist_ok=True)
            self.ausfuehren(["git", "clone", "--quiet", f"https://github.com/{repo}.git", str(self.ordner)],
                            umgebung=self.umgebung)
        self("fetch", "--quiet", "--prune", "origin")
        self("reset", "--quiet", "--hard")
        self("clean", "-fdq")
        self("checkout", "--quiet", "--force", "--detach", f"origin/{zweig}")
        self("reset", "--quiet", "--hard", f"origin/{zweig}")
        self("clean", "-fdq")


class GitHub(Foundation):
    name = "github"
    API = "https://api.github.com"

    def __init__(self, repo, schluessel=None):
        self.repo, self.schluessel = repo, schluessel

    def __call__(self, methode, pfad, daten=None, anmelden=True):
        return self.konto(methode, f"/repos/{self.repo}{pfad}", daten, anmelden)

    def konto(self, methode, pfad, daten=None, anmelden=True):
        kopf = {"Accept": "application/vnd.github+json", "User-Agent": "tower-freigabe",
                "X-GitHub-Api-Version": "2022-11-28"}
        if anmelden and self.schluessel:
            kopf["Authorization"] = f"Bearer {self.schluessel}"
        inhalt = json.dumps(daten).encode() if daten is not None else None
        if inhalt:
            kopf["Content-Type"] = "application/json"
        anfrage = urllib.request.Request(f"{self.API}{pfad}", data=inhalt, method=methode, headers=kopf)
        try:
            with urllib.request.urlopen(anfrage, timeout=30) as antwort:
                text = antwort.read()
        except urllib.error.HTTPError as fehler:
            raise RuntimeError(f"GitHub {methode} {pfad}: {fehler.code} {fehler.read()[:300].decode(errors='replace')}")
        return json.loads(text) if text else {}


class Zertifikat(Foundation):
    name = "zertifikat"
    ORDNER = Ort.TLS
    ADRESSE = Einstellungen.wert("adresse")
    TAGE = 397
    ERNEUERN = 30 * 86400

    def pfad(self, name):
        return self.ORDNER / name

    def openssl(self, *argumente):
        subprocess.run(["openssl", *argumente], check=True, capture_output=True, timeout=60)

    def gueltig(self):
        if not self.pfad("server.crt").is_file():
            return False
        return subprocess.run(["openssl", "x509", "-checkend", str(self.ERNEUERN), "-noout", "-in",
                               str(self.pfad("server.crt"))], capture_output=True).returncode == 0

    def sicherstellen(self):
        self.ORDNER.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not self.pfad("ca.key").is_file():
            self.openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(self.pfad("ca.key")))
            self.openssl("req", "-x509", "-new", "-key", str(self.pfad("ca.key")), "-sha256", "-days", "3650",
                         "-subj", "/CN=Werft CA/O=Werft", "-addext", "basicConstraints=critical,CA:TRUE",
                         "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", str(self.pfad("ca.crt")))
            self.log("eigene Zertifizierungsstelle angelegt")
        if self.gueltig():
            return False
        erweiterung = self.pfad("server.ext")
        erweiterung.write_text(f"basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                               f"extendedKeyUsage=serverAuth\nsubjectAltName=IP:{self.ADRESSE}\n")
        self.openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(self.pfad("server.key.neu")))
        self.openssl("req", "-new", "-key", str(self.pfad("server.key.neu")), "-subj", f"/CN={self.ADRESSE}",
                     "-out", str(self.pfad("server.csr")))
        self.openssl("x509", "-req", "-in", str(self.pfad("server.csr")), "-CA", str(self.pfad("ca.crt")),
                     "-CAkey", str(self.pfad("ca.key")), "-CAcreateserial", "-days", str(self.TAGE), "-sha256",
                     "-extfile", str(erweiterung), "-out", str(self.pfad("server.crt.neu")))
        for name in ("server.key", "server.crt"):
            self.pfad(f"{name}.neu").chmod(0o600)
            os.replace(self.pfad(f"{name}.neu"), self.pfad(name))
        self.log("Serverzertifikat erneuert")
        return True


class Zustand(Storage):
    name = "zustand"

    def __init__(self):
        try:
            self.daten = json.loads(Ort.ZUSTAND.read_text())
        except (OSError, ValueError):
            self.daten = {}

    def projekt(self, kennung):
        return dict(self.daten.get(kennung, {}))

    def streichen(self, kennung):
        self.aendern(lambda frisch: frisch.pop(kennung, None))

    def setzen(self, kennung, eintrag):
        self.aendern(lambda frisch: frisch.__setitem__(kennung, eintrag))

    def aendern(self, wie):
        with Ort.ZUSTAND.with_suffix(".lock").open("w") as sperre:
            fcntl.flock(sperre, fcntl.LOCK_EX)
            try:
                frisch = json.loads(Ort.ZUSTAND.read_text())
            except FileNotFoundError:
                frisch = {}
            except (OSError, ValueError):
                frisch = dict(self.daten)
            wie(frisch)
            self.daten = frisch
            zwischen = Ort.ZUSTAND.with_suffix(".tmp")
            zwischen.write_text(json.dumps(self.daten, ensure_ascii=False, indent=1))
            os.replace(zwischen, Ort.ZUSTAND)


class Warteschlange(Storage):
    name = "warteschlange"

    def lesen(self):
        try:
            daten = json.loads(Ort.WARTESCHLANGE.read_text())
        except (OSError, ValueError):
            return {}
        return daten if isinstance(daten, dict) else {}

    def projekt(self, kennung):
        return list(self.lesen().get(kennung, []))

    def aendern(self, kennung, wie):
        with Ort.WARTESCHLANGE.with_suffix(".lock").open("w") as sperre:
            fcntl.flock(sperre, fcntl.LOCK_EX)
            daten = self.lesen()
            schlange = list(daten.get(kennung, []))
            ergebnis = wie(schlange)
            daten[kennung] = schlange
            zwischen = Ort.WARTESCHLANGE.with_suffix(".tmp")
            zwischen.write_text(json.dumps(daten, ensure_ascii=False, indent=1))
            os.replace(zwischen, Ort.WARTESCHLANGE)
            return ergebnis


class Tagebuch(Storage):
    name = "tagebuch"
    ENDE = 1 << 20
    SCHLUESSEL = re.compile(r"sk-ant-[\w-]{8,}|github_pat_\w{20,}|gh[pousr]_\w{20,}|cio[A-Za-z0-9]{24,}")

    @classmethod
    def schwaerzen(cls, text):
        return cls.SCHLUESSEL.sub("[geschwärzt]", str(text))

    def schreiben(self, art, text, projekt=""):
        text = self.schwaerzen(text)
        datei = Ort.TAGEBUECHER.get(Ort.HEIM)
        if datei is None:
            self.log(f"kein Tagebuch für {Ort.HEIM}: {art} {text}")
            return
        zeile = json.dumps({"zeit": time.time(), "art": art, "projekt": projekt, "text": text[:4000]},
                           ensure_ascii=False)
        with datei.open("a") as ziel:
            ziel.write(zeile + "\n")

    def ende(self, datei):
        with datei.open("rb") as quelle:
            groesse = quelle.seek(0, os.SEEK_END)
            quelle.seek(max(0, groesse - self.ENDE))
            zeilen = quelle.read().decode(errors="replace").splitlines()
        return zeilen[1:] if groesse > self.ENDE else zeilen

    def lesen(self, anzahl, arten=None):
        eintraege = []
        for datei in Ort.TAGEBUECHER.values():
            try:
                zeilen = self.ende(datei)
            except OSError:
                continue
            for zeile in zeilen:
                try:
                    eintrag = json.loads(zeile)
                except ValueError:
                    continue
                if not isinstance(eintrag, dict) or not isinstance(eintrag.get("zeit", 0), (int, float)):
                    continue
                if arten is None or eintrag.get("art") in arten:
                    eintraege.append(eintrag)
        return sorted(eintraege, key=lambda eintrag: eintrag.get("zeit", 0))[-anzahl:]


class Raeumer(Storage):
    name = "raeumer"
    KENNUNG = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
    rules = (
        ("Die Kennung ist gültig", lambda kennung: bool(Raeumer.KENNUNG.match(str(kennung)))),
        ("Das Projekt ist von der Liste genommen", lambda kennung: not Projekt.bekannt(str(kennung))),
    )

    def ordner(self, basis, kennung):
        ziel = basis / kennung
        if ziel.parent == basis and ziel.is_dir() and not ziel.is_symlink():
            shutil.rmtree(ziel)
            return 1
        return 0

    def laeufe(self, basis, kennung):
        muster = re.compile(rf"^{re.escape(kennung)}-\d{{8}}-\d{{6}}(-[a-z]+)?$")
        zahl = 0
        if not basis.is_dir():
            return 0
        for pfad in basis.iterdir():
            if muster.match(pfad.name) and not pfad.is_symlink():
                shutil.rmtree(pfad) if pfad.is_dir() else pfad.unlink()
                zahl += 1
        return zahl

    def dateien(self, basis, kennung, endungen):
        zahl = 0
        if not basis.is_dir():
            return 0
        muster = re.compile(rf"^{re.escape(kennung)}(-\d{{8}}-\d{{6}})?\.({'|'.join(endungen)})$")
        for pfad in basis.iterdir():
            if muster.match(pfad.name) and pfad.is_file():
                pfad.unlink()
                zahl += 1
        return zahl


class Briefkasten(Storage):
    name = "briefkasten"

    def __init__(self, ordner):
        self.ordner = ordner

    def einwerfen(self, daten):
        name = f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}-{time.time_ns() % 1000000}.json"
        zwischen = self.ordner / f".{name}"
        zwischen.write_text(json.dumps(daten, ensure_ascii=False))
        os.replace(zwischen, self.ordner / name)

    def briefe(self):
        for pfad in sorted(self.ordner.glob("*.json")):
            if pfad.name.startswith("."):
                continue
            try:
                daten = json.loads(pfad.read_text())
            except (OSError, ValueError):
                daten = None
            yield pfad, daten if isinstance(daten, dict) else None


class Crates(Storage):
    name = "crates"
    ADRESSE = "https://crates.io/api/v1/crates/{}"
    ALTER = 600
    SPERRE = threading.Lock()
    MERKER = {}

    @classmethod
    def paket(cls, name):
        with cls.SPERRE:
            zeit, wert = cls.MERKER.get(name, (0.0, None))
            if time.time() - zeit < cls.ALTER:
                return wert
        try:
            anfrage = urllib.request.Request(cls.ADRESSE.format(urllib.parse.quote(name)),
                                             headers={"User-Agent": "tower-pruefstrecke", "Accept": "application/json"})
            with urllib.request.urlopen(anfrage, timeout=5) as antwort:
                daten = json.load(antwort)["crate"]
            wert = {"version": str(daten["max_version"]), "downloads": int(daten["downloads"]),
                    "zeit": str(daten["updated_at"])}
        except (OSError, ValueError, KeyError, TypeError):
            wert = None
        with cls.SPERRE:
            cls.MERKER[name] = (time.time(), wert)
        return wert


class Startpaket(Storage):
    name = "startpaket"
    commands = ("startpaket.einrichten",)
    ZIEL = Ort.PRUEF / "claude"
    KONFIG = Ort.PRUEF / ".claude"
    TEXT = {".md", ".sh", ".js", ".mjs", ".css", ".html", ".py", ".rs", ".toml", ".json", ".webmanifest", ".svg",
            ".txt", ".yml", ".yaml"}
    WEG = ("target", "node_modules", ".venv", "__pycache__", ".DS_Store", ".git", "*.db", "*.sqlite*")
    RIEGEL = "/.claude/hooks/"
    TOWER = (
        "# TOWER-BETRIEB\n\n"
        "Gilt zusätzlich zu allen Gesetzen unten und geht bei Widerspruch vor.\n\n"
        "- Du arbeitest unbeaufsichtigt auf dem Tower, im Auftrag der Prüfstrecke. Niemand kann dir antworten: "
        "keine Rückfragen, kein Dev-Server zum Zeigen, kein MVP zum Bestätigen. Wo die Gesetze „vorher fragen“ "
        "oder „Optionen vorlegen“ verlangen, wählst du die Empfehlung und schreibst Wahl und Grund in deinen "
        "Bericht.\n"
        "- Du committest, pushst und veröffentlichst nie. Das macht allein das feste Programm des Towers, erst "
        "nachdem Format, Clippy, Tests, Miri und Fuzz grün sind.\n"
        "- QND und BIN WEG gibt es hier nicht. Es gilt immer der vollständige, professionelle Ausbau.\n"
        "- Das Startpaket liegt unter `/srv/pruef/claude`. Jeder Verweis auf `STARTUP.md`, `ORDNUNG.md`, "
        "`DESIGN.md`, `DEPS.md`, `starter/` und die Riegel meint die Dateien dort. Die Erfahrungen des Nutzers "
        "stehen in `/srv/pruef/claude/tasks/lessons.md`: Lies sie, bevor du baust, und wende sie an.\n"
        "- Die Entwicklungsumgebung ist hier Linux (Ubuntu), nicht macOS. Werkzeuge und Package-Manager-Gesetz "
        "gelten trotzdem. Vorhanden: Rust über rustup (cargo, clippy, rustfmt, Miri), Python 3.14 mit uv und "
        "pyright, Node 24.20.0 über NVM mit pnpm 11.24.0, Playwright mit Chromium Headless für Oberflächentests "
        "(nur headless, nie ein sichtbares Fenster). Die Projektsprache steht am Anfang jedes Auftrags.\n"
        "- Gibt es im Projekt eine eigene `CLAUDE.md`, gilt sie für das Projekt; diese Gesetze gelten darüber.\n\n"
        "---\n\n")
    rules = (
        ("Die Quelle ist ein Startpaket mit CLAUDE.md, starter/ und Riegeln",
         lambda quelle: (quelle / "CLAUDE.md").is_file() and (quelle / "starter" / "app.js").is_file()
         and (quelle / ".claude" / "hooks" / "design-guard.sh").is_file()),
        ("Das Einrichten läuft als root, damit die KI ihre Gesetze nicht ändern kann", lambda quelle: os.geteuid() == 0),
    )

    @staticmethod
    def herkunft(quelle):
        treffer = re.search(r"liegt zentral unter `([^`]+)`", (quelle / "CLAUDE.md").read_text(errors="replace"))
        return treffer.group(1).rstrip("/") if treffer else ""

    def einrichten(self, quelle):
        fehlt = self.broken(quelle)
        if fehlt:
            self.log("; ".join(fehlt))
            return 2
        neu, alt = self.ZIEL.with_name("claude.neu"), self.ZIEL.with_name("claude.alt")
        for ordner in (neu, alt):
            shutil.rmtree(ordner, ignore_errors=True)
        herkunft = self.herkunft(quelle)
        shutil.copytree(quelle, neu, ignore=shutil.ignore_patterns(*self.WEG))
        for datei in neu.rglob("*"):
            if datei.is_symlink():
                datei.unlink()
            elif datei.is_dir():
                datei.chmod(0o755)
            else:
                if datei.suffix in self.TEXT:
                    text = datei.read_text(errors="replace")
                    angepasst = text.replace(herkunft, str(self.ZIEL)) if herkunft else text
                    if datei.suffix == ".sh":
                        angepasst = angepasst.replace("en_US.UTF-8", "C.UTF-8")
                    if angepasst != text:
                        datei.write_text(angepasst)
                datei.chmod(0o755 if datei.suffix == ".sh" else 0o644)
        neu.chmod(0o755)
        if self.ZIEL.exists():
            self.ZIEL.rename(alt)
        neu.rename(self.ZIEL)
        shutil.rmtree(alt, ignore_errors=True)
        self.KONFIG.mkdir(exist_ok=True)
        self.schreiben(self.KONFIG / "CLAUDE.md", self.TOWER + (self.ZIEL / "CLAUDE.md").read_text())
        self.schreiben(self.KONFIG / "settings.json", json.dumps({"hooks": self.riegel()}, ensure_ascii=False, indent=1))
        self.log(f"Startpaket eingerichtet: {sum(1 for d in self.ZIEL.rglob('*') if d.is_file())} Dateien, "
                 f"Gesetze und Riegel für die KI aktiv")
        return 0

    def riegel(self):
        pfad = f"{self.ZIEL}{self.RIEGEL}"
        haken = lambda befehl: {"type": "command", "command": f"{pfad}{befehl}", "timeout": 10}
        return {"SessionStart": [{"hooks": [haken("design-guard.sh session")]}],
                "PreToolUse": [{"matcher": "Bash", "hooks": [haken("shell-guard.sh"), haken("design-guard.sh bash")]},
                               {"matcher": "Write|Edit|NotebookEdit|MultiEdit",
                                "hooks": [haken("design-guard.sh write")]}]}

    @staticmethod
    def schreiben(ziel, inhalt):
        zwischen = ziel.with_name(ziel.name + ".neu")
        zwischen.write_text(inhalt)
        zwischen.chmod(0o644)
        os.replace(zwischen, ziel)


class Stand(Storage):
    name = "stand"
    OFFEN = ("wartet", "nacharbeit", "frage", "läuft")
    ERLAUBT = {"freigeben": ("wartet",), "ablehnen": ("wartet",), "nochmal": ("frage",),
               "verwerfen": ("wartet", "frage")}
    rules = (
        ("Diese Entscheidung gibt es nicht", lambda brief: brief.get("art") in Stand.ERLAUBT),
        ("Der Vorschlag hat sich inzwischen geändert. Bitte die Seite neu laden",
         lambda brief: Stand().projekt(brief.get("kennung", "")).get("status") in Stand.ERLAUBT.get(brief.get("art"), ())
         and brief.get("sha") == Stand().projekt(brief.get("kennung", "")).get("sha")),
    )

    def __init__(self):
        try:
            self.daten = json.loads(Ort.STAND.read_text())
        except (OSError, ValueError):
            self.daten = {}

    def projekt(self, kennung):
        return dict(self.daten.get(kennung, {}))

    def offen(self, kennung):
        eintrag = self.projekt(kennung)
        return eintrag.get("status") in self.OFFEN or (eintrag.get("status") == "gescheitert"
                                                      and bool(eintrag.get("zusammen")))

    def streichen(self, kennung):
        self.aendern(lambda frisch: frisch.pop(kennung, None))

    def setzen(self, kennung, eintrag):
        self.aendern(lambda frisch: frisch.__setitem__(kennung, dict(eintrag, zeit=time.time())))

    def aendern(self, wie):
        griff = os.open(Ort.STAND.with_suffix(".lock"), os.O_RDONLY | os.O_CREAT, 0o644)
        try:
            fcntl.flock(griff, fcntl.LOCK_EX)
            try:
                frisch = json.loads(Ort.STAND.read_text())
            except FileNotFoundError:
                frisch = {}
            except (OSError, ValueError):
                frisch = dict(self.daten)
            wie(frisch)
            self.daten = frisch
            zwischen = Ort.STAND.with_name(f".stand-{os.getpid()}.tmp")
            zwischen.write_text(json.dumps(self.daten, ensure_ascii=False, indent=1))
            zwischen.chmod(0o644)
            os.replace(zwischen, Ort.STAND)
        finally:
            os.close(griff)


class Anweisungen(Storage):
    name = "anweisungen"
    GRENZE = 30
    rules = (
        ("Die Anweisung ist 3 bis 500 Zeichen lang", lambda text: 3 <= len(text.strip()) <= 500),
        ("Es gibt höchstens 30 Anweisungen", lambda text: len(Anweisungen().alle()) < Anweisungen.GRENZE),
    )

    def alle(self):
        try:
            return json.loads(Ort.ANWEISUNGEN.read_text())
        except (OSError, ValueError):
            return []

    def speichern(self, liste):
        zwischen = Ort.ANWEISUNGEN.with_suffix(".tmp")
        zwischen.write_text(json.dumps(liste, ensure_ascii=False, indent=1))
        os.replace(zwischen, Ort.ANWEISUNGEN)

    def hinzufuegen(self, text):
        eintrag = {"id": hashlib.sha256(f"{time.time()}{text}".encode()).hexdigest()[:10], "text": text.strip(),
                   "zeit": time.time()}
        self.speichern(self.alle() + [eintrag])
        return eintrag

    def entfernen(self, kennung):
        liste = self.alle()
        rest = [eintrag for eintrag in liste if eintrag["id"] != kennung]
        if len(rest) == len(liste):
            return None
        self.speichern(rest)
        return next(eintrag for eintrag in liste if eintrag["id"] == kennung)

    def als_text(self):
        liste = self.alle()
        if not liste:
            return ""
        return "Feste Anweisungen des Nutzers, immer einhalten:\n" + "\n".join(f"- {eintrag['text']}" for eintrag in liste)


class Projektliste(Storage):
    name = "projektliste"
    commands = ("projekt.anlegen", "kasse.budget")
    SPERRE = threading.Lock()
    GRENZE = 12
    START = {"projekte": {}, "chat_budget": 10.0}
    REPO = re.compile(r"^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$")
    KENNUNG = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
    WEGE = {"rust": "Rust", "rust-wasm": "Rust + WebAssembly", "python": "Python", "javascript": "Vanilla JS"}
    NAME = re.compile(r"^[A-Za-z0-9ÄÖÜäöüß][A-Za-z0-9ÄÖÜäöüß ._-]{0,39}$")
    UMLAUTE = str.maketrans({"ä": "ae", "ö": "oe", "ü": "ue", "ß": "ss"})
    rules = (
        ("Für ein neues Projekt: Name aus Buchstaben, Ziffern, Leerzeichen, Punkt, Binde- und Unterstrich",
         lambda neu: "gruendung" not in neu or bool(Projektliste.NAME.match(str(neu.get("titel", "")).strip()))),
        ("Für ein neues Projekt: Weg ist Rust, Rust + WebAssembly, Python oder Vanilla JS",
         lambda neu: "gruendung" not in neu or neu["gruendung"].get("weg") in Projektliste.WEGE),
        ("Für ein neues Projekt: die Idee hat 10 bis 2000 Zeichen",
         lambda neu: "gruendung" not in neu or 10 <= len(neu["gruendung"].get("idee", "")) <= 2000),
        ("Der Name ist 2 bis 40 Zeichen lang", lambda neu: 2 <= len(str(neu.get("titel", "")).strip()) <= 40),
        ("Das GitHub-Repo sieht aus wie BESITZER/NAME",
         lambda neu: bool(Projektliste.REPO.match(str(neu.get("github", ""))))
         and bool(Projektliste.KENNUNG.match(Projektliste.kennung(str(neu.get("github", "")))))),
        ("Das Budget liegt zwischen 1 und 10000 $", lambda neu: Projektliste.betrag(neu.get("budget")) is not None),
        ("Es gibt höchstens 12 Projekte", lambda neu: len(Projektliste().projekte()) < Projektliste.GRENZE),
        ("Dieses Repo ist schon angemeldet",
         lambda neu: Projektliste.kennung(str(neu.get("github", ""))) not in Projektliste().projekte()),
    )

    def __init__(self):
        self.defekt = False
        try:
            self.daten = json.loads(Ort.PROJEKTLISTE.read_text())
        except FileNotFoundError:
            self.daten = json.loads(json.dumps(self.START))
        except (OSError, ValueError):
            self.defekt = True
            self.daten = json.loads(json.dumps(self.START))

    def projekte(self):
        return self.daten.get("projekte", {})

    @staticmethod
    def betrag(wert):
        try:
            zahl = round(float(wert), 2)
        except (TypeError, ValueError):
            return None
        return zahl if 1 <= zahl <= Projektliste.GESAMT_GRENZE else None

    @staticmethod
    def slug(titel):
        return Projektliste.kennung(titel.lower().translate(Projektliste.UMLAUTE))

    @staticmethod
    def kennung(repo):
        return re.sub(r"[^a-z0-9-]+", "-", repo.rsplit("/", 1)[-1].lower()).strip("-")[:40]

    def budget(self, konto):
        if konto == "chat":
            return float(self.daten.get("chat_budget", self.START["chat_budget"]))
        return float(self.projekte().get(konto, {}).get("budget", 0.0))

    def speichern(self):
        if self.defekt:
            raise RuntimeError("Die Projektliste ist unlesbar, gespeichert wird erst nach einer Reparatur")
        zwischen = Ort.PROJEKTLISTE.with_suffix(".tmp")
        zwischen.write_text(json.dumps(self.daten, ensure_ascii=False, indent=1))
        zwischen.chmod(0o644)
        os.replace(zwischen, Ort.PROJEKTLISTE)

    def streichen(self, kennung):
        self.daten.get("projekte", {}).pop(kennung, None)
        self.speichern()

    def aendern(self, kennung, titel, budget):
        eintrag = self.daten["projekte"][kennung]
        eintrag.update(titel=titel, budget=budget)
        self.speichern()

    def anlegen(self, neu):
        kennung = self.kennung(str(neu["github"]))
        self.daten.setdefault("projekte", {})[kennung] = {"titel": str(neu["titel"]).strip(),
                                                          "github": str(neu["github"]),
                                                          "budget": self.betrag(neu["budget"]),
                                                          **({"gruendung": neu["gruendung"]} if "gruendung" in neu else {})}
        self.speichern()
        return kennung

    TEILUNGEN = ("tag", "woche", "monat")
    GESAMT = 200.0
    GESAMT_GRENZE = 10000
    ABRECHNUNG = {"tag": 1, "uhrzeit": "00:00"}
    UHRZEIT = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")

    @classmethod
    def abrechnung_gueltig(cls, tag, uhrzeit):
        return isinstance(tag, int) and not isinstance(tag, bool) and 1 <= tag <= 28 and bool(cls.UHRZEIT.match(str(uhrzeit)))

    def abrechnung(self):
        wert = self.daten.get("abrechnung")
        if isinstance(wert, dict) and self.abrechnung_gueltig(wert.get("tag"), wert.get("uhrzeit")):
            return {"tag": wert["tag"], "uhrzeit": wert["uhrzeit"]}
        return dict(self.ABRECHNUNG)

    def abrechnung_setzen(self, tag, uhrzeit):
        self.daten["abrechnung"] = {"tag": tag, "uhrzeit": uhrzeit}
        self.speichern()

    def gesamt(self):
        return float(self.daten.get("gesamt_budget", max(self.GESAMT, self.reserviert())))

    def reserviert(self, ohne=None):
        return round(sum(float(eintrag.get("budget", 0.0)) for kennung, eintrag in self.projekte().items()
                         if kennung != ohne), 2)

    def frei(self, ohne=None):
        return round(max(0.0, self.gesamt() - self.reserviert(ohne)), 2)

    def passt(self, konto, betrag):
        if betrag > self.frei(konto) + 1e-9:
            return f"Im Gesamtbudget sind nur noch {self.frei(konto):.2f} $ frei"
        return None

    def gesamt_setzen(self, betrag):
        alt = self.gesamt()
        if betrag < alt:
            faktor = betrag / alt
            for eintrag in self.projekte().values():
                eintrag["budget"] = max(1.0, int(float(eintrag.get("budget", 0.0)) * faktor * 100) / 100)
        self.daten["gesamt_budget"] = betrag
        self.speichern()
        return betrag < alt

    def teilung(self, konto):
        wert = self.projekte().get(konto, {}).get("teilung", "tag")
        return wert if wert in self.TEILUNGEN else "tag"

    def budget_setzen(self, konto, betrag, teilung=None):
        if konto == "chat":
            self.daten["chat_budget"] = betrag
        else:
            self.daten["projekte"][konto]["budget"] = betrag
            if teilung in self.TEILUNGEN:
                self.daten["projekte"][konto]["teilung"] = teilung
        self.speichern()


class Kostenbuch(Storage):
    name = "kostenbuch"
    BAUT = ("baut", "veröffentlicht gerade")
    VORHER = "vor dem Kostenbuch"
    _gelesen = {}

    def zeilen(self):
        alle = []
        for datei in Ort.KOSTENBUECHER.values():
            try:
                stand = datei.stat()
            except OSError:
                continue
            marke = (stand.st_size, stand.st_mtime_ns)
            gemerkt = Kostenbuch._gelesen.get(datei)
            if not gemerkt or gemerkt[0] != marke:
                eintraege = []
                for zeile in datei.read_text(errors="replace").splitlines():
                    try:
                        eintrag = json.loads(zeile)
                    except ValueError:
                        continue
                    if isinstance(eintrag, dict) and isinstance(eintrag.get("betrag"), (int, float)):
                        eintraege.append(eintrag)
                gemerkt = Kostenbuch._gelesen[datei] = (marke, eintraege)
            alle.extend(gemerkt[1])
        return sorted(alle, key=lambda eintrag: eintrag.get("zeit", 0))

    def buchen(self, konto, betrag, zeitraum, modell="", aufgabe=""):
        if betrag <= 0:
            return
        eintrag = {"zeit": round(time.time(), 3), "zeitraum": zeitraum, "konto": konto, "modell": modell,
                   "aufgabe": aufgabe, "betrag": round(betrag, 6)}
        auftrag = Zustand().projekt(konto).get("auftrag") if Ort.HEIM == Ort.PRUEF else None
        if isinstance(auftrag, dict) and auftrag.get("id"):
            eintrag["auftrag"] = auftrag["id"]
            eintrag["titel"] = ((auftrag.get("einschaetzung") or {}).get("titel") or auftrag.get("text", ""))[:120]
            if auftrag.get("status") in self.BAUT and auftrag.get("teile"):
                eintrag["teil"] = auftrag.get("aktuell", 0)
            ziel = auftrag.get("ziel")
            if isinstance(ziel, dict) and ziel.get("name"):
                eintrag["ziel"], eintrag["abschnitt"] = ziel["name"], ziel.get("abschnitt")
        datei = Ort.KOSTENBUECHER.get(Ort.HEIM)
        if datei is None:
            self.log(f"kein Kostenbuch für {Ort.HEIM}: {konto} {betrag:.4f} $")
            return
        try:
            with datei.open("a") as ziel:
                fcntl.flock(ziel, fcntl.LOCK_EX)
                ziel.write(json.dumps(eintrag, ensure_ascii=False) + "\n")
        except OSError as fehler:
            self.log(f"Kostenbuch {konto} nicht geschrieben: {fehler}")

    def hochrechnung(self, kennung, auftrag):
        if not isinstance(auftrag, dict) or not auftrag.get("id"):
            return None
        eigene = [eintrag for eintrag in self.zeilen() if eintrag.get("konto") == kennung]
        bisher_auftrag = sum(eintrag["betrag"] for eintrag in eigene if eintrag.get("auftrag") == auftrag["id"])
        je_teil_summe = {}
        for eintrag in eigene:
            if eintrag.get("auftrag") == auftrag["id"] and isinstance(eintrag.get("teil"), int):
                je_teil_summe[eintrag["teil"]] = je_teil_summe.get(eintrag["teil"], 0.0) + eintrag["betrag"]
        teile = auftrag.get("teile", [])
        fertig = [nummer for nummer, teil in enumerate(teile) if teil.get("status") == "veröffentlicht"]
        gemessen = [je_teil_summe[nummer] for nummer in fertig if nummer in je_teil_summe]
        je_teil = sum(gemessen) / len(gemessen) if gemessen else None
        ergebnis = {"bisher": round(bisher_auftrag, 2), "fertig": len(fertig), "teile": len(teile),
                    "je_teil": round(je_teil, 2) if je_teil is not None else None,
                    "gesamt": round(bisher_auftrag + je_teil * (len(teile) - len(fertig)), 2)
                    if je_teil is not None else None, "ziel": None}
        ziel = auftrag.get("ziel")
        if not isinstance(ziel, dict) or not ziel.get("von"):
            return ergebnis
        bisher = sum(eintrag["betrag"] for eintrag in eigene if eintrag.get("ziel") == ziel["name"])
        geschafft = ziel["abschnitt"] - 1 + (len(fertig) / len(teile) if teile else 0)
        if geschafft <= 0 or bisher <= 0:
            return ergebnis
        je_abschnitt = bisher / geschafft
        if ergebnis["gesamt"] is None:
            ergebnis["gesamt"] = round(max(bisher_auftrag, je_abschnitt), 2)
        ergebnis["ziel"] = {"name": ziel["name"], "bisher": round(bisher, 2), "je_abschnitt": round(je_abschnitt, 2),
                            "gesamt": round(je_abschnitt * ziel["von"], 2),
                            "rest": round(je_abschnitt * ziel["von"] - bisher, 2),
                            "geschafft": round(geschafft, 2), "abschnitt": ziel["abschnitt"], "von": ziel["von"]}
        return ergebnis

    def bericht(self, kennung=None):
        zeilen = [eintrag for eintrag in self.zeilen() if kennung is None or eintrag.get("konto") == kennung]

        def summe(schluessel):
            werte = {}
            for eintrag in zeilen:
                wert = eintrag.get(schluessel) or "unbekannt"
                werte[wert] = werte.get(wert, 0.0) + eintrag["betrag"]
            return {wert: round(betrag, 2) for wert, betrag in sorted(werte.items(), key=lambda paar: -paar[1])}
        posten = {}
        for eintrag in zeilen:
            if eintrag.get("art") == "vorher":
                schluessel, titel = f"vorher-{eintrag.get('konto')}-{eintrag.get('ziel', '')}", eintrag.get("titel") or self.VORHER
            elif eintrag.get("auftrag"):
                schluessel, titel = eintrag["auftrag"], eintrag.get("titel", "")
            else:
                schluessel, titel = "ohne", "ohne Auftrag (Roadmap, Momentaufnahme, Gespräch, Reparatur)"
            posten.setdefault(schluessel, {"titel": titel, "abschnitt": eintrag.get("abschnitt"), "ziel": eintrag.get("ziel"),
                                           "betrag": 0.0, "teile": {}, "erste": eintrag.get("zeit", 0)})
            posten[schluessel]["betrag"] += eintrag["betrag"]
            if isinstance(eintrag.get("teil"), int):
                teile = posten[schluessel]["teile"]
                teile[eintrag["teil"]] = teile.get(eintrag["teil"], 0.0) + eintrag["betrag"]
        return {"gesamt": round(sum(eintrag["betrag"] for eintrag in zeilen), 2),
                "seit": zeilen[0].get("zeit") if zeilen else None, "buchungen": len(zeilen),
                "projekte": summe("konto"), "modelle": summe("modell"), "ziele": summe("ziel"),
                "zeitraeume": summe("zeitraum"),
                "posten": [{"titel": item["titel"], "abschnitt": item["abschnitt"], "ziel": item["ziel"],
                            "betrag": round(item["betrag"], 2),
                            "teile": [[nummer + 1, round(item["teile"][nummer], 2)] for nummer in sorted(item["teile"])]}
                           for item in sorted(posten.values(), key=lambda item: item["erste"])]}

class KiKasse(Storage):
    name = "ki-kasse"
    DATEI = Ort.KASSEN.get(Ort.HEIM, Ort.KASSEN[Ort.PRUEF])
    ZONE = ZoneInfo("Europe/Berlin")

    def __init__(self, konto):
        self.konto = konto
        self.daten = self.laden(self.DATEI)
        self.alle = [self.daten] + [self.laden(datei) for datei in Ort.KASSEN.values() if datei != self.DATEI]

    def laden(self, datei):
        try:
            daten = json.loads(datei.read_text())
        except (OSError, ValueError):
            daten = {}
        if (daten.get("monat") == self.jetzt().strftime("%Y-%m") and daten["monat"] != self.monat()
                and self.zeitraum()[0] <= self.jetzt().replace(day=1, hour=0, minute=0, second=0, microsecond=0)):
            daten["monat"] = self.monat()
        if daten.get("monat") != self.monat():
            return {"monat": self.monat(), "konten": {}}
        if not isinstance(daten.get("konten"), dict):
            daten = {"monat": daten["monat"], "konten": {}}
        return daten

    @staticmethod
    def leer():
        return {"kosten": 0.0, "tage": {}, "reparaturen": {}}

    def jetzt(self):
        return datetime.now(self.ZONE)

    def zeitraum(self):
        abrechnung = Projektliste().abrechnung()
        stunde, minute = (int(teil) for teil in abrechnung["uhrzeit"].split(":"))
        jetzt = self.jetzt()
        start = jetzt.replace(day=abrechnung["tag"], hour=stunde, minute=minute, second=0, microsecond=0)
        if start > jetzt:
            start = (start.replace(day=1) - timedelta(days=1)).replace(day=abrechnung["tag"])
        ende = (start.replace(day=28) + timedelta(days=4)).replace(day=abrechnung["tag"])
        return start, ende

    def monat(self):
        start, _ = self.zeitraum()
        if (start.day, start.hour, start.minute) == (1, 0, 0):
            return start.strftime("%Y-%m")
        return start.strftime("%Y-%m-%dT%H:%M")

    def heute(self):
        return self.jetzt().strftime("%Y-%m-%d")

    def speichern(self):
        zwischen = self.DATEI.with_suffix(".tmp")
        zwischen.write_text(json.dumps(self.daten, indent=1))
        os.replace(zwischen, self.DATEI)

    def buchen(self, betrag, reparatur=False, modell="", aufgabe="", bau=False):
        with self.DATEI.with_suffix(".lock").open("w") as sperre:
            fcntl.flock(sperre, fcntl.LOCK_EX)
            self.daten = self.laden(self.DATEI)
            self.alle[0] = self.daten
            konto = self.daten["konten"].setdefault(self.konto, self.leer())
            konto["kosten"] = round(konto["kosten"] + betrag, 4)
            konto["tage"][self.heute()] = round(konto["tage"].get(self.heute(), 0.0) + betrag, 4)
            if reparatur:
                konto["reparaturen"][self.heute()] = konto["reparaturen"].get(self.heute(), 0) + 1
            if bau:
                bauten = konto.setdefault("bauten", {})
                bauten[modell] = bauten.get(modell, 0) + 1
            self.speichern()
        Kostenbuch().buchen(self.konto, betrag, self.monat(), modell, aufgabe)

    def streichen(self):
        with self.DATEI.with_suffix(".lock").open("w") as sperre:
            fcntl.flock(sperre, fcntl.LOCK_EX)
            self.daten = self.laden(self.DATEI)
            if self.daten["konten"].pop(self.konto, None) is not None:
                self.speichern()

    def konten(self, konto=None):
        return [daten["konten"].get(konto or self.konto, self.leer()) for daten in self.alle]

    def budget(self):
        return Projektliste().budget(self.konto)

    def monat_kosten(self, konto=None):
        return sum(eintrag["kosten"] for eintrag in self.konten(konto))

    def heute_kosten(self):
        return sum(eintrag["tage"].get(self.heute(), 0.0) for eintrag in self.konten())

    def gesamt(self):
        return sum(eintrag["kosten"] for daten in self.alle for eintrag in daten["konten"].values())

    def bauten(self):
        zahlen = {}
        for daten in self.alle:
            for eintrag in daten["konten"].values():
                for modell, zahl in (eintrag.get("bauten") or {}).items():
                    zahlen[modell] = zahlen.get(modell, 0) + zahl
        return zahlen

    def anteile(self):
        zahlen = self.bauten()
        summe = sum(zahlen.values())
        return {modell: round(zahl * 100 / summe, 1) for modell, zahl in zahlen.items()} if summe else {}

    def echt(self):
        console = Console.letzte()
        if console.get("fehler") or console.get("monat") != self.monat() or not console.get("tower"):
            return self.gesamt()
        return max(self.gesamt(), console["tower"]["kosten"])

    def monatsende(self):
        return self.zeitraum()[1].date()

    def tagesgeld(self):
        resttage = (self.monatsende() - self.jetzt().date()).days
        frueher = self.monat_kosten() - self.heute_kosten()
        return max(0.0, (self.budget() - frueher) / max(resttage, 1))

    def wochenstart(self):
        heute = self.jetzt().date()
        return max(heute - timedelta(days=heute.weekday()), self.zeitraum()[0].date())

    def woche_kosten(self):
        tage = {(self.wochenstart() + timedelta(days=schritt)).isoformat()
                for schritt in range((self.jetzt().date() - self.wochenstart()).days + 1)}
        return sum(betrag for eintrag in self.konten() for tag, betrag in eintrag["tage"].items() if tag in tage)

    def wochengeld(self):
        start, ende = self.wochenstart(), self.monatsende()
        rest = (ende - start).days
        woche = (min(start + timedelta(days=7 - start.weekday()), ende) - start).days
        frueher = self.monat_kosten() - self.woche_kosten()
        return max(0.0, (self.budget() - frueher) * woche / max(rest, 1))

    def teilung(self):
        return Projektliste().teilung(self.konto) if self.konto != "chat" else "tag"

    def lage(self):
        teilung = self.teilung()
        return {"teilung": teilung, "budget": round(self.budget(), 2), "monat": round(self.monat_kosten(), 2),
                "heute": round(self.heute_kosten(), 2), "tagesgeld": round(self.tagesgeld(), 2),
                "woche": round(self.woche_kosten(), 2), "wochengeld": round(self.wochengeld(), 2),
                "rest": round(max(0.0, self.budget() - self.monat_kosten()), 2),
                "resttage": max((self.monatsende() - self.jetzt().date()).days, 1),
                "datum": self.jetzt().date().isoformat(),
                "monatstage": (self.monatsende() - self.zeitraum()[0].date()).days,
                "beginn": self.zeitraum()[0].isoformat(timespec="minutes"),
                "ende": self.zeitraum()[1].isoformat(timespec="minutes"),
                "wochentage": (min(self.wochenstart() + timedelta(days=7 - self.wochenstart().weekday()), self.monatsende())
                               - self.wochenstart()).days,
                "wochenrest": max((self.monatsende() - self.wochenstart()).days, 1)}

    def sperre(self):
        if self.echt() >= Projektliste().gesamt():
            return f"Gesamtbudget von {Projektliste().gesamt():.0f} $ für diesen Monat verbraucht"
        if self.monat_kosten() >= self.budget():
            return f"Monatsbudget von {self.budget():.0f} $ verbraucht"
        teilung = self.teilung()
        if teilung == "tag" and self.heute_kosten() >= self.tagesgeld():
            return f"Tagesgeld von {self.tagesgeld():.2f} $ verbraucht, morgen geht es weiter"
        if teilung == "woche" and self.woche_kosten() >= self.wochengeld():
            return f"Wochengeld von {self.wochengeld():.2f} $ verbraucht, Montag geht es weiter"
        return None


class Projekt(Domain):
    name = "projekt"
    EIGENE = {
        "werft": {"selbst": True},
    }
    STANDARD_STATUS = "target/strecke/status.json"
    rules = (
        ("Projekt ist in der Strecke angemeldet", lambda kennung: Projekt.bekannt(kennung)),
        ("Projekt ist gegründet", lambda kennung: not Projekt(kennung).eintrag.get("gruendung")
         or (Projekt(kennung).ordner / ".git").is_dir()),
    )

    def __init__(self, kennung):
        self.kennung = kennung
        self.ordner = Ort.PROJEKTE / kennung
        self.eintrag = {**Projektliste().projekte().get(kennung, {}), **self.EIGENE.get(kennung, {})}

    @staticmethod
    def bekannt(kennung):
        return bool(Projektliste.KENNUNG.fullmatch(str(kennung))) and kennung in Projektliste().projekte()

    @classmethod
    def alle(cls):
        return [cls(kennung) for kennung in Projektliste().projekte()]

    @property
    def titel(self):
        return self.eintrag.get("titel", self.kennung)

    @property
    def budget(self):
        return float(self.eintrag.get("budget", 0.0))

    @property
    def befehl(self):
        if "befehl" in self.eintrag:
            return self.eintrag["befehl"]
        if (self.ordner / "tools" / "pruefung.py").is_file():
            return ["uv", "run", "--no-project", "python", "tools/pruefung.py", "nightly"]
        if (self.ordner / "pruefen.py").is_file():
            return ["uv", "run", "--no-project", "pruefen.py", self.profil()]
        return [sys.executable, "-B", str(Ort.CODE / "strecke.py"), "standard"]

    NACHT = range(0, 6)
    GRUEN = ("grün", "übernommen", "leer", "verdrängt", "geplant")

    @classmethod
    def profil(cls, jetzt=None):
        jetzt = jetzt or datetime.now(Uhr.ZONE)
        if jetzt.hour not in cls.NACHT:
            return "quick"
        return "full" if jetzt.weekday() == 6 else "nightly"

    @property
    def statusdatei(self):
        if "status" in self.eintrag:
            return self.ordner / self.eintrag["status"]
        if (self.ordner / "tools" / "pruefung.py").is_file():
            return self.ordner / "target" / "pruefung" / "status.json"
        if (self.ordner / "pruefen.py").is_file():
            return self.ordner / "pruefstand" / "laufstatus.json"
        return self.ordner / self.STANDARD_STATUS

    def pruefungen(self):
        try:
            inhalt = json.loads(self.statusdatei.read_text())
        except (OSError, ValueError):
            return {}
        if not isinstance(inhalt, dict):
            return {}
        if isinstance(inhalt.get("bereiche"), dict):
            return {name: {"result": "ok" if eintrag.get("ergebnis") in self.GRUEN else "fail",
                           "success_iso": eintrag.get("letzter_erfolg"), "next_due": eintrag.get("naechste_faelligkeit"),
                           "seconds": eintrag.get("laufzeit"), "command": "; ".join(eintrag.get("befehle", [])),
                           "profil": eintrag.get("profil")}
                    for name, eintrag in inhalt["bereiche"].items() if isinstance(eintrag, dict)}
        return inhalt.get("checks", {})

    @property
    def repo(self):
        return self.eintrag.get("github")

    @property
    def selbst(self):
        return bool(self.eintrag.get("selbst"))

    def holen(self):
        if self.repo:
            Git(self.ordner).holen(self.repo)
            self.regeln_sichern()
            self.regeln_einspielen()

    @property
    def regelwerk(self):
        return Ort.REGELN / f"{self.kennung}.md"

    def regeln_sichern(self):
        try:
            if self.regelwerk.is_file() and self.regelwerk.read_text(errors="replace").strip():
                return True
            inhalt = self.regeln_im_repo()
            if not inhalt.strip():
                return False
            self.regelwerk.parent.mkdir(parents=True, exist_ok=True)
            zwischen = self.regelwerk.with_suffix(".tmp")
            zwischen.write_text(inhalt)
            zwischen.chmod(0o644)
            os.replace(zwischen, self.regelwerk)
        except OSError as fehler:
            self.log(f"Regelwerk {self.kennung} nicht gesichert: {fehler}")
            return False
        self.log(f"Regelwerk {self.kennung} aus der CLAUDE.md des Projekts übernommen")
        return True

    def regeln_im_repo(self):
        try:
            return Ort.lesen(self.ordner / "CLAUDE.md", self.ordner)
        except OSError:
            return ""

    def regeln_lesen(self):
        try:
            return self.regelwerk.read_text(errors="replace")
        except OSError:
            return self.regeln_im_repo()

    def regeln_einspielen(self):
        try:
            text = self.regelwerk.read_text(errors="replace")
        except OSError:
            return
        ziel = self.ordner / "CLAUDE.md"
        try:
            if ziel.read_text(errors="replace") == text:
                return
        except OSError:
            pass
        zwischen = ziel.with_name("CLAUDE.md.neu")
        zwischen.write_text(text)
        zwischen.chmod(0o644)
        os.replace(zwischen, ziel)

    def pakete(self, ordner):
        wurzel = tomllib.loads((ordner / "Cargo.toml").read_text())
        manifeste = [Path("Cargo.toml")] if "package" in wurzel else []
        for muster in wurzel.get("workspace", {}).get("members", []):
            treffer = sorted(ordner.glob(muster)) if any(zeichen in muster for zeichen in "*?[") else [ordner / muster]
            for pfad in treffer:
                manifest = (pfad / "Cargo.toml").resolve().relative_to(ordner.resolve())
                if (ordner / manifest).is_file() and manifest not in manifeste:
                    manifeste.append(manifest)
        pakete = []
        for manifest in manifeste:
            paket = tomllib.loads((ordner / manifest).read_text()).get("package", {})
            if paket.get("name") and paket.get("publish", True) is not False:
                pakete.append(paket["name"])
        return pakete, [str(manifest) for manifest in manifeste]


class Standardpruefung(Domain):
    name = "standard"
    FREMD = {"node_modules", "target", ".git", ".venv", "__pycache__"}
    SPRACHEN = {
        "rust": (
            ("format", lambda ordner: [["cargo", "fmt", "--all", "--", "--check"]]),
            ("clippy", lambda ordner: [["cargo", "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"]]),
            ("tests", lambda ordner: [["cargo", "test", "--workspace"]]),
        ),
        "python": (
            ("syntax", lambda ordner: [[sys.executable, "-m", "compileall", "-q", "-x",
                                        r"(^|/)(\.venv|node_modules|target|\.git)(/|$)", "."]]),
            ("tests", lambda ordner: [[sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"]]
             if list((ordner / "tests").glob("test_*.py")) else []),
        ),
    }
    GEMEINSAM = (
        ("javascript", lambda ordner: [["node", "--check", str(datei.relative_to(ordner))]
                                       for datei in sorted(ordner.rglob("*.js"))
                                       if not set(datei.relative_to(ordner).parts) & Standardpruefung.FREMD]),
        ("ordnung", lambda ordner: [["node", "tests/ordnung.test.mjs"]]
         if (ordner / "tests" / "ordnung.test.mjs").is_file() else []),
    )
    ZEIT = 3600

    def schritte(self, ordner):
        teile = [schritt for sprache in Sprache.alle(ordner) for schritt in self.SPRACHEN.get(sprache["kennung"], ())]
        liste = [(name, bauen(ordner)) for name, bauen in tuple(teile) + self.GEMEINSAM]
        return [(name, befehle) for name, befehle in liste if befehle]

    def schritt(self, befehle, ordner, umgebung):
        texte = []
        for befehl in befehle:
            try:
                fertig = subprocess.run(befehl, cwd=ordner, env=umgebung, capture_output=True, text=True,
                                        errors="replace", timeout=self.ZEIT)
            except subprocess.TimeoutExpired:
                return -1, "Zeitlimit von einer Stunde überschritten."
            except OSError as fehler:
                return -2, f"{befehl[0]} ließ sich nicht starten: {fehler}"
            texte.append(f"$ {' '.join(befehl)}\n{fertig.stdout}{fertig.stderr}")
            if fertig.returncode != 0:
                return fertig.returncode, "\n".join(texte)
        return 0, "\n".join(texte)

    def ausfuehren(self, ordner):
        schritte = self.schritte(ordner)
        if not schritte:
            print("- prüfung: rot (für diese Projektsprache kennt die Werft noch keine Prüfung)")
            return 2
        ziel = ordner / Projekt.STANDARD_STATUS
        (ziel.parent / "logs").mkdir(parents=True, exist_ok=True)
        try:
            alt = json.loads(ziel.read_text()).get("checks", {})
        except (OSError, ValueError):
            alt = {}
        checks, rot = {}, False
        umgebung = dict(os.environ, PYTHONPYCACHEPREFIX=str(ziel.parent / "pycache"))
        for name, befehle in schritte:
            protokoll = ziel.parent / "logs" / f"{name}.log"
            code, text = self.schritt(befehle, ordner, umgebung)
            protokoll.write_text(text)
            gruen = code == 0
            checks[name] = {"result": "ok" if gruen else "fail",
                            "success_iso": time.strftime("%Y-%m-%dT%H:%M") if gruen
                            else alt.get(name, {}).get("success_iso"), "next_due": "jeder Lauf"}
            print(f"- {name}: grün" if gruen else f"- {name}: rot → {protokoll}")
            if not gruen:
                print("\n".join(text.strip().splitlines()[-40:]))
            rot = rot or not gruen
        ziel.write_text(json.dumps({"checks": checks}, ensure_ascii=False, indent=1))
        return 1 if rot else 0


class Tresor(Domain):
    name = "tresor"
    commands = ("tresor.hineinlegen", "tresor.einlagern", "tresor.bestand")
    ARTEN = {"github-token": "GitHub-Token", "crates-token": "crates.io-Token", "anthropic-key": "API-Schlüssel (KI)",
             "admin-key": "Admin-Schlüssel (Console)"}
    PROJEKTARTEN = ("github-token", "crates-token", "anthropic-key")
    ALLGEMEIN = ("anthropic-key", "admin-key", "github-token", "crates-token")
    WERT = re.compile(r"^[A-Za-z0-9_.:-]{20,300}$")
    ANTHROPIC = "https://api.anthropic.com/v1"
    rules = (
        ("Diese Schlüsselart gibt es nicht", lambda brief: brief.get("art") in Tresor.ARTEN),
        ("Diesen Platz gibt es nicht",
         lambda brief: brief.get("art") in Tresor.ALLGEMEIN if not brief.get("projekt")
         else brief.get("art") in Tresor.PROJEKTARTEN and Projekt.bekannt(str(brief.get("projekt")))),
        ("Der Schlüssel sieht nicht richtig aus (20 bis 300 Zeichen, ohne Leerzeichen)",
         lambda brief: bool(Tresor.WERT.match(str(brief.get("wert", ""))))),
    )

    @staticmethod
    def platz(projekt, art):
        return f"{projekt or '_'}:{art}"

    @staticmethod
    def gleich(hinweis, console):
        anfang, _, ende = hinweis.partition("|")
        teile = re.split(r"\.\.\.|…", console)
        return len(teile) == 2 and bool(teile[0]) and bool(teile[1]) and anfang.startswith(teile[0][:20]) \
            and ende.endswith(teile[1][-6:])

    def stand(self):
        try:
            return json.loads(Ort.TRESORSTAND.read_text())
        except (OSError, ValueError):
            return {}

    def ziele(self, projekt, art):
        if art in ("github-token", "crates-token"):
            return [(Ort.TRESOR / projekt / art, "freigabe")]
        if art == "admin-key":
            return [(Ort.TRESOR / art, "freigabe")]
        if projekt:
            return [(Ort.PRUEF / ".config" / "pruef" / "projekte" / projekt / art, "pruef")]
        return [(Ort.PRUEF / ".config" / "pruef" / art, "pruef"), (Ort.SEITENHEIM / ".config" / "pruef" / art, "seite")]

    @staticmethod
    def ablegen(pfad, benutzer, wert):
        fehlend = []
        ordner = pfad.parent
        while not ordner.exists():
            fehlend.append(ordner)
            ordner = ordner.parent
        for ordner in reversed(fehlend):
            ordner.mkdir(mode=0o700)
            shutil.chown(ordner, benutzer, benutzer)
        zwischen = pfad.with_name(f".{pfad.name}.neu")
        zwischen.unlink(missing_ok=True)
        griff = os.open(zwischen, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(griff, "w") as datei:
            datei.write(wert + "\n")
            os.fchown(datei.fileno(), pwd.getpwnam(benutzer).pw_uid, grp.getgrnam(benutzer).gr_gid)
        os.replace(zwischen, pfad)

    def anfrage(self, url, kopf):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=kopf), timeout=20) as antwort:
                status, inhalt = antwort.status, antwort.read()
        except urllib.error.HTTPError as fehler:
            return fehler.code, {}
        except OSError as fehler:
            return 0, {"fehler": str(fehler)}
        try:
            return status, json.loads(inhalt or b"{}")
        except ValueError:
            return status, {}

    def schreibt(self, wert, repo):
        anmeldung = base64.b64encode(f"x-access-token:{wert}".encode()).decode()
        code, _ = self.anfrage(f"https://github.com/{repo}.git/info/refs?service=git-receive-pack",
                               {"Authorization": f"Basic {anmeldung}", "User-Agent": "git/werft-tresor"})
        return code == 200

    def konto(self, wert):
        code, daten = self.anfrage(f"{GitHub.API}/user", {"Authorization": f"Bearer {wert}", "User-Agent": "tower-tresor",
                                                          "Accept": "application/vnd.github+json"})
        return str(daten.get("login") or "") if code == 200 else ""

    def pruefen(self, projekt, art, wert, repo=None):
        if art == "github-token" and not projekt and not repo:
            konto = self.konto(wert)
            return (True, f"funktioniert für {konto}") if konto else (False, "GitHub lehnt ab")
        if art == "github-token":
            ziel = repo or Projekt(projekt).repo
            if not self.konto(wert):
                return False, "GitHub lehnt den Token ab"
            if not self.schreibt(wert, ziel):
                return False, (f"angemeldet, darf aber nicht in {ziel} schreiben: im Token das Repo freigeben "
                               "und Contents auf Read and write stellen")
            return True, "funktioniert, darf schreiben"
        if art == "crates-token":
            return None, "liegt drin, crates.io prüft ihn erst beim Veröffentlichen"
        if art == "anthropic-key":
            code, _ = self.anfrage(f"{self.ANTHROPIC}/models?limit=1",
                                   {"x-api-key": wert, "anthropic-version": "2023-06-01"})
            return (True, "funktioniert") if code == 200 else (False, f"Anthropic lehnt ab (Code {code})")
        code, _ = self.anfrage(f"{self.ANTHROPIC}/organizations/api_keys?limit=1",
                               {"x-api-key": wert, "anthropic-version": "2023-06-01"})
        return (True, "funktioniert, darf Kosten lesen") if code == 200 else (False, f"Console lehnt ab (Code {code})")

    def vermerken(self, projekt, art, wert):
        gut, text = self.pruefen(projekt, art, wert)
        stand = self.stand()
        stand[self.platz(projekt, art)] = {"zeit": time.time(), "ok": gut, "pruefung": text,
                                           "hinweis": f"{wert[:20]}|{wert[-6:]}" if art == "anthropic-key" else "",
                                           **({"konto": self.konto(wert) if gut else ""}
                                              if art == "github-token" and not projekt else {})}
        self.schreiben(stand)
        self.log(f"{self.platz(projekt, art)}: {text}")

    @staticmethod
    def schreiben(stand):
        zwischen = Ort.TRESORSTAND.with_suffix(".tmp")
        zwischen.write_text(json.dumps(stand, ensure_ascii=False, indent=1))
        zwischen.chmod(0o644)
        os.replace(zwischen, Ort.TRESORSTAND)

    def bestaetigen(self, projekt, art, text):
        stand = self.stand()
        eintrag = stand.get(self.platz(projekt, art))
        if eintrag is None:
            return
        eintrag.update(zeit=time.time(), ok=True, pruefung=text)
        self.schreiben(stand)
        self.log(f"{self.platz(projekt, art)}: {text}")

    def entfernen(self, kennung):
        raeumer = Raeumer()
        fehlt = raeumer.broken(kennung)
        if fehlt:
            self.log(f"Entfernen von {kennung} abgelehnt: {', '.join(fehlt)}")
            return
        zahl = raeumer.ordner(Ort.TRESOR, kennung) + raeumer.ordner(Ort.PRUEF / ".config" / "pruef" / "projekte", kennung)
        stand = self.stand()
        weg = [platz for platz in stand if platz.startswith(f"{kennung}:")]
        for platz in weg:
            del stand[platz]
        zwischen = Ort.TRESORSTAND.with_suffix(".tmp")
        zwischen.write_text(json.dumps(stand, ensure_ascii=False, indent=1))
        zwischen.chmod(0o644)
        os.replace(zwischen, Ort.TRESORSTAND)
        self.log(f"{kennung}: {zahl} Schlüsselordner und {len(weg)} Vermerke entfernt")

    def einlagern(self):
        for pfad, brief in Briefkasten(Ort.SCHLUESSELBRIEFE).briefe():
            try:
                if brief and brief.get("art") == "entfernen":
                    self.entfernen(str(brief.get("projekt", "")))
                    continue
                if brief and brief.get("nachpruefen"):
                    fehlt = self.broken({**brief, "wert": "x" * 20})
                    if fehlt:
                        self.log(f"Brief {pfad.name} abgelehnt: {', '.join(fehlt)}")
                    else:
                        self.nachpruefen(str(brief.get("projekt") or ""), brief["art"])
                    continue
                fehlt = self.broken(brief or {})
                if brief is None or fehlt:
                    self.log(f"Brief {pfad.name} abgelehnt: {', '.join(fehlt) or 'unlesbar'}")
                    continue
                projekt, art, wert = str(brief.get("projekt") or ""), brief["art"], brief["wert"]
                for ziel, benutzer in self.ziele(projekt, art):
                    self.ablegen(ziel, benutzer, wert)
                self.vermerken(projekt, art, wert)
            except (OSError, KeyError, LookupError) as fehler:
                self.log(f"Brief {pfad.name} gescheitert: {type(fehler).__name__}")
            finally:
                pfad.unlink(missing_ok=True)
        return 0

    def nachpruefen(self, projekt, art):
        ziel = self.ziele(projekt, art)[0][0]
        if ziel.is_file():
            self.vermerken(projekt, art, ziel.read_text().strip())
            return
        stand = self.stand()
        stand[self.platz(projekt, art)] = {"zeit": time.time(), "ok": False, "pruefung": "kein Schlüssel gespeichert",
                                           "hinweis": ""}
        self.schreiben(stand)

    def bestand(self):
        plaetze = [("", art) for art in self.ALLGEMEIN] + [(projekt.kennung, art) for projekt in Projekt.alle()
                                                          for art in self.PROJEKTARTEN]
        for projekt, art in plaetze:
            ziel = self.ziele(projekt, art)[0][0]
            if ziel.is_file():
                self.vermerken(projekt, art, ziel.read_text().strip())
        return 0


class Console(Domain):
    name = "console"
    commands = ("console.abfragen",)
    API = "https://api.anthropic.com/v1/organizations"
    BETA = "analytics-usage-cost-2026-08-24"

    def __init__(self, schluessel):
        self.schluessel = schluessel

    @staticmethod
    def letzte():
        try:
            return json.loads(Ort.CONSOLE.read_text())
        except (OSError, ValueError):
            return {"fehler": "noch keine Abfrage"}

    def holen(self, pfad, parameter):
        url = f"{self.API}{pfad}?{urllib.parse.urlencode(parameter)}"
        kopf = {"x-api-key": self.schluessel, "anthropic-version": "2023-06-01", "anthropic-beta": self.BETA}
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=kopf), timeout=30) as antwort:
                return json.loads(antwort.read() or b"{}")
        except urllib.error.HTTPError as fehler:
            raise RuntimeError(f"Console antwortet mit Code {fehler.code}: "
                               f"{fehler.read()[:200].decode(errors='replace')}")

    @staticmethod
    def zeit(punkt):
        return punkt.strftime("%Y-%m-%dT%H:%M:%SZ")

    SPANNE = timedelta(days=30)

    def kosten(self, anfang, ende, gruppe=None):
        summen, stand = {}, None
        while anfang < ende:
            stueck = min(ende, anfang + self.SPANNE)
            teil, neu = self.kosten_stueck(anfang, stueck, gruppe)
            for kennung, eintrag in teil.items():
                ziel = summen.setdefault(kennung, {"kosten": 0.0, "anfragen": 0})
                ziel["kosten"] += eintrag["kosten"]
                ziel["anfragen"] += eintrag["anfragen"]
            stand = neu or stand
            anfang = stueck
        return summen, stand

    def kosten_stueck(self, anfang, ende, gruppe):
        summen, seite, stand = {}, None, None
        while True:
            parameter = [("starting_at", self.zeit(anfang)), ("ending_at", self.zeit(ende)), ("limit", "1000")] \
                + ([("group_by[]", gruppe)] if gruppe else []) + ([("page", seite)] if seite else [])
            daten = self.holen("/analytics/cost", parameter)
            stand = daten.get("data_refreshed_at") or stand
            for zeile in daten.get("data", []):
                kosten = zeile.get("cost") or {}
                kennung = (zeile.get("group") or {}).get(gruppe) if gruppe else "gesamt"
                eintrag = summen.setdefault(kennung or "ohne", {"kosten": 0.0, "anfragen": 0})
                eintrag["kosten"] += float(kosten.get("amount") or 0) / 100
                eintrag["anfragen"] += int(kosten.get("requests") or 0)
            if not daten.get("has_more"):
                return summen, stand
            seite = daten.get("next_page")

    @staticmethod
    def summe(summen):
        return {"kosten": round(sum(e["kosten"] for e in summen.values()), 2),
                "anfragen": sum(e["anfragen"] for e in summen.values())}

    def schluessel_liste(self):
        liste, nach = [], None
        while True:
            daten = self.holen("/api_keys", [("limit", "100")] + ([("after_id", nach)] if nach else []))
            liste += daten.get("data", [])
            if not daten.get("has_more") or not liste:
                return liste
            nach = daten.get("last_id") or liste[-1].get("id")

    def bereiche(self, anfang, tag, jetzt, schluessel):
        liste = self.holen("/workspaces", [("include_default", "true"), ("limit", "100")]).get("data", [])
        standard = next((b["id"] for b in liste if b.get("name") == "Default"), "ohne")
        monat, _ = self.kosten(anfang, jetzt, "workspace_id")
        heute, _ = self.kosten(tag, jetzt, "workspace_id")
        hinweis = Tresor().stand().get(Tresor.platz("", "anthropic-key"), {}).get("hinweis", "")
        tower = next((e.get("workspace_id") or standard for e in schluessel
                      if hinweis and Tresor.gleich(hinweis, e.get("partial_key_hint", ""))), None)
        leer = {"kosten": 0.0, "anfragen": 0}
        ergebnis = []
        for bereich in liste:
            schluessel_id = "ohne" if bereich["id"] == standard else bereich["id"]
            ergebnis.append({"id": bereich["id"], "name": bereich.get("name", ""), "tower": bereich["id"] == tower,
                             "kosten": round(monat.get(schluessel_id, leer)["kosten"], 2),
                             "heute": round(heute.get(schluessel_id, leer)["kosten"], 2),
                             "anfragen": monat.get(schluessel_id, leer)["anfragen"]})
        return ergebnis

    def abfragen(self):
        kasse = KiKasse("chat")
        lokal = kasse.jetzt().replace(minute=0, second=0, microsecond=0)
        jetzt = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
        start, _ = kasse.zeitraum()
        anfang = start.replace(minute=0).astimezone(timezone.utc)
        tag = lokal.replace(hour=0).astimezone(timezone.utc)
        vorher = (start.replace(day=1) - timedelta(days=1)).replace(day=start.day, minute=0).astimezone(timezone.utc)
        try:
            schluesselkosten, stand = self.kosten(anfang, jetzt, "api_key_id")
            modelle, _ = self.kosten(anfang, jetzt, "model")
            heute, _ = self.kosten(tag, jetzt)
            vormonat, _ = self.kosten(vorher, anfang)
            roh = self.schluessel_liste()
            bereiche = self.bereiche(anfang, tag, jetzt, roh)
            schluessel = []
            for eintrag in roh:
                kosten = schluesselkosten.pop(eintrag.get("id"), {"kosten": 0.0, "anfragen": 0})
                schluessel.append({"id": eintrag.get("id"), "name": eintrag.get("name", ""),
                                   "hinweis": eintrag.get("partial_key_hint", ""), "status": eintrag.get("status", ""),
                                   "kosten": round(kosten["kosten"], 2), "anfragen": kosten["anfragen"]})
            for kennung, kosten in schluesselkosten.items():
                schluessel.append({"id": kennung, "name": "ohne Schlüssel" if kennung == "ohne" else "gelöschter Schlüssel",
                                   "hinweis": "", "status": "", "kosten": round(kosten["kosten"], 2),
                                   "anfragen": kosten["anfragen"]})
            monat = self.summe({e["id"]: e for e in schluessel})
            ganz = self.summe(self.kosten(anfang, jetzt)[0])
            monat = ganz if ganz["kosten"] > monat["kosten"] else monat
            tower = next((b for b in bereiche if b["tower"]), None)
            ergebnis = {"zeit": time.time(), "monat": kasse.monat(), "bereiche": bereiche, "tower": tower,
                        "stand": stand, "gesamt": monat["kosten"], "anfragen": monat["anfragen"],
                        "heute": self.summe(heute)["kosten"], "vormonat": self.summe(vormonat)["kosten"],
                        "modelle": sorted(({"name": name, "kosten": round(e["kosten"], 2), "anfragen": e["anfragen"]}
                                           for name, e in modelle.items()), key=lambda e: -e["kosten"]),
                        "schluessel": schluessel, "fehler": ""}
        except (RuntimeError, OSError, ValueError, TypeError) as fehler:
            ergebnis = {"zeit": time.time(), "fehler": str(fehler)[:300]}
        zwischen = Ort.CONSOLE.with_suffix(".tmp")
        zwischen.write_text(json.dumps(ergebnis, ensure_ascii=False, indent=1))
        zwischen.chmod(0o644)
        os.replace(zwischen, Ort.CONSOLE)
        return 0


class KiHilfe(Domain):
    name = "ki"
    ZEIT = 45 * 60
    LIMIT = re.compile(r"usage limit|spend(ing)? limit|credit balance|regain access|insufficient.{0,20}credit",
                       re.I)
    NEUER_TAG = 24 * 3600
    WERKZEUGE = "Read,Edit,Write,Glob,Grep,Bash(cargo:*),Bash(uv:*),Bash(python3:*),Bash(node:*),Bash(pnpm:*)"
    SICHTEN = (
        "Du sortierst einen roten Bericht einer automatischen Prüfung. Benutze keine Werkzeuge. Antworte nur mit "
        "einer Zeile JSON: {{\"art\": \"code\" oder \"umgebung\", \"schwer\": true oder false, \"grund\": \"ein kurzer "
        "deutscher Satz\"}}. \"umgebung\" heißt: Im Projekt gibt es nichts zu reparieren, nur der Tower selbst hat "
        "ein Problem (Werkzeug fehlt, Netz, Platte voll). Alles andere ist \"code\", auch Fehler in der "
        "Teststeuerung des Projekts. \"schwer\" heißt: Miri meldet wirklich Undefined Behavior, ein Fehler in "
        "unsafe-Code, Nebenläufigkeit oder eine völlig unklare Ursache. Ein Abbruch vor dem ersten Test (Aufbau, "
        "fehlende Datei, Steuerung) ist nie schwer.\n\nBericht:\n{bericht}"
    )
    REPARIEREN = (
        "Die automatische Prüfung dieses Projekts auf dem Tower ist rot. Bericht der Teststeuerung:\n\n{bericht}\n\n"
        "Finde die Ursache und behebe sie mit dem kleinsten Eingriff. Schreibe einen Regressionstest, der ohne "
        "die Korrektur scheitert, und führe die betroffenen Tests aus. Du hast höchstens 45 Minuten. Ein voller "
        "Miri- oder Fuzz-Lauf dauert über eine Stunde, starte ihn nie komplett: prüfe nur den betroffenen Teil "
        "(einzelne Tests, ein kurzer Miri-Lauf mit Testfilter, ein Fuzz-Ziel mit wenigen Sekunden). Den vollen "
        "Lauf macht danach der Tower selbst. Halte dich an CLAUDE.md und TESTPLAN.md des "
        "Projekts. Ändere nie die Versionsnummern und nichts unter .github. Keine Commits, nichts "
        "veröffentlichen. Antworte am Ende auf Deutsch in einfachen, kurzen "
        "Sätzen: Ursache, Korrektur, Test, offene Punkte. Die letzte Zeile lautet genau \"ERGEBNIS: GRÜN\", wenn "
        "deine Tests laufen und grün sind, sonst \"ERGEBNIS: ROT\".{anweisungen}{vorher}"
    )
    VORHER = ("\n\nEin Vorgänger hat es schon versucht und ist nicht fertig geworden. Seine Änderungen liegen "
              "bereits im Ordner. Seine Antwort:\n\n{antwort}")
    NACHARBEIT = (
        "Im Ordner liegt dein Vorschlag für Version {version} dieses Projekts. Der Nutzer hat ihn abgelehnt. "
        "Seine Gründe:\n{gruende}\n\nDein bisheriger Bericht:\n{vorher}\n\nSchau dir den Vorschlag kritisch an "
        "und mach ihn besser, so dass er die Gründe des Nutzers erfüllt. Kleinster sinnvoller Eingriff, "
        "Regressionstests behalten oder verbessern, betroffene Tests ausführen. Du hast höchstens 45 Minuten, "
        "starte nie einen vollen Miri- oder Fuzz-Lauf, nur gezielte kurze Proben. Halte dich an CLAUDE.md und "
        "TESTPLAN.md. Ändere nie die Versionsnummern und nichts unter .github. Keine Commits, nichts "
        "veröffentlichen. Antworte am Ende auf Deutsch in einfachen, kurzen Sätzen: was du geändert hast und "
        "warum. Die letzte Zeile lautet genau \"ERGEBNIS: GRÜN\", wenn deine Tests laufen und grün sind, sonst "
        "\"ERGEBNIS: ROT\".{anweisungen}"
    )

    PLANEN = (
        "Der Nutzer will dieses Projekt weiterentwickeln. Sein Auftrag:\n\n{auftrag}\n\n"
        "Lies CLAUDE.md, PROJEKT.md, TESTPLAN.md, README.md und so viel Code, wie du zum Planen brauchst. Ändere "
        "nichts. Zerlege den Auftrag in Teile, die einzeln in 45 Minuten baubar, testbar und als eigene Version "
        "veröffentlichbar sind, in sinnvoller Reihenfolge. Entscheide offene Fragen selbst im Sinne der Regeln des "
        "Projekts. Lass Teile weg, die den Regeln des Projekts widersprechen oder etwas außerhalb des GitHub-Repos "
        "und crates.io veröffentlichen müssten (zum Beispiel npm oder GitHub Pages), und nenne kurz den Grund. "
        "Jeder Teil ist ein klarer Bauauftrag in zwei bis vier deutschen Sätzen. Höchstens {grenze} Teile. "
        "Wichtig: Wer einen Teil baut, darf nichts unter .github ändern, keine Versionsnummer ändern, nichts "
        "veröffentlichen und keine Werkzeuge installieren. Versionen, CHANGELOG-Eintrag und Veröffentlichen auf "
        "GitHub und crates.io macht der Tower nach jedem grünen Teil selbst. Plane also keine Teile dafür und "
        "nenne es nicht in den Teilen. Jeder Teil muss eine echte Änderung an Dateien sein, die auf GitHub liegen; "
        "eine reine Messung ohne Änderung ist kein Teil, sondern gehört in den Teil, der die Änderung macht. "
        "Eine Änderung an .github lässt du weg und nennst sie unter weggelassen. "
        "Antworte am Ende mit genau einer Zeile JSON: "
        "{{\"teile\": [\"...\"], \"weggelassen\": [\"... – Grund\"]}}"
    )
    BAUEN = (
        "Du entwickelst dieses Projekt weiter. Gesamtauftrag des Nutzers zur Einordnung:\n\n{auftrag}\n\n"
        "Bau jetzt nur diesen Teil:\n\n{teil}\n\n"
        "Lies zuerst CLAUDE.md, PROJEKT.md, TESTPLAN.md und README.md, soweit vorhanden, und halte dich an ihre "
        "Regeln. Entscheide offene Fragen selbst im Sinne dieser Regeln. Setze den Teil vollständig und sauber um, "
        "mit dem kleinsten sinnvollen Eingriff in bestehenden Code. Schreibe Tests, die das neue Verhalten belegen; "
        "bestehende Tests dürfen nicht schwächer werden. Führe cargo fmt, Clippy und die betroffenen Tests aus. "
        "Berührst du unsafe-Code, prüfe ihn gezielt mit einem kurzen Miri-Lauf mit Testfilter. Starte nie einen "
        "vollen Miri- oder Fuzz-Lauf, das macht danach der Tower. Du hast höchstens 45 Minuten. Passe die README "
        "an, wenn sich die öffentliche Schnittstelle ändert. Ändere nie Versionsnummern und nichts unter .github. "
        "Keine Commits, nichts veröffentlichen. Antworte am Ende auf Deutsch in einfachen, kurzen Sätzen: was du "
        "gebaut hast, welche Tests, offene Punkte. Die vorletzte Zeile lautet \"TITEL: \" und dann ein kurzer "
        "deutscher Titel für die Version. Die letzte Zeile lautet genau \"ERGEBNIS: GRÜN\", wenn alles gebaut ist "
        "und deine Prüfungen grün sind, sonst \"ERGEBNIS: ROT\".{anweisungen}{vorher}"
    )
    NOCHMAL = ("\n\nDieser Teil wurde schon {versuche}-mal versucht und ist nicht grün geworden. Letzter Stand "
               "und Grund:\n\n{grund}\n\n{weiter}")
    NEU_ANFANGEN = "Fang neu an und mach es diesmal so, dass alles grün wird."
    WEITERMACHEN = ("Die Änderungen des letzten Versuchs sind in dieser Arbeitskopie schon eingespielt. Fang nicht neu "
                    "an: Prüf kurz den Stand (git diff, Tests) und mach dort weiter, bis alles grün ist. Arbeite in "
                    "kleinen Schritten und prüf zwischendurch, damit du nicht wieder an das Rundenlimit kommst.")
    BAURUNDEN = "100"
    LESEN = "Read,Glob,Grep"
    TEILE = 8
    REGELN = (
        "Das ist die CLAUDE.md dieses Projekts, das Regelwerk für jeden KI-Agenten, der hier Aufträge baut:\n\n"
        "<alt>\n{alt}\n</alt>\n\nHinweis des Nutzers: {hinweis}\n\n"
        "Prüfe zuerst den Hinweis: Passt er zum echten Code und zu den bestehenden Regeln? Widerspricht er einer "
        "früheren Entscheidung, gilt der Hinweis als neue Entscheidung des Nutzers vom {heute}, die alte Regel "
        "fällt weg oder wird angepasst; schreib das als Punkt 'Widerspruch gelöst: …' in die Liste. Siehst du eine "
        "Lücke oder ein Risiko im Hinweis, schreib einen Punkt 'Achtung: …'. "
        "Lies sie und so viel vom Code, README und Cargo.toml, wie du brauchst. Verbessere sie: klar, kurz, ohne "
        "Widersprüche, passend zum echten Code, so dass ein Agent einen Auftrag sicher und ohne Rückfrage umsetzen "
        "kann. Behalte jede Entscheidung des Nutzers mit Datum, außer der Hinweis ändert sie ausdrücklich; dann "
        "schreib die neue Entscheidung mit dem heutigen Datum {heute} hinein. Ordne in Abschnitte mit ## und kurze "
        "Regeln als Spiegelstriche. Ändere keine Datei. Antworte in genau zwei Blöcken: zuerst eine kurze deutsche "
        "Liste der Änderungen, ein Punkt je Zeile, zwischen <aenderungen> und </aenderungen>, dann die komplette "
        "neue CLAUDE.md zwischen <claude> und </claude>."
    )
    GROESSE = 60000
    PRUEFZEIT = 90 * 60

    def schluessel(self, kennung=None):
        for pfad in ((Ort.SCHLUESSEL.parent / "projekte" / kennung / "anthropic-key") if kennung else None,
                     Ort.SCHLUESSEL):
            try:
                if pfad:
                    return pfad.read_text().strip()
            except OSError:
                continue
        return None

    @staticmethod
    def mitgeben(kennung):
        anweisungen = Anweisungen().als_text()
        return (f"\n\n{anweisungen}" if anweisungen else "") + Momentaufnahme.ueberblick(kennung) \
            + Roadmap.kurz(kennung)

    def auftrag(self, bericht, vorher, kennung):
        return self.REPARIEREN.format(bericht=bericht, anweisungen=self.mitgeben(kennung), vorher=vorher)

    def fragen(self, modell, runden, auftrag, ordner, schluessel, werkzeuge, verboten=None, verlauf=None):
        umgebung = dict(os.environ, ANTHROPIC_API_KEY=schluessel, DISABLE_AUTOUPDATER="1",
                        CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1")
        befehl = [str(Ort.CLAUDE), "-p", Sprache.vorspann(ordner) + auftrag, "--model", modell, "--max-turns", runden,
                  "--output-format", "stream-json", "--verbose"] \
            + (["--allowedTools", werkzeuge] if werkzeuge else []) \
            + (["--disallowedTools", verboten] if verboten else [])
        try:
            prozess = subprocess.Popen(befehl, cwd=ordner, env=umgebung, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL, text=True, errors="replace", start_new_session=True)
        except OSError as fehler:
            return f"Claude Code ließ sich nicht starten: {fehler}", 0.0
        ergebnis = {"text": "", "kosten": 0.0}
        leser = threading.Thread(target=self.mitlesen, args=(prozess, ergebnis, verlauf, modell), daemon=True)
        leser.start()
        if verlauf:
            self.notieren(verlauf, modell, "start", f"{modell.capitalize()} beginnt")
        try:
            prozess.wait(timeout=self.ZEIT)
            zeitlimit = False
        except subprocess.TimeoutExpired:
            zeitlimit = True
        finally:
            self.beenden(prozess)
            leser.join(15)
        if self.LIMIT.search(ergebnis["text"]) and (ergebnis.get("fehler") or prozess.returncode):
            self.anthropic_sperren(ergebnis["text"])
        if zeitlimit:
            text = (f"{modell} hat das Zeitlimit von {self.ZEIT // 60} Minuten überschritten. Alles, was die KI "
                    f"gestartet hatte, wurde beendet. Ihre Änderungen bis dahin bleiben erhalten.")
        elif not ergebnis["text"] and ergebnis.get("art") == "error_max_turns":
            text = (f"{modell} hat das Rundenlimit von {runden} Schritten erreicht, bevor die Arbeit fertig war. Die "
                    f"Änderungen bis dahin sind gesichert, der nächste Versuch macht dort weiter.")
        else:
            text = ergebnis["text"] or f"Keine Antwort (Claude Code endete mit Code {prozess.returncode})."
        if verlauf:
            self.notieren(verlauf, modell, "ende", f"{modell.capitalize()} ist fertig ({ergebnis['kosten']:.2f} $)"
                          + (", Zeitlimit erreicht" if zeitlimit else ""))
        return text, ergebnis["kosten"]

    WOERTER = {"Read": "liest", "Edit": "ändert", "MultiEdit": "ändert", "Write": "schreibt", "Bash": "führt aus",
               "Grep": "sucht", "Glob": "sucht Dateien", "TodoWrite": "plant"}

    def mitlesen(self, prozess, ergebnis, verlauf, modell):
        roh = None
        if verlauf:
            try:
                roh = verlauf.with_name("strom.jsonl").open("a", buffering=1)
            except OSError as fehler:
                self.log(f"Rohprotokoll nicht anlegbar: {fehler}")
        try:
            self.mitschreiben(prozess, ergebnis, verlauf, modell, roh)
        finally:
            if roh:
                roh.close()

    def mitschreiben(self, prozess, ergebnis, verlauf, modell, roh):
        for zeile in prozess.stdout:
            try:
                roh = self.ereignis(zeile, ergebnis, verlauf, modell, roh)
            except (AttributeError, TypeError, ValueError) as fehler:
                self.log(f"Ereignis übersprungen: {fehler!r}")

    def ereignis(self, zeile, ergebnis, verlauf, modell, roh):
        try:
            ereignis = json.loads(zeile)
        except ValueError:
            ereignis = None
        if roh:
            try:
                roh.write(json.dumps({"zeit": time.time(), "modell": modell,
                                      "ereignis": ereignis if ereignis is not None else {"roh": zeile.rstrip("\n")}},
                                     ensure_ascii=False) + "\n")
            except OSError as fehler:
                self.log(f"Rohprotokoll unterbrochen: {fehler}")
                roh = None
        if not isinstance(ereignis, dict):
            return roh
        if ereignis.get("type") == "result":
            ergebnis["fehler"] = bool(ereignis.get("is_error"))
            ergebnis["art"] = str(ereignis.get("subtype") or "")
            ergebnis["text"] = str(ereignis.get("result") or "")
            ergebnis["kosten"] = float(ereignis.get("total_cost_usd") or 0.0)
        elif ereignis.get("type") == "assistant" and verlauf:
            for block in (ereignis.get("message") or {}).get("content") or []:
                if block.get("type") == "text" and str(block.get("text", "")).strip():
                    self.notieren(verlauf, modell, "denkt", str(block["text"]).strip()[:700])
                elif block.get("type") == "tool_use":
                    self.notieren(verlauf, modell, "tut", self.schritt(block.get("name", ""),
                                                                        block.get("input") or {}))
        return roh

    def schritt(self, name, eingabe):
        if name == "TodoWrite":
            aufgaben = [str(eintrag.get("content", "")) for eintrag in eingabe.get("todos", [])]
            return "plant: " + "; ".join(aufgaben)[:300]
        ziel = eingabe.get("file_path") or eingabe.get("command") or eingabe.get("pattern") or eingabe.get("path") or ""
        ziel = re.sub(r"/srv/pruef/ki/[^/\s]+/", "", str(ziel))
        return f"{self.WOERTER.get(name, name)} {ziel}"[:300]

    @staticmethod
    def notieren(verlauf, modell, art, text):
        try:
            with verlauf.open("a") as datei:
                datei.write(json.dumps({"zeit": time.time(), "modell": modell, "art": art, "text": text},
                                       ensure_ascii=False) + "\n")
        except OSError:
            pass

    @staticmethod
    def beenden(prozess):
        try:
            os.killpg(prozess.pid, 15)
            time.sleep(2)
            os.killpg(prozess.pid, 9)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            prozess.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass

    @staticmethod
    def protokolle(bericht):
        teile = []
        for pfad in dict.fromkeys(re.findall(r"→ (/srv/pruef/\S+\.log)", bericht)):
            try:
                zeilen = Path(pfad).read_text(errors="replace").splitlines()[-30:]
            except OSError:
                continue
            teile.append(f"--- {Path(pfad).name}\n" + "\n".join(zeilen))
        return "\n\n".join(teile)

    def sichten(self, bericht, schluessel, kasse):
        protokolle = self.protokolle(bericht)
        auftrag = self.SICHTEN.format(bericht=bericht) + (f"\n\nLetzte Zeilen der roten Protokolle:\n{protokolle}"
                                                          if protokolle else "")
        antwort, kosten = self.fragen(Modelltafel.fuer("sichten"), "2", auftrag, Ort.STRECKE, schluessel, None)
        kasse.buchen(kosten, modell=Modelltafel.fuer("sichten"), aufgabe="KiHilfe.sichten")
        treffer = re.search(r"\{.*\}", antwort, re.S)
        try:
            urteil = json.loads(treffer.group(0)) if treffer else {}
        except ValueError:
            urteil = {}
        schwer = bool(urteil.get("schwer")) or "Undefined Behavior" in protokolle
        return {"art": urteil.get("art", "code"), "schwer": schwer,
                "grund": urteil.get("grund", "Sichtung unklar, wird als Codefehler behandelt."), "kosten": kosten}

    def anthropic_sperren(self, meldung):
        bis = time.time() + self.NEUER_TAG
        try:
            zwischen = Ort.ANTHROPIC_SPERRE.with_suffix(".tmp")
            zwischen.write_text(json.dumps({"bis": bis, "meldung": meldung[:500]}, ensure_ascii=False))
            zwischen.chmod(0o644)
            os.replace(zwischen, Ort.ANTHROPIC_SPERRE)
        except OSError as fehler:
            self.log(f"Anthropic-Sperre nicht gespeichert: {fehler}")
        text = (f"Anthropic lehnt ab, das Limit in der Claude Console ist erreicht: {meldung[:300]} Die Werft "
                f"pausiert und versucht es jeden Tag einmal neu, nächster Versuch {Uhr().text(bis)}.")
        self.log(text)

    @staticmethod
    def anthropic_gesperrt():
        try:
            sperre = json.loads(Ort.ANTHROPIC_SPERRE.read_text())
        except (OSError, ValueError):
            return None
        bis = float(sperre.get("bis") or 0) if isinstance(sperre, dict) else 0
        if bis <= time.time():
            return None
        return (f"Das Limit in der Claude Console ist erreicht. Die Werft versucht es jeden Tag einmal neu, nächster "
                f"Versuch {Uhr().text(bis)}.")

    @staticmethod
    def hindernis(projekt, kasse):
        if not projekt.regeln_sichern():
            return (f"Für {projekt.titel} gibt es kein Regelwerk (CLAUDE.md auf dem Tower). Ohne Regeln arbeitet die "
                    f"KI nicht. Lege es in der Karte Regeln an, danach geht es von selbst weiter.")
        return KiHilfe.anthropic_gesperrt() or kasse.sperre()

    def helfen(self, projekt, bericht):
        schluessel = self.schluessel(projekt.kennung)
        if not schluessel:
            self.log("kein API-Schlüssel, KI-Hilfe übersprungen")
            return None
        kasse = KiKasse(projekt.kennung)
        grund = self.hindernis(projekt, kasse)
        if grund:
            return {"status": "aufgeschoben", "grund": grund}
        stempel = time.strftime("%Y%m%d-%H%M%S")
        ziel = Ort.BERICHTE / f"{projekt.kennung}-{stempel}"
        ziel.mkdir(parents=True, exist_ok=True)
        verlauf = ziel / "verlauf.jsonl"
        urteil = self.sichten(bericht, schluessel, kasse)
        self.notieren(verlauf, "haiku", "denkt", f"Sichtung: {urteil['art']}, "
                                                 f"{'schwer' if urteil['schwer'] else 'normal'}. {urteil['grund']}")
        stufen = [f"### Haiku sichtet ({urteil['kosten']:.3f} $)\n\n{urteil['art']}, "
                  f"{'schwer' if urteil['schwer'] else 'normal'}: {urteil['grund']}"]
        if urteil["art"] == "umgebung":
            self.schreiben(ziel, projekt, stempel, bericht, stufen)
            return {"status": "umgebung", "name": ziel.name, "grund": urteil["grund"]}
        kopie = self.kopieren(projekt, stempel)
        modell = Modelltafel.fuer("reparatur_schwer" if urteil["schwer"] else "reparatur")
        antwort, kosten = self.fragen(modell, "40", self.auftrag(bericht, "", projekt.kennung), kopie, schluessel, self.WERKZEUGE,
                                      verlauf=verlauf)
        kasse.buchen(kosten, reparatur=True, modell=modell, aufgabe="KiHilfe.helfen")
        stufen.append(f"### {modell.capitalize()} repariert ({kosten:.2f} $)\n\n{antwort}")
        stark = Modelltafel.fuer("reparatur_schwer")
        if modell != stark and "ERGEBNIS: GRÜN" not in antwort and not kasse.sperre():
            antwort, kosten = self.fragen(stark, "40", self.auftrag(bericht, self.VORHER.format(antwort=antwort), projekt.kennung),
                                          kopie, schluessel, self.WERKZEUGE, verlauf=verlauf)
            kasse.buchen(kosten, reparatur=True, modell=stark, aufgabe="KiHilfe.helfen")
            stufen.append(f"### {stark.capitalize()} übernimmt ({kosten:.2f} $)\n\n{antwort}")
        return self.abschliessen(projekt, kopie, ziel, stempel, bericht, stufen, antwort, urteil["grund"])

    def planen(self, projekt, auftrag):
        schluessel = self.schluessel(projekt.kennung)
        if not schluessel:
            return None
        kasse = KiKasse(projekt.kennung)
        grund = self.hindernis(projekt, kasse)
        if grund:
            return {"status": "aufgeschoben", "grund": grund}
        antwort, kosten = self.fragen(Modelltafel.fuer("planen"), "30", self.PLANEN.format(
            auftrag=auftrag + self.mitgeben(projekt.kennung), grenze=self.TEILE),
                                      projekt.ordner, schluessel, self.LESEN, verlauf=self.verlauf(projekt, "plan"))
        kasse.buchen(kosten, modell=Modelltafel.fuer("planen"), aufgabe="KiHilfe.planen")
        plan = {}
        for zeile in reversed(antwort.strip().splitlines()):
            try:
                plan = json.loads(zeile.strip().strip("`"))
                break
            except ValueError:
                continue
        teile = [str(teil).strip()[:1500] for teil in plan.get("teile", []) if str(teil).strip()][:self.TEILE]
        weg = [str(teil).strip()[:300] for teil in plan.get("weggelassen", []) if str(teil).strip()]
        return {"status": "fertig", "teile": teile, "weggelassen": weg, "antwort": antwort[-3000:]}

    def regeln(self, projekt, hinweis):
        schluessel = self.schluessel(projekt.kennung)
        if not schluessel:
            return None
        kasse = KiKasse(projekt.kennung)
        grund = kasse.sperre()
        if grund:
            return {"status": "wartet", "grund": grund}
        try:
            alt = projekt.regeln_lesen()[:self.GROESSE]
        except OSError:
            alt = "(es gibt noch keine CLAUDE.md)"
        antwort, kosten = self.fragen(Modelltafel.fuer("regeln"), "30", self.REGELN.format(
            alt=alt, hinweis=(hinweis or "kein besonderer Hinweis") + Momentaufnahme.ueberblick(projekt.kennung),
            heute=time.strftime("%Y-%m-%d")),
            projekt.ordner, schluessel, self.LESEN, verlauf=self.verlauf(projekt, "regeln"))
        kasse.buchen(kosten, modell=Modelltafel.fuer("regeln"), aufgabe="KiHilfe.regeln")
        liste = re.search(r"<aenderungen>(.*?)</aenderungen>", antwort, re.S)
        neu = re.search(r"<claude>(.*?)</claude>", antwort, re.S)
        if not neu or len(neu.group(1).strip()) < 50:
            return {"status": "gescheitert", "grund": "Die KI hat keine neue Fassung geliefert.", "kosten": kosten}
        punkte = [zeile.strip().lstrip("-*• ").strip() for zeile in (liste.group(1) if liste else "").splitlines()]
        return {"status": "vorschlag", "aenderungen": [punkt for punkt in punkte if punkt][:30],
                "text": neu.group(1).strip()[:self.GROESSE] + "\n", "kosten": round(kosten, 2)}

    def verlauf(self, projekt, art):
        ziel = Ort.BERICHTE / f"{projekt.kennung}-{time.strftime('%Y%m%d-%H%M%S')}-{art}"
        ziel.mkdir(parents=True, exist_ok=True)
        return ziel / "verlauf.jsonl"

    def fortsetzen(self, kopie, vorher_bericht):
        if not vorher_bericht:
            return False
        flicken = Ort.BERICHTE / vorher_bericht / "reparatur.patch"
        if not flicken.is_file():
            return False
        try:
            Git(kopie)("apply", "--whitespace=nowarn", str(flicken))
        except (RuntimeError, OSError, subprocess.SubprocessError) as fehler:
            self.log(f"vorigen Versuch {vorher_bericht} nicht eingespielt, neuer Anfang: {fehler}")
            return False
        self.log(f"vorigen Versuch {vorher_bericht} eingespielt, es geht dort weiter")
        return True

    def bauen(self, projekt, auftrag, teil, versuche=0, grund="", vorher_bericht="", modell="sonnet"):
        schluessel = self.schluessel(projekt.kennung)
        if not schluessel:
            return None
        kasse = KiKasse(projekt.kennung)
        sperre = self.hindernis(projekt, kasse)
        if sperre:
            return {"status": "aufgeschoben", "grund": sperre}
        stempel = time.strftime("%Y%m%d-%H%M%S")
        ziel = Ort.BERICHTE / f"{projekt.kennung}-{stempel}"
        ziel.mkdir(parents=True, exist_ok=True)
        verlauf = ziel / "verlauf.jsonl"
        kopie = self.kopieren(projekt, stempel)
        weiter = bool(versuche) and self.fortsetzen(kopie, vorher_bericht)
        if weiter:
            self.notieren(verlauf, "tower", "tut", f"spielt den vorigen Versuch {vorher_bericht} ein und macht dort weiter")
        antwort, kosten = self.fragen(modell, self.BAURUNDEN, self.BAUEN.format(
            auftrag=auftrag, teil=teil, anweisungen=self.mitgeben(projekt.kennung),
            vorher=self.NOCHMAL.format(versuche=versuche, grund=grund[-3000:],
                                       weiter=self.WEITERMACHEN if weiter else self.NEU_ANFANGEN) if versuche else ""),
            kopie, schluessel, self.WERKZEUGE, verlauf=verlauf)
        kasse.buchen(kosten, modell=modell, aufgabe="KiHilfe.bauen", bau=True)
        stufen = [f"### {modell.capitalize()} baut ({kosten:.2f} $)\n\n{antwort}"]
        treffer = re.search(r"^TITEL:\s*(.+)$", antwort, re.M)
        titel = treffer.group(1).strip() if treffer else teil.strip().splitlines()[0][:80]
        ergebnis = self.abschliessen(projekt, kopie, ziel, stempel, f"Teil des Auftrags:\n\n{teil}", stufen,
                                     antwort, titel, verlauf=verlauf)
        ergebnis["grund"] = ergebnis.pop("nachpruefung", "") or antwort[-1500:]
        return ergebnis

    def nachpruefen(self, projekt, kopie):
        try:
            ziel = kopie / projekt.statusdatei.relative_to(projekt.ordner)
            ziel.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(projekt.statusdatei, ziel)
        except (OSError, ValueError):
            pass
        try:
            code, text = Befehl().begrenzt(projekt.befehl, kopie, self.PRUEFZEIT)
        except OSError as fehler:
            return -2, f"Teststeuerung ließ sich nicht starten: {fehler}"
        if code == -1:
            text = f"Zeitlimit der Nachprüfung von {self.PRUEFZEIT // 60} Minuten überschritten.\n{text[-3000:]}"
        return code, text[-4000:]

    def kopieren(self, projekt, stempel, zweig=None):
        kopie = Ort.KI / f"{projekt.kennung}-{stempel}"
        shutil.copytree(projekt.ordner, kopie, symlinks=True,
                        ignore=shutil.ignore_patterns("target", "node_modules"))
        if zweig:
            git = Git(kopie)
            git("fetch", "--quiet", "origin", zweig)
            git("reset", "--quiet", "--hard", "FETCH_HEAD")
            git("clean", "-fdq")
        return kopie

    def abschliessen(self, projekt, kopie, ziel, stempel, bericht, stufen, antwort, titel, verlauf=None):
        gruen, nachpruefung = "ERGEBNIS: GRÜN" in antwort, ""
        if gruen:
            if verlauf:
                self.notieren(verlauf, "tower", "tut", "prüft selbst nach: Format, Clippy, Tests, Miri, Fuzz")
            code, nachpruefung = self.nachpruefen(projekt, kopie)
            gruen = code == 0
            stufen.append(f"### Tower prüft nach (Miri und Fuzz inklusive): {'grün' if gruen else 'rot'} "
                          f"(Code {code})\n\n{nachpruefung}")
            if verlauf:
                self.notieren(verlauf, "tower", "ende", "Nachprüfung grün" if gruen else "Nachprüfung rot")
        try:
            git = Git(kopie)
            git("add", "-A")
            unterschied = git.flicken("--cached", "HEAD")
        except (RuntimeError, OSError, subprocess.SubprocessError) as fehler:
            unterschied = ""
            stufen.append(f"### Änderung nicht lesbar\n\n{fehler}")
        if unterschied:
            (ziel / "reparatur.patch").write_text(unterschied)
        if unterschied and gruen:
            try:
                punkte = Chronist(self).punkte(projekt, titel, unterschied, antwort)
                if punkte:
                    (ziel / "chronik.md").write_text("".join(f"- {punkt}\n" for punkt in punkte))
            except (RuntimeError, OSError, subprocess.SubprocessError) as fehler:
                stufen.append(f"### Changelog nicht geschrieben\n\n{fehler}")
        elif not unterschied:
            stufen.append("### Keine Änderung für GitHub\n\nDie KI hat nichts an Dateien geändert, die auf GitHub "
                          "liegen. Änderungen an Dateien, die Git ausschließt (zum Beispiel tools/ oder "
                          "CHANGELOG.md), kommen in keinen Pull Request.")
        shutil.rmtree(kopie, ignore_errors=True)
        self.schreiben(ziel, projekt, stempel, bericht, stufen)
        return {"status": "fertig", "name": ziel.name, "gruen": gruen, "nachpruefung": nachpruefung,
                "patch": bool(unterschied), "titel": titel}

    def nacharbeiten(self, projekt, stand):
        schluessel = self.schluessel(projekt.kennung)
        if not schluessel:
            return None
        kasse = KiKasse(projekt.kennung)
        grund = self.hindernis(projekt, kasse)
        if grund:
            return {"status": "aufgeschoben", "grund": grund}
        stempel = time.strftime("%Y%m%d-%H%M%S")
        ziel = Ort.BERICHTE / f"{projekt.kennung}-{stempel}"
        ziel.mkdir(parents=True, exist_ok=True)
        gruende = "\n".join(f"- {eintrag.get('grund') or 'kein Grund genannt'}" for eintrag in stand["ablehnungen"])
        try:
            vorher = Ort.lesen(Ort.BERICHTE / stand["bericht"] / "bericht.md", Ort.BERICHTE)[-8000:]
        except (OSError, KeyError):
            vorher = "nicht mehr vorhanden"
        kopie = self.kopieren(projekt, stempel, stand["zweig"])
        auftrag = self.NACHARBEIT.format(version=stand["version"], gruende=gruende, vorher=vorher,
                                         anweisungen=self.mitgeben(projekt.kennung))
        antwort, kosten = self.fragen(Modelltafel.fuer("nacharbeit"), "40", auftrag, kopie, schluessel,
                                      self.WERKZEUGE, verlauf=ziel / "verlauf.jsonl")
        kasse.buchen(kosten, reparatur=True, modell=Modelltafel.fuer("nacharbeit"), aufgabe="KiHilfe.nacharbeiten")
        stufen = [f"### Opus arbeitet nach Ablehnung weiter ({kosten:.2f} $)\n\nGründe des Nutzers:\n{gruende}\n\n{antwort}"]
        return self.abschliessen(projekt, kopie, ziel, stempel, f"Nacharbeit an Version {stand['version']}", stufen,
                                 antwort, stand.get("titel", ""))

    @staticmethod
    def schreiben(ziel, projekt, stempel, bericht, stufen):
        (ziel / "bericht.md").write_text(f"# {projekt.titel} {stempel}\n\n## Prüfung\n\n{bericht}\n\n## KI\n\n"
                                         + "\n\n".join(stufen) + "\n")


class Gespraech(Domain):
    name = "gespraech"
    MODELL = Modelltafel.fuer("gespraech")
    LESEN = "Read,Glob,Grep"
    VERBOTEN = "Bash,Edit,Write,MultiEdit,NotebookEdit,WebFetch,WebSearch,Task"
    rules = (("Die Frage ist 1 bis 2000 Zeichen lang", lambda text: 1 <= len(text.strip()) <= 2000),)
    AUFTRAG = (
        "Du bist die KI der Prüfstrecke auf dem Tower des Nutzers und sprichst mit ihm über die Statusseite.\n\n"
        "So arbeitet der Tower: Alle 2 Stunden holt er jedes Projekt frisch von GitHub und prüft es mit seiner "
        "eigenen Teststeuerung (Format, Clippy, Tests, Miri, Fuzzing). Bei neuem Rot sichtet Haiku, Sonnet "
        "repariert in einer Kopie unter /srv/pruef/ki, Opus übernimmt schwere oder unfertige Fälle. Ist eine "
        "Reparatur grün, legt ein festes Programm (der Briefträger) einen Pull Request mit neuer Version an. "
        "Sind die GitHub-Checks grün, veröffentlicht er vollautomatisch, nie eine KI. Grenzen setzt nur das "
        "Budget, das auf der Seite steht, es gibt keine Tagesgrenze für Reparaturen. Kosten werden erst "
        "gebucht, wenn ein KI-Schritt fertig ist, laufende Arbeit kostet also schon, steht aber noch nicht in "
        "der Kasse.\n\n"
        "Regeln für deine Antwort:\n"
        "- Antworte direkt auf die Frage. Sprich nicht über dich selbst und nicht darüber, was du darfst.\n"
        "- Nutze nur Fakten aus den Daten unten oder aus Dateien, die du liest. Weißt du etwas nicht sicher, "
        "sag das ehrlich und rate nicht.\n"
        "- \"Läuft gerade\" ist die Wahrheit über laufende Arbeit. Ist dort etwas, arbeitet der Tower gerade.\n"
        "- Für Details lies Dateien: Berichte unter /srv/pruef/berichte/<name>/bericht.md und reparatur.patch, "
        "Protokolle unter /srv/pruef/projekte/<projekt>/target/pruefung/logs/, laufende Arbeit unter "
        "/srv/pruef/ki/<kopie>. Lies nur, was du für die Antwort brauchst.\n"
        "- Deutsch, sehr einfache kurze Sätze, wie für ein Kind erklärt. Höchstens 8 Sätze, außer der Nutzer "
        "will ausdrücklich mehr. Uhrzeiten wie in den Daten (Berliner Zeit).\n"
        "- Wenn der Nutzer eine dauerhafte Regel für die KI wünscht, schreibe als eigene Zeile genau "
        "\"ANWEISUNG: <die Regel in einem klaren Satz>\". Sonst schreibe diese Zeile nie.\n"
        "- Du kannst zwei Aktionen vorschlagen. Sie laufen erst, wenn der Nutzer auf den Knopf darunter klickt. "
        "Schreibe dafür eine eigene Zeile genau \"AKTION: pruefen <projekt>\" (Prüfung sofort starten statt "
        "bis zur nächsten geraden Stunde zu warten) oder \"AKTION: reparieren <projekt>\" (die KI repariert beim "
        "nächsten Rot sofort, auch wenn sie den Fehler schon kennt; startet dafür auch die Prüfung). <projekt> "
        "ist die Kennung aus der Lage, zum Beispiel meinprojekt. Schlage eine Aktion nur vor, wenn sie dem Nutzer "
        "wirklich hilft oder er danach fragt, und sag in einem Satz, was sie kostet oder wie lange sie dauert. "
        "Veröffentlichen kannst du nie vorschlagen, das geht nur über die Freigabe-Kachel.\n\n"
        "{anweisungen}\n\nJetzt ist es {jetzt}.\n\nLäuft gerade:\n{arbeit}\n\nLage:\n{lage}\n\n"
        "Letzter KI-Bericht ({bericht_name}):\n{bericht}\n\nTagebuch (alt nach neu):\n{tagebuch}\n\n"
        "Bisheriges Gespräch:\n{gespraech}\n\nNeue Nachricht des Nutzers:\n{frage}"
    )
    MARKE = re.compile(r"^\s*ANWEISUNG:\s*(.+?)\s*$", re.M)
    AKTION = re.compile(r"^\s*AKTION:\s*([a-z]+)\s+([a-z0-9-]+)\s*$", re.M)
    AKTIONEN = {"pruefen": "Prüfung jetzt starten", "reparieren": "KI jetzt reparieren lassen"}

    def __init__(self, ki, tagebuch, uhr):
        self.ki, self.tagebuch, self.uhr = ki, tagebuch, uhr

    def zeile(self, eintrag):
        projekt = f" [{eintrag['projekt']}]" if eintrag.get("projekt") else ""
        return f"{self.uhr.text(eintrag['zeit'])} {eintrag['art']}{projekt}: {eintrag['text'][:600]}"

    def verlauf(self, anzahl):
        eintraege = self.tagebuch.lesen(anzahl + 1, ("du", "antwort", "neu"))
        neu = [nummer for nummer, eintrag in enumerate(eintraege) if eintrag["art"] == "neu"]
        return eintraege[neu[-1] + 1:] if neu else eintraege[-anzahl:]

    def neu(self):
        self.tagebuch.schreiben("neu", "neues Gespräch")

    @staticmethod
    def letzter_bericht():
        try:
            ordner = max((eintrag for eintrag in Ort.BERICHTE.iterdir() if eintrag.is_dir()), key=lambda e: e.name)
            text = Ort.lesen(ordner / "bericht.md", Ort.BERICHTE)
        except (OSError, ValueError):
            return "keiner", "Noch kein KI-Bericht."
        return ordner.name, text[text.find("## KI"):][-4000:] if "## KI" in text else text[-4000:]

    def fragen(self, frage, lage, arbeit):
        schluessel = self.ki.schluessel()
        if not schluessel:
            return None, "Auf dem Tower fehlt der API-Schlüssel."
        kasse = KiKasse("chat")
        sperre = kasse.sperre()
        if sperre:
            return None, f"Die KI pausiert: {sperre}."
        verlauf = self.tagebuch.lesen(40, ("lauf", "ki", "anweisung", "system", "freigabe", "entscheidung", "tresor", "projekt", "kasse", "auftrag"))
        name, bericht = self.letzter_bericht()
        auftrag = self.AUFTRAG.format(
            anweisungen=Anweisungen().als_text() or "Es gibt noch keine festen Anweisungen.",
            jetzt=self.uhr.text(time.time()),
            arbeit="\n".join(f"- {eintrag['was']} (seit {eintrag['seit']})" for eintrag in arbeit) or "nichts",
            lage=lage, bericht_name=name, bericht=bericht,
            tagebuch="\n".join(self.zeile(eintrag) for eintrag in verlauf) or "leer",
            gespraech="\n".join(self.zeile(eintrag) for eintrag in self.verlauf(12)) or "noch keins",
            frage=frage.strip())
        self.tagebuch.schreiben("du", frage.strip())
        antwort, kosten = self.ki.fragen(self.MODELL, "8", auftrag, Ort.HEIM, schluessel, self.LESEN, self.VERBOTEN)
        kasse.buchen(kosten, modell=self.MODELL, aufgabe="Gespraech.fragen")
        treffer = self.MARKE.search(antwort)
        vorschlag = treffer.group(1)[:500] if treffer else None
        aktionen = [{"art": art, "projekt": kennung, "text": f"{self.AKTIONEN[art]}: {Projekt(kennung).titel}"}
                    for art, kennung in dict.fromkeys(self.AKTION.findall(antwort))
                    if art in self.AKTIONEN and Projekt.bekannt(kennung)]
        text = self.AKTION.sub("", self.MARKE.sub("", antwort)).strip() or "Keine Antwort."
        self.tagebuch.schreiben("antwort", text)
        return {"antwort": text, "vorschlag": vorschlag, "aktionen": aktionen, "kosten": round(kosten, 4)}, None


class RegelHelfer(Domain):
    name = "regelhelfer"
    commands = ("regeln.helfen",)
    MODELL = Modelltafel.fuer("regelhelfer")
    OHNE_WERKZEUGE = "Bash,Edit,Write,MultiEdit,NotebookEdit,WebFetch,WebSearch,Task,Read,Glob,Grep,TodoWrite"
    KAESTEN = (("Projekt", "info", "Was das Projekt ist und wofür es da ist"),
               ("Muss", "pflicht", "Was jede KI immer tun muss"),
               ("Verboten", "verbot", "Was nie passieren darf"),
               ("Befehle", "befehl", "Wie man baut, testet und prüft"),
               ("Wächter", "waechter", "Welcher Test welche Regel prüft"))
    rules = (("Die Nachricht ist 1 bis 1000 Zeichen lang", lambda text: 1 <= len(text.strip()) <= 1000),)
    BAUSTEIN = re.compile(r"^\s*BAUSTEIN:\s*([^|]+?)\s*\|\s*(.+?)\s*$", re.M)
    AUFTRAG = (
        "Du hilfst einem Menschen ohne Programmierkenntnisse, die CLAUDE.md seines Projekts {titel} zu pflegen. "
        "Die CLAUDE.md ist das Regelwerk für jede KI, die an diesem Projekt arbeitet. Sie besteht aus genau diesen "
        "Kästen:\n{kaesten}\n\n"
        "Jede Regel ist eine kurze, klare Anweisung in einem Satz, auf Deutsch, ohne Füllwörter. Muss-Regeln "
        "beginnen mit einem Verb oder mit \"Immer\", Verbote mit \"Nie\" oder \"Kein\".\n\n"
        "So antwortest du:\n"
        "- Höchstens 4 sehr einfache, kurze Sätze, wie für ein Kind erklärt. Nichts über dich selbst.\n"
        "- Will der Mensch eine Regel hinzufügen oder ändern, schreibe für jede fertige Regel eine eigene Zeile "
        "genau so: BAUSTEIN: <Kasten> | <Regel>. <Kasten> ist einer der Kästen oben.\n"
        "- Widerspricht der Wunsch einer bestehenden Regel, sag das in einem Satz und nenne die Regel.\n"
        "- Fragt er nur etwas, erkläre es und schreibe keinen BAUSTEIN.\n\n"
        "Aktuelle CLAUDE.md:\n{regeln}\n\nBisheriges Gespräch:\n{verlauf}\n\nNachricht des Menschen:\n{frage}"
    )

    def __init__(self, ki):
        self.ki = ki

    def helfen(self, projekt, frage, verlauf):
        schluessel = self.ki.schluessel()
        if not schluessel:
            return None, "Auf dem Tower fehlt der API-Schlüssel."
        kasse = KiKasse(projekt.kennung)
        sperre = kasse.sperre()
        if sperre:
            return None, f"Die KI pausiert: {sperre}."
        kaesten = "\n".join(f"- {titel}: {hilfe}" for titel, _, hilfe in self.KAESTEN)
        auftrag = self.AUFTRAG.format(titel=projekt.titel, kaesten=kaesten,
                                      regeln=(projekt.regeln_lesen()[:KiHilfe.GROESSE] or "(noch leer)")
                                      + Momentaufnahme.ueberblick(projekt.kennung),
                                      verlauf=verlauf or "noch keins", frage=frage.strip())
        antwort, kosten = self.ki.fragen(self.MODELL, "1", auftrag, Ort.HEIM, schluessel, None, self.OHNE_WERKZEUGE)
        kasse.buchen(kosten, modell=self.MODELL, aufgabe="RegelHelfer.helfen")
        namen = {titel.lower(): titel for titel, _, _ in self.KAESTEN}
        bausteine = [{"kasten": namen[kasten.strip().lower()], "text": text.strip()[:400]}
                     for kasten, text in self.BAUSTEIN.findall(antwort) if kasten.strip().lower() in namen][:8]
        text = self.BAUSTEIN.sub("", antwort).strip() or "Hier ist mein Vorschlag."
        return {"antwort": text, "bausteine": bausteine, "kosten": round(kosten, 4)}, None


class Momentaufnahme(Domain):
    name = "momentaufnahme"
    commands = ("moment.aufnehmen",)
    MODELL = Modelltafel.fuer("moment")
    RUNDEN = {"voll": "25", "nachtrag": "8", "regeln": "2"}
    SPRACHEN = {".rs": "Rust", ".js": "JavaScript", ".mjs": "JavaScript", ".ts": "TypeScript", ".py": "Python",
                ".html": "HTML", ".css": "CSS", ".toml": "TOML", ".md": "Markdown"}
    AUSLASSEN = {"target", "node_modules", ".git", ".venv", "dist", "pkg", "__pycache__"}
    NEBENSACHE = re.compile(r"(^|/)(Cargo\.lock|package-lock\.json|pnpm-lock\.yaml|uv\.lock|CHANGELOG\.md)$")
    TEST = re.compile(r"#\[(?:\w+::)*test\]|^\s*(?:test|it)\(", re.M)
    UNSICHER = re.compile(r"\bunsafe\s+(?:\{|fn\b|impl\b|trait\b|extern\b)")
    PFAD = re.compile(r"/\S*?/(?:projekte|ki)/[^/\s]+/")
    DIFF = 40000
    LESEZIEL = 8
    VERBOTEN = "Bash,Edit,Write,MultiEdit,NotebookEdit,WebFetch,WebSearch,Task"
    FORMAT = (
        "Schreibe auf Deutsch in sehr einfachen, kurzen Sätzen, ohne Fachwörter, wo es geht. Antworte am Ende genau "
        "mit diesem Block und sonst nichts danach:\n"
        "<moment>{{\"kurz\": \"ein Satz: was das Projekt ist\", \"kann\": [\"3 bis 6 kurze Punkte: was es heute "
        "schon kann\"], \"teile\": [{{\"name\": \"Name eines Bausteins\", \"was\": \"ein kurzer Satz\"}}], "
        "\"stand\": \"ein bis zwei Sätze: wo das Projekt gerade steht\", \"offen\": [\"bis zu 4 kurze Punkte: was "
        "fehlt oder als Nächstes kommt\"]}}</moment>\nHöchstens 6 Teile. Nichts erfinden, was nicht im Code oder "
        "in der CLAUDE.md steht. Prüfläufe, Zeitpläne und Veröffentlichung macht der Tower, nicht das Projekt: "
        "nenne sie nicht als offen."
    )
    VOLL = (
        "Mach eine Momentaufnahme dieses Projekts für einen Menschen ohne Programmierkenntnisse. Lies zuerst die "
        "CLAUDE.md, dann README, Cargo.toml bzw. package.json und die wichtigsten Quelldateien. Ändere nichts. "
    ) + FORMAT
    NACHTRAG = (
        "Du pflegst die Momentaufnahme dieses Projekts. Das ganze Projekt wurde schon gelesen, das Ergebnis steht "
        "unten. Lies es nicht noch einmal. Ändere nichts.\n\nBisherige Aufnahme:\n{bild}\n\n"
        "Seitdem geänderte Dateien ({anzahl}):\n{dateien}\n\nÄnderungen im Code:\n{diff}\n\n"
        "Änderungen an der CLAUDE.md:\n{regeln}\n\n"
        "Öffne höchstens die geänderten Dateien, und nur, wenn die Änderungen oben nicht reichen. Behalte alles, "
        "was noch stimmt, und passe nur an, was die Änderungen betreffen. "
    ) + FORMAT

    def __init__(self, ki, tagebuch):
        self.ki, self.tagebuch = ki, tagebuch

    @staticmethod
    def datei(kennung):
        Ort.MOMENT.mkdir(mode=0o755, exist_ok=True)
        return Ort.MOMENT / f"{kennung}.json"

    @staticmethod
    def verlaufdatei(kennung):
        return Ort.MOMENT / f"{kennung}-verlauf.jsonl"

    @staticmethod
    def regelkopie(kennung):
        return Ort.MOMENT / f"{kennung}-regeln.md"

    @classmethod
    def lesen(cls, kennung):
        try:
            return json.loads((Ort.MOMENT / f"{kennung}.json").read_text())
        except (OSError, ValueError):
            return {}

    def merken(self, kennung, daten):
        ziel = self.datei(kennung)
        zwischen = ziel.with_suffix(".tmp")
        zwischen.write_text(json.dumps(daten, ensure_ascii=False))
        zwischen.chmod(0o644)
        os.replace(zwischen, ziel)

    def vormerken(self, kennung, phase, modus):
        self.merken(kennung, dict(self.lesen(kennung), status="läuft", phase=phase, modus=modus, beginn=time.time(),
                                  gesamt=1, grund=None))

    def pakete(self, projekt):
        ordner = projekt.ordner
        try:
            wurzel = tomllib.loads((ordner / "Cargo.toml").read_text())
            _, manifeste = projekt.pakete(ordner)
        except (OSError, ValueError, tomllib.TOMLDecodeError):
            return []
        gemeinsam = wurzel.get("workspace", {}).get("package", {}).get("version", "")
        liste = []
        for manifest in manifeste:
            try:
                paket = tomllib.loads((ordner / manifest).read_text()).get("package", {})
            except (OSError, tomllib.TOMLDecodeError):
                continue
            version = paket.get("version")
            if isinstance(version, dict):
                version = gemeinsam
            if paket.get("name"):
                liste.append({"name": paket["name"], "version": str(version or ""),
                              "privat": paket.get("publish", True) is False})
        return liste

    def code(self, ordner):
        sprachen, tests, unsicher, dateien = {}, 0, 0, 0
        for wurzel, unterordner, namen in os.walk(ordner):
            unterordner[:] = [name for name in unterordner if name not in self.AUSLASSEN and not name.startswith(".")]
            for name in namen:
                sprache = self.SPRACHEN.get(Path(name).suffix)
                if not sprache:
                    continue
                try:
                    text = (Path(wurzel) / name).read_text(errors="replace")
                except OSError:
                    continue
                dateien += 1
                zeilen = sum(1 for zeile in text.splitlines() if zeile.strip())
                sprachen[sprache] = sprachen.get(sprache, 0) + zeilen
                if sprache in ("Rust", "JavaScript", "TypeScript", "Python"):
                    tests += len(self.TEST.findall(text))
                if sprache == "Rust":
                    unsicher += len(self.UNSICHER.findall(text))
        return {"sprachen": sorted(([name, zahl] for name, zahl in sprachen.items()), key=lambda paar: -paar[1]),
                "dateien": dateien, "tests": tests, "unsafe": unsicher}

    def geschichte(self, ordner):
        git = Git(ordner)
        try:
            zeile = git("log", "-1", "--format=%H%x1f%h%x1f%ct%x1f%s")
            voll, kurz, zeit, betreff = zeile.split("\x1f", 3)
            return {"voll": voll, "sha": kurz, "zeit": int(zeit), "betreff": betreff[:160],
                    "commits": int(git("rev-list", "--count", "HEAD") or 0)}
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
            return {}

    VERSION = re.compile(r"^(.+?)\s+v?(\d+\.\d+\.\d+[\w.-]*):\s*(.+)$")
    ABSCHNITT = re.compile(r"^##\s+(?:\[?v?(\d+\.\d+\.\d+[\w.-]*)\]?)?\s*(.*)$")

    def chronik(self, ordner):
        pfad = ordner / "CHANGELOG.md"
        git = Git(ordner)
        try:
            im_repo = bool(git("ls-files", "CHANGELOG.md"))
        except (RuntimeError, OSError, subprocess.SubprocessError):
            im_repo = False
        eintraege = []
        if im_repo and pfad.is_file():
            for zeile in pfad.read_text(errors="replace").splitlines():
                treffer = self.ABSCHNITT.match(zeile.strip())
                if treffer:
                    datum = re.search(r"\d{4}-\d{2}-\d{2}", zeile)
                    version = treffer.group(1) or (re.search(r"\d+\.\d+\.\d+", zeile) or [""])[0]
                    eintraege.append({"version": version, "datum": datum.group(0) if datum else "", "punkte": []})
                elif eintraege and zeile.strip().startswith(("- ", "* ")) and len(eintraege[-1]["punkte"]) < 6:
                    eintraege[-1]["punkte"].append(zeile.strip()[2:].strip()[:220])
                if len(eintraege) > 12:
                    eintraege.pop()
                    break
        else:
            try:
                zeilen = git("log", "-200", "--format=%cs%x1f%s").splitlines()
            except (RuntimeError, OSError, subprocess.SubprocessError):
                zeilen = []
            for zeile in zeilen:
                datum, _, betreff = zeile.partition("\x1f")
                treffer = self.VERSION.match(betreff.strip())
                if treffer and len(eintraege) < 12:
                    punkt = re.sub(r"\s*\(#\d+\)$", "", treffer.group(3))[:220]
                    eintraege.append({"version": treffer.group(2), "datum": datum, "punkte": [punkt]})
        return {"im_repo": im_repo, "eintraege": eintraege}

    def fakten(self, projekt):
        return {"pakete": self.pakete(projekt), "code": self.code(projekt.ordner),
                "git": self.geschichte(projekt.ordner), "chronik": self.chronik(projekt.ordner)}

    @staticmethod
    def stand(fakten, regeln):
        quelle = f"{fakten.get('git', {}).get('sha', '')}\n{regeln}"
        return hashlib.sha256(quelle.encode()).hexdigest()[:16]

    @staticmethod
    def liste(wert, anzahl):
        return [str(punkt)[:240] for punkt in (wert if isinstance(wert, list) else [])][:anzahl]

    def saeubern(self, antwort):
        treffer = re.search(r"<moment>(.*?)</moment>", antwort, re.S)
        try:
            bild = json.loads(treffer.group(1)) if treffer else None
        except ValueError:
            return None
        if not isinstance(bild, dict) or not str(bild.get("kurz", "")).strip():
            return None
        return {"kurz": str(bild.get("kurz"))[:300], "kann": self.liste(bild.get("kann"), 6),
                "teile": [{"name": str(teil.get("name", ""))[:60], "was": str(teil.get("was", ""))[:200]}
                          for teil in (bild.get("teile") if isinstance(bild.get("teile"), list) else [])
                          if isinstance(teil, dict)][:6],
                "stand": str(bild.get("stand", ""))[:400], "offen": self.liste(bild.get("offen"), 4)}

    def unterschied(self, projekt, basis, regeln):
        git = Git(projekt.ordner)
        dateien = [pfad for pfad in git("diff", "--name-only", f"{basis}..HEAD").splitlines() if pfad.strip()]
        wichtig = [pfad for pfad in dateien if not self.NEBENSACHE.search(pfad)]
        diff = git("diff", "--no-color", "--unified=2", f"{basis}..HEAD", "--", *wichtig) if wichtig else ""
        if len(diff) > self.DIFF:
            diff = diff[:self.DIFF] + "\n… gekürzt, öffne bei Bedarf die Datei selbst"
        try:
            vorher = self.regelkopie(projekt.kennung).read_text(errors="replace")
        except OSError:
            vorher = ""
        regeldiff = "\n".join(difflib.unified_diff(vorher.splitlines(), regeln.splitlines(), "vorher", "jetzt",
                                                   lineterm="", n=1))[:12000]
        return wichtig, diff, regeldiff

    def aufnehmen(self, projekt, voll=False):
        kennung = projekt.kennung
        alt = self.lesen(kennung)
        regeln = projekt.regeln_lesen()
        fakten = self.fakten(projekt)
        stand = self.stand(fakten, regeln)
        jetzt = fakten.get("git", {}).get("voll", "")
        ruhe = {key: wert for key, wert in alt.items() if key not in ("phase", "beginn", "gesamt")}
        ruhe["status"] = "fertig" if alt.get("bild") else alt.get("status", "leer")
        if not voll and (alt.get("bild") or alt.get("status") == "gescheitert") and alt.get("stand") == stand:
            self.merken(kennung, dict(ruhe, fakten=fakten, zeit=time.time()))
            return
        modus, wichtig, diff, regeldiff = "voll", [], "", ""
        if not voll and alt.get("bild") and alt.get("basis"):
            try:
                wichtig, diff, regeldiff = self.unterschied(projekt, alt["basis"], regeln)
                modus = "nachtrag" if wichtig else "regeln"
            except (RuntimeError, OSError, subprocess.SubprocessError):
                modus = "voll"
            if modus == "regeln" and not regeldiff:
                self.merken(kennung, dict(ruhe, fakten=fakten, stand=stand, basis=jetzt, zeit=time.time()))
                self.regelkopie(kennung).write_text(regeln)
                return
        schluessel = self.ki.schluessel(kennung)
        kasse = KiKasse(kennung)
        sperre = kasse.sperre() if schluessel else "auf dem Tower fehlt der API-Schlüssel"
        if sperre:
            self.merken(kennung, dict(ruhe, status="wartet", grund=sperre, fakten=fakten, zeit=time.time()))
            return
        gesamt = min(fakten.get("code", {}).get("dateien", 1), self.LESEZIEL) if modus == "voll" else len(wichtig)
        self.merken(kennung, dict(ruhe, status="läuft", phase="lesen", modus=modus, beginn=alt.get("beginn") or time.time(),
                                  gesamt=max(1, gesamt), fakten=fakten, grund=None))
        verlauf = self.verlaufdatei(kennung)
        verlauf.unlink(missing_ok=True)
        if modus == "voll":
            auftrag, werkzeuge, verboten = self.VOLL, KiHilfe.LESEN, self.VERBOTEN
        else:
            auftrag = self.NACHTRAG.format(bild=json.dumps(alt["bild"], ensure_ascii=False, indent=1),
                                           anzahl=len(wichtig), dateien="\n".join(wichtig[:200]) or "keine",
                                           diff=diff or "keine", regeln=regeldiff or "keine")
            werkzeuge = KiHilfe.LESEN if wichtig else None
            verboten = self.VERBOTEN if wichtig else self.VERBOTEN + ",Read,Glob,Grep,TodoWrite"
        try:
            modell = self.MODELL if modus == "voll" else Modelltafel.fuer("moment_nachtrag")
            antwort, kosten = self.ki.fragen(modell, self.RUNDEN[modus], auftrag, projekt.ordner, schluessel,
                                             werkzeuge, verboten, verlauf=verlauf)
        except (RuntimeError, OSError, subprocess.SubprocessError) as fehler:
            self.merken(kennung, dict(ruhe, status="gescheitert", grund=str(fehler)[:300], fakten=fakten,
                                      stand=stand))
            return
        kasse.buchen(kosten, modell=modell, aufgabe="Momentaufnahme.aufnehmen")
        bild = self.saeubern(antwort)
        if not bild:
            self.merken(kennung, dict(ruhe, status="gescheitert", grund="Die KI hat keine Aufnahme geliefert.",
                                      fakten=fakten, stand=stand))
            self.tagebuch.schreiben("moment", "Momentaufnahme ist nicht gelungen", kennung)
            return
        self.regelkopie(kennung).write_text(regeln)
        gesamtkosten = round(float(alt.get("gesamtkosten") or alt.get("kosten") or 0) + kosten, 2)
        self.merken(kennung, dict(ruhe, status="fertig", bild=bild, bild_zeit=time.time(), zeit=time.time(),
                                  fakten=fakten, stand=stand, basis=jetzt, modus=modus, kosten=round(kosten, 2),
                                  gesamtkosten=gesamtkosten, dateien=len(wichtig), grund=None))
        texte = {"voll": "alles gelesen", "nachtrag": f"{len(wichtig)} geänderte Dateien nachgelesen",
                 "regeln": "neue Regeln eingearbeitet"}
        self.tagebuch.schreiben("moment", f"Momentaufnahme: {texte[modus]} ({kosten:.2f} $)", kennung)

    @classmethod
    def fortschritt(cls, kennung, daten):
        if daten.get("status") != "läuft":
            return None
        phase, gelesen, schritt = daten.get("phase", "lesen"), set(), ""
        try:
            zeilen = cls.verlaufdatei(kennung).read_text(errors="replace").splitlines()[-500:]
        except OSError:
            zeilen = []
        for zeile in zeilen:
            try:
                eintrag = json.loads(zeile)
            except ValueError:
                continue
            if eintrag.get("art") == "tut":
                schritt = cls.PFAD.sub("", str(eintrag.get("text", "")))
                if schritt.startswith("liest "):
                    gelesen.add(schritt[6:])
            elif eintrag.get("art") == "ende":
                phase = "schreiben"
        gesamt = max(1, int(daten.get("gesamt") or 1))
        if phase == "holen":
            prozent = 3
        elif phase == "zählen":
            prozent = 8
        elif phase == "schreiben":
            prozent = 97
        else:
            prozent = 10 + min(82, round(82 * len(gelesen) / gesamt))
        return {"phase": phase, "prozent": prozent, "gelesen": len(gelesen), "gesamt": gesamt,
                "schritt": schritt[:140], "sekunden": round(time.time() - float(daten.get("beginn") or time.time()))}

    @classmethod
    def ueberblick(cls, kennung):
        daten = cls.lesen(kennung)
        bild = daten.get("bild")
        if not bild:
            return ""
        teile = "\n".join(f"- {teil['name']}: {teil['was']}" for teil in bild.get("teile", []))
        offen = "\n".join(f"- {punkt}" for punkt in bild.get("offen", []))
        sha = ((daten.get("fakten") or {}).get("git") or {}).get("sha", "")
        return (f"\n\nÜberblick über das Projekt (Momentaufnahme, Code-Stand {sha}): {bild.get('kurz', '')}\n"
                f"Bausteine:\n{teile or '- keine Angabe'}\nStand: {bild.get('stand', '')}\nOffen:\n{offen or '- nichts'}\n"
                "Nutze diesen Überblick, statt das ganze Projekt zu erkunden. Lies nur, was du für die Aufgabe brauchst.")


class Chronist(Domain):
    name = "chronist"
    commands = ("chronik.einrichten",)
    EINTRAG = (
        "Schreibe für den CHANGELOG eines Softwareprojekts die Punkte zu einer neuen Version.\nTitel: {titel}\n\n"
        "Geänderte Dateien:\n{dateien}\n\nBericht der KI:\n{bericht}\n\nAntworte nur mit 1 bis 4 Zeilen, jede "
        "beginnt mit \"- \". Jede Zeile ist ein kurzer, klarer Satz auf Deutsch für Nutzer des Projekts: was neu "
        "ist, was repariert wurde, was sich ändert. Nichts über den Tower, die KI oder Tests der Prüfstrecke."
    )
    ANFANG = (
        "Schreibe den CHANGELOG.md eines Softwareprojekts aus seiner Git-Geschichte. Commits, neueste zuerst, je "
        "Zeile Datum und Betreff:\n{log}\n\nJede Version erkennst du an \"Name x.y.z:\" im Betreff. Schreibe je "
        "Version einen Abschnitt \"## x.y.z (JJJJ-MM-TT)\" mit 1 bis 4 Zeilen, die mit \"- \" beginnen, neueste "
        "Version oben. Commits ohne Version gehören zur nächsthöheren Version darüber; gibt es keine, kommen sie "
        "unter \"## Unveröffentlicht\" ganz oben. Erste Zeile genau \"# Changelog\". Kurze, klare Sätze auf "
        "Deutsch für Nutzer des Projekts. Antworte nur mit dem Markdown."
    )

    def __init__(self, ki):
        self.ki = ki

    def fragen(self, projekt, auftrag):
        schluessel = self.ki.schluessel(projekt.kennung)
        kasse = KiKasse(projekt.kennung)
        if not schluessel or kasse.sperre():
            return ""
        antwort, kosten = self.ki.fragen(Modelltafel.fuer("chronik"), "1", auftrag, Ort.HEIM, schluessel, None,
                                         RegelHelfer.OHNE_WERKZEUGE)
        kasse.buchen(kosten, modell=Modelltafel.fuer("chronik"), aufgabe="Chronist.fragen")
        return antwort

    def punkte(self, projekt, titel, unterschied, bericht):
        dateien = "\n".join(re.findall(r"^diff --git a/(\S+)", unterschied, re.M)[:60]) or "keine"
        antwort = self.fragen(projekt, self.EINTRAG.format(titel=titel, dateien=dateien, bericht=bericht[-4000:]))
        return [zeile.strip()[2:].strip()[:220] for zeile in antwort.splitlines()
                if zeile.strip().startswith("- ")][:4]

    def anfang(self, projekt):
        log = Git(projekt.ordner)("log", "-300", "--format=%cs %s")
        antwort = self.fragen(projekt, self.ANFANG.format(log=log[:30000])).strip()
        if not antwort.startswith("# Changelog"):
            return ""
        return antwort + "\n"


class Roadmap(Domain):
    name = "roadmap"
    commands = ("roadmap.pflegen",)
    AUFTRAG = (
        "Du führst die Roadmap eines Softwareprojekts für einen Menschen ohne Programmierkenntnisse. Du hast keine "
        "Werkzeuge, alles Nötige steht hier.\n\nMomentaufnahme:\n{bild}\n\nZahlen: {zahlen}\n\nVersionen:\n{chronik}"
        "\n\nAufträge bisher:\n{auftraege}\n\nRegeln (CLAUDE.md, gekürzt):\n{regeln}\n\nBisherige Roadmap:\n{alt}\n\n"
        "Behalte, was noch stimmt, und passe an, was sich geändert hat. Antworte auf Deutsch in einfachen, kurzen "
        "Sätzen, am Ende genau mit diesem Block:\n"
        "<roadmap>{{\"einschaetzung\": \"zwei bis drei Sätze: wo das Projekt steht und wie gut es ist\", \"reife\": "
        "Zahl von 0 bis 100, \"staerken\": [\"bis 4 Punkte\"], \"schwaechen\": [\"bis 4 Punkte\"], \"gabelungen\": "
        "[{{\"titel\": \"Richtung in 2 bis 5 Wörtern\", \"weg\": \"ein Satz: wohin es geht\", \"dafuer\": \"ein "
        "Satz\", \"dagegen\": \"ein Satz\", \"auftrag\": \"erster konkreter Auftrag in ein bis zwei Sätzen\"}}], "
        "\"naechste\": [\"bis 5 nächste Schritte in sinnvoller Reihenfolge\"]}}</roadmap>\nZwei bis drei Gabelungen, "
        "echte Alternativen, die zu den Regeln passen. Prüfläufe und Veröffentlichung macht der Tower. Nichts "
        "erfinden."
    )

    def __init__(self, ki, tagebuch):
        self.ki, self.tagebuch = ki, tagebuch

    @staticmethod
    def datei(kennung):
        Ort.ROADMAP.mkdir(mode=0o755, exist_ok=True)
        return Ort.ROADMAP / f"{kennung}.json"

    @classmethod
    def lesen(cls, kennung):
        try:
            return json.loads((Ort.ROADMAP / f"{kennung}.json").read_text())
        except (OSError, ValueError):
            return {}

    def merken(self, kennung, daten):
        for ziel, inhalt in ((self.datei(kennung), json.dumps(daten, ensure_ascii=False)),
                             (Ort.ROADMAP / f"{kennung}.md", self.markdown(daten))):
            zwischen = ziel.with_suffix(".tmp")
            zwischen.write_text(inhalt)
            zwischen.chmod(0o644)
            os.replace(zwischen, ziel)

    @staticmethod
    def markdown(daten):
        plan = daten.get("plan")
        if not plan:
            return "# Roadmap\n\nNoch keine Einschätzung.\n"
        teile = [f"# Roadmap\n\n## Einschätzung\n\n{plan['einschaetzung']}\n\nReife: {plan['reife']} von 100\n",
                 "## Stärken\n\n" + "".join(f"- {punkt}\n" for punkt in plan["staerken"]),
                 "## Schwächen\n\n" + "".join(f"- {punkt}\n" for punkt in plan["schwaechen"]),
                 "## Gabelungen\n\n" + "\n".join(
                     f"### {weg['titel']}\n\n{weg['weg']}\n\n- Dafür: {weg['dafuer']}\n- Dagegen: {weg['dagegen']}\n"
                     f"- Erster Auftrag: {weg['auftrag']}\n" for weg in plan["gabelungen"]),
                 "## Nächste Schritte\n\n" + "".join(f"{nummer}. {punkt}\n"
                                                    for nummer, punkt in enumerate(plan["naechste"], 1))]
        return "\n".join(teile)

    @staticmethod
    def saeubern(antwort):
        treffer = re.search(r"<roadmap>(.*?)</roadmap>", antwort, re.S)
        try:
            plan = json.loads(treffer.group(1)) if treffer else None
        except ValueError:
            return None
        if not isinstance(plan, dict) or not str(plan.get("einschaetzung", "")).strip():
            return None
        try:
            reife = max(0, min(100, int(plan.get("reife") or 0)))
        except (TypeError, ValueError):
            reife = 0
        return {"einschaetzung": str(plan["einschaetzung"])[:600], "reife": reife,
                "staerken": Momentaufnahme.liste(plan.get("staerken"), 4),
                "schwaechen": Momentaufnahme.liste(plan.get("schwaechen"), 4),
                "gabelungen": [{schluessel: str(weg.get(schluessel, ""))[:300]
                                for schluessel in ("titel", "weg", "dafuer", "dagegen", "auftrag")}
                               for weg in (plan.get("gabelungen") if isinstance(plan.get("gabelungen"), list) else [])
                               if isinstance(weg, dict) and weg.get("titel")][:3],
                "naechste": Momentaufnahme.liste(plan.get("naechste"), 5)}

    def pflegen(self, projekt, erzwingen=False):
        kennung = projekt.kennung
        moment = Momentaufnahme.lesen(kennung)
        if not moment.get("bild"):
            return
        erledigt = [auftrag for auftrag in Zustand().projekt(kennung).get("erledigt", [])
                    if auftrag.get("status") != "verworfen"]
        basis = hashlib.sha256(",".join(str(a.get("id")) for a in erledigt).encode()).hexdigest()[:16]
        alt = self.lesen(kennung)
        if not erzwingen and alt.get("basis") == basis and (alt.get("plan") or alt.get("status") == "gescheitert"):
            return
        schluessel = self.ki.schluessel(kennung)
        kasse = KiKasse(kennung)
        sperre = kasse.sperre() if schluessel else "auf dem Tower fehlt der API-Schlüssel"
        ruhe = {schluessel_: wert for schluessel_, wert in alt.items() if schluessel_ not in ("status", "grund")}
        if sperre:
            self.merken(kennung, dict(ruhe, status="wartet", grund=sperre))
            return
        self.merken(kennung, dict(ruhe, status="läuft", beginn=time.time()))
        fakten = moment.get("fakten") or {}
        chronik = "\n".join(f"- {eintrag['version']} ({eintrag['datum']}): {'; '.join(eintrag['punkte'])}"
                            for eintrag in (fakten.get("chronik") or {}).get("eintraege", [])[:8]) or "keine"
        auftraege = "\n".join(f"- {a.get('text', '')[:300]} ({a.get('status', '')})" for a in erledigt[:8]) or "keine"
        auftrag = self.AUFTRAG.format(
            bild=json.dumps(moment["bild"], ensure_ascii=False), zahlen=json.dumps(fakten.get("code", {}), ensure_ascii=False),
            chronik=chronik, auftraege=auftraege, regeln=projekt.regeln_lesen()[:15000] or "keine",
            alt=json.dumps(alt.get("plan"), ensure_ascii=False) if alt.get("plan") else "noch keine")
        try:
            antwort, kosten = self.ki.fragen(Modelltafel.fuer("roadmap"), "1", auftrag, Ort.HEIM, schluessel, None,
                                             RegelHelfer.OHNE_WERKZEUGE)
        except (RuntimeError, OSError, subprocess.SubprocessError) as fehler:
            self.merken(kennung, dict(ruhe, status="gescheitert", grund=str(fehler)[:300], basis=basis))
            return
        kasse.buchen(kosten, modell=Modelltafel.fuer("roadmap"), aufgabe="Roadmap.pflegen")
        plan = self.saeubern(antwort)
        if not plan:
            self.merken(kennung, dict(ruhe, status="gescheitert", grund="Die KI hat keine Roadmap geliefert.",
                                      basis=basis))
            return
        self.merken(kennung, dict(ruhe, status="fertig", plan=plan, basis=basis, zeit=time.time(),
                                  kosten=round(kosten, 3)))
        self.tagebuch.schreiben("roadmap", f"Roadmap neu eingeschätzt ({kosten:.2f} $)", kennung)

    @classmethod
    def kurz(cls, kennung):
        plan = cls.lesen(kennung).get("plan")
        if not plan:
            return ""
        wege = "; ".join(weg["titel"] for weg in plan["gabelungen"])
        schritte = "\n".join(f"- {punkt}" for punkt in plan["naechste"])
        return (f"\n\nRoadmap: {plan['einschaetzung']}\nMögliche Richtungen: {wege or 'keine'}\n"
                f"Nächste Schritte:\n{schritte or '- keine'}")


class Einschaetzung(Domain):
    name = "einschaetzung"
    commands = ("auftrag.einschaetzen",)
    AUFTRAG = (
        "Der Nutzer möchte dieses Projekt weiterentwickeln. Sein Auftrag:\n\n{auftrag}\n\n"
        "Schätze den Auftrag ein, bevor teuer gebaut wird. Ändere nichts. Nutze den Überblick unten und öffne "
        "höchstens wenige Dateien, um zu prüfen, ob es das schon gibt.\n\nRegeln des Projekts (CLAUDE.md):\n"
        "{regeln}{ueberblick}\n\nEin Regelverstoß liegt nur vor, wenn der Auftrag ohne Änderung einer Regel nicht "
        "umsetzbar ist. Antworte auf Deutsch in sehr einfachen, kurzen Sätzen, am Ende genau mit diesem Block:\n"
        "<einschaetzung>{{\"titel\": \"kurzer Titel, höchstens 6 Wörter\", \"vorhanden\": \"nein\" oder "
        "\"teilweise\" oder \"ja\", \"wo\": \"wo es schon steckt, sonst leer\", \"nutzen\": \"ein bis zwei Sätze: "
        "was es bringt\", \"aufwand\": \"klein\" oder \"mittel\" oder \"groß\", \"risiko\": \"ein Satz\", "
        "\"empfehlung\": \"bauen\" oder \"anpassen\" oder \"lassen\", \"grund\": \"ein Satz zur Empfehlung\", "
        "\"besser\": \"bessere Fassung des Auftrags, wenn anpassen, sonst leer\", \"konflikte\": [{{\"regel\": "
        "\"die Regel wörtlich wie in der CLAUDE.md\", \"warum\": \"ein Satz\", \"neu\": \"neue Fassung der Regel, "
        "leer heißt streichen\"}}]}}</einschaetzung>"
    )
    WAHL = {"vorhanden": ("nein", "teilweise", "ja"), "aufwand": ("klein", "mittel", "groß"),
            "empfehlung": ("bauen", "anpassen", "lassen")}

    def __init__(self, ki):
        self.ki = ki

    @staticmethod
    def gleich(text):
        return " ".join(re.sub(r"[*`_]", "", str(text)).lower().split())

    def pruefen(self, projekt, text):
        schluessel = self.ki.schluessel(projekt.kennung)
        kasse = KiKasse(projekt.kennung)
        sperre = kasse.sperre() if schluessel else "auf dem Tower fehlt der API-Schlüssel"
        if sperre:
            return {"status": "wartet", "grund": sperre}
        regeln = projekt.regeln_lesen()
        auftrag = self.AUFTRAG.format(auftrag=text, regeln=regeln[:30000] or "(keine)",
                                      ueberblick=Momentaufnahme.ueberblick(projekt.kennung) + Roadmap.kurz(projekt.kennung))
        antwort, kosten = self.ki.fragen(Modelltafel.fuer("einschaetzung"), "10", auftrag, projekt.ordner, schluessel,
                                         KiHilfe.LESEN, Momentaufnahme.VERBOTEN)
        kasse.buchen(kosten, modell=Modelltafel.fuer("einschaetzung"), aufgabe="Einschaetzung.pruefen")
        treffer = re.search(r"<einschaetzung>(.*?)</einschaetzung>", antwort, re.S)
        try:
            daten = json.loads(treffer.group(1)) if treffer else None
        except ValueError:
            daten = None
        if not isinstance(daten, dict):
            return {"status": "gescheitert", "grund": "Die KI hat keine Einschätzung geliefert.", "kosten": round(kosten, 3)}
        ergebnis = {schluessel_: (str(daten.get(schluessel_)) if str(daten.get(schluessel_)) in werte else werte[0])
                    for schluessel_, werte in self.WAHL.items()}
        ergebnis.update({feld: str(daten.get(feld) or "")[:grenze] for feld, grenze in
                         (("titel", 80), ("wo", 300), ("nutzen", 400), ("risiko", 300), ("grund", 300), ("besser", 2000))})
        zeilen = [self.gleich(zeile) for zeile in regeln.splitlines()]
        ergebnis["konflikte"] = [{"regel": str(eintrag.get("regel"))[:500], "warum": str(eintrag.get("warum", ""))[:300],
                                  "neu": str(eintrag.get("neu") or "")[:500]}
                                 for eintrag in (daten.get("konflikte") if isinstance(daten.get("konflikte"), list) else [])
                                 if isinstance(eintrag, dict) and self.gleich(eintrag.get("regel"))
                                 and any(self.gleich(eintrag.get("regel")) in zeile for zeile in zeilen)][:4]
        return dict(ergebnis, status="fertig", kosten=round(kosten, 3))


class Meldung(Domain):
    name = "meldung"
    MODELL = Modelltafel.fuer("meldung")
    OHNE_WERKZEUGE = "Bash,Edit,Write,MultiEdit,NotebookEdit,WebFetch,WebSearch,Task,Read,Glob,Grep,TodoWrite"
    AUFTRAG = (
        "Du bist die KI der Prüfstrecke auf dem Tower des Nutzers. Gerade ist etwas fertig geworden. Schreib ihm "
        "dazu eine kurze Nachricht in den Chat: was passiert ist, was das bedeutet, und was als Nächstes passiert "
        "oder was er tun kann. Deutsch, sehr einfache kurze Sätze, wie für ein Kind erklärt, höchstens 6 Sätze, "
        "keine Überschrift, nichts über dich selbst. Nutze nur die Fakten unten.\n\nProjekt: {titel}\n"
        "Ereignis: {ereignis}\n\nBericht der Prüfung:\n{bericht}\n\nKI-Bericht:\n{ki}\n\nFreigabe-Stand:\n{stand}\n\n"
        "{anweisungen}"
    )

    def __init__(self, ki, tagebuch):
        self.ki, self.tagebuch = ki, tagebuch

    def melden(self, projekt, ereignis, bericht="", ki_name=None):
        try:
            self.schreiben(projekt, ereignis, bericht, ki_name)
        except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as fehler:
            self.log(f"Meldung gescheitert: {fehler!r}")

    def schreiben(self, projekt, ereignis, bericht, ki_name):
        schluessel = self.ki.schluessel(projekt.kennung)
        kasse = KiKasse(projekt.kennung)
        if not schluessel or kasse.sperre():
            return
        ki_text = "keiner"
        if ki_name:
            try:
                text = Ort.lesen(Ort.BERICHTE / ki_name / "bericht.md", Ort.BERICHTE)
                ki_text = text[text.find("## KI"):][-5000:] if "## KI" in text else text[-5000:]
            except OSError:
                pass
        auftrag = self.AUFTRAG.format(titel=projekt.titel, ereignis=ereignis, bericht=bericht[-3000:] or "keiner",
                                      ki=ki_text, stand=json.dumps(Stand().projekt(projekt.kennung),
                                                                   ensure_ascii=False)[:1500] or "keiner",
                                      anweisungen=Anweisungen().als_text())
        antwort, kosten = self.ki.fragen(self.MODELL, "1", auftrag, Ort.STRECKE, schluessel, None, self.OHNE_WERKZEUGE)
        kasse.buchen(kosten, modell=self.MODELL, aufgabe="Meldung.schreiben")
        if antwort.strip():
            self.tagebuch.schreiben("antwort", antwort.strip(), projekt.kennung)


class Lauf(Domain):
    name = "lauf"
    ZEIT = 6 * 3600
    TAKT = 110 * 60

    def __init__(self, zustand, melder, ki, uhr, tagebuch):
        self.zustand, self.melder, self.ki, self.uhr, self.tagebuch = zustand, melder, ki, uhr, tagebuch
        self.meldung = Meldung(ki, tagebuch)

    def gesperrt(self, arbeit):
        with Ort.SPERRE.open("w") as sperre:
            try:
                fcntl.flock(sperre, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                self.log("ein Lauf ist schon aktiv, er übernimmt auch die Nacharbeit")
                return 0
            return arbeit()

    def alle(self):
        return self.gesperrt(self.pruefen)

    def nacharbeiten(self):
        return self.gesperrt(self.nacharbeit)

    def entfernen(self, brief):
        kennung = str(brief.get("projekt", ""))
        raeumer = Raeumer()
        fehlt = raeumer.broken(kennung)
        if fehlt:
            self.log(f"Entfernen von {kennung} abgelehnt: {', '.join(fehlt)}")
            return
        zahl = (raeumer.ordner(Ort.PROJEKTE, kennung) + raeumer.laeufe(Ort.KI, kennung)
                + raeumer.laeufe(Ort.BERICHTE, kennung) + raeumer.dateien(Ort.REGELN, kennung, ("json", "md", "tmp")))
        self.zustand.streichen(kennung)
        KiKasse(kennung).streichen()
        self.tagebuch.schreiben("projekt", f"vom Tower entfernt: Prüfordner, KI-Kopien, Berichte, Regeln ({zahl} Teile)",
                                kennung)
        self.melder.senden("Tower: Projekt entfernt", f"{kennung} ist vom Tower geräumt ({zahl} Teile)", "default",
                           "wastebasket")

    def wuensche(self, nur_schnell=False):
        erzwingen, pruefen, briefe = set(), False, 0
        for pfad, brief in Briefkasten(Ort.WUENSCHE).briefe():
            arten = {"bauen": self.annehmen, "abbrechen": self.abbrechen, "ergebnis": self.melden,
                     "regeln": self.regeln, "regeln-uebernehmen": self.regeln_uebernehmen,
                     "regeln-verwerfen": self.regeln_verwerfen, "regeln-speichern": self.regeln_speichern,
                     "regeln-auslagern": self.regeln_auslagern, "moment": self.moment,
                     "auftrag-bauen": self.auftrag_freigeben, "auftrag-verwerfen": self.auftrag_verwerfen,
                     "roadmap": self.roadmap, "chronik": self.chronik_einrichten, "entfernen": self.entfernen}
            if nur_schnell and brief and brief.get("art") not in arten:
                continue
            pfad.unlink(missing_ok=True)
            briefe += 1
            if brief and brief.get("art") in arten:
                try:
                    arten[brief["art"]](brief)
                except Exception as fehler:
                    self.log(f"Brief {brief.get('art')} gescheitert: {fehler!r}")
                    self.tagebuch.schreiben("fehler", f"Brief {brief.get('art')} gescheitert: {fehler}",
                                            str(brief.get("projekt", "")))
                continue
            pruefen = True
            if brief and brief.get("art") == "reparieren":
                erzwingen.add(brief.get("projekt"))
            if brief:
                self.tagebuch.schreiben("lauf", f"Prüfung startet auf deinen Wunsch ({brief.get('art')})",
                                        str(brief.get("projekt", "")))
        return erzwingen, pruefen or briefe == 0

    HEILEN = 60 * 60

    def eingeschaetzt_heilen(self, kennung, laufend):
        if laufend.get("status") == "prüft":
            if time.time() - float(laufend.get("zeit") or 0) < self.HEILEN:
                return
            laufend.update(status="eingeschätzt", einschaetzung={"status": "gescheitert",
                                                                  "grund": "Die Einschätzung wurde unterbrochen."})
            self.sichern(kennung, laufend)
        self.tagebuch.schreiben("auftrag", "Einschätzung hing, der Auftrag wird ohne sie gebaut", kennung)
        self.auftrag_freigeben({"projekt": kennung, "regeln": True})

    def heilen(self):
        offen = {str((brief or {}).get("projekt")) for _, brief in Briefkasten(Ort.VORSCHLAEGE).briefe()}
        for projekt in Projekt.alle():
            _, laufend = self.auftrag(projekt.kennung)
            if laufend and laufend.get("status") in ("prüft", "eingeschätzt"):
                self.eingeschaetzt_heilen(projekt.kennung, laufend)
                continue
            if not laufend or laufend.get("status") != "veröffentlicht gerade" or projekt.kennung in offen:
                continue
            teil = laufend["teile"][laufend["aktuell"]]
            gesendet = float(teil.get("gesendet") or laufend.get("zeit") or 0)
            stand = Stand().projekt(projekt.kennung)
            eigen = stand.get("auftrag") == laufend.get("id")
            if time.time() - gesendet < self.HEILEN or (eigen and Stand().offen(projekt.kennung)):
                continue
            if eigen and float(stand.get("zeit") or 0) > gesendet:
                self.tagebuch.schreiben("auftrag", "Rückmeldung der Freigabe fehlte, aus ihrem Stand nachgeholt",
                                        projekt.kennung)
                self.melden({"projekt": projekt.kennung, "auftrag": laufend["id"],
                             "ok": stand.get("status") == "veröffentlicht", "version": stand.get("version", ""),
                             "grund": stand.get("meldung", "")})
            elif teil.get("bericht"):
                teil["gesendet"] = time.time()
                self.sichern(projekt.kennung, laufend)
                Briefkasten(Ort.VORSCHLAEGE).einwerfen({"art": "neu", "projekt": projekt.kennung,
                                                        "bericht": teil["bericht"], "titel": teil.get("titel", ""),
                                                        "auftrag": laufend["id"]})
                self.tagebuch.schreiben("auftrag", "Veröffentlichen hing, Vorschlag neu an die Freigabe geschickt",
                                        projekt.kennung)
            else:
                teil["status"] = "wartet"
                laufend["status"] = "baut"
                self.sichern(projekt.kennung, laufend)
                self.tagebuch.schreiben("auftrag", "Veröffentlichen hing ohne Bericht, der Teil wird neu gebaut",
                                        projekt.kennung)

    VON_SELBST = ("morgen geht es weiter", "Montag geht es weiter")

    def stillstand(self, projekt, vorher, grund):
        if grund == vorher or any(teil in grund for teil in self.VON_SELBST):
            return
        self.melder.senden(f"Werft steht: {projekt.titel}", f"{grund} Die Werft macht von selbst weiter, sobald das "
                                                             f"behoben ist.", "high", "rotating_light")

    def unterbrochen(self):
        if not self.aktiv:
            return
        _, laufend = self.auftrag(self.aktiv)
        if not laufend or laufend.get("status") != "baut":
            return
        teil = laufend["teile"][laufend["aktuell"]]
        if teil.get("status") == "in Arbeit":
            teil["status"] = "wartet"
        laufend.update(status="pausiert", grund="Der Server hat die Werft beendet (Neustart oder Update). "
                                                "Nach dem Start geht es von selbst weiter.")
        self.sichern(self.aktiv, laufend)
        self.tagebuch.schreiben("auftrag", f"pausiert: {laufend['grund']}", self.aktiv)

    def pruefen(self):
        self.heilen()
        erzwingen, voll = self.wuensche()
        for projekt in Projekt.alle():
            fehlt = projekt.broken(projekt.kennung)
            if fehlt:
                self.log(f"{projekt.kennung} übersprungen: {', '.join(fehlt)}")
                continue
            if voll or time.time() - float(self.zustand.projekt(projekt.kennung).get("beginn") or 0) > self.TAKT:
                self.einer(projekt, projekt.kennung in erzwingen)
            self.bauen(projekt)
            self.wuensche(nur_schnell=True)
        return self.nacharbeit()

    @staticmethod
    def regeldatei(kennung):
        Ort.REGELN.mkdir(mode=0o755, exist_ok=True)
        return Ort.REGELN / f"{kennung}.json"

    def regeln_merken(self, kennung, daten):
        ziel = self.regeldatei(kennung)
        zwischen = ziel.with_suffix(".tmp")
        zwischen.write_text(json.dumps(dict(daten, zeit=time.time()), ensure_ascii=False, indent=1))
        zwischen.chmod(0o644)
        os.replace(zwischen, ziel)

    def regeln(self, brief):
        kennung, hinweis = str(brief.get("projekt", "")), str(brief.get("hinweis", "")).strip()[:2000]
        if not Projekt.bekannt(kennung):
            return
        projekt = Projekt(kennung)
        self.regeln_merken(kennung, {"status": "läuft", "hinweis": hinweis})
        self.tagebuch.schreiben("regeln", "Die KI sortiert die CLAUDE.md ins Tower-System", kennung)
        try:
            ergebnis = self.ki.regeln(projekt, hinweis)
        except (RuntimeError, OSError, subprocess.SubprocessError) as fehler:
            ergebnis = {"status": "gescheitert", "grund": str(fehler)[:300]}
        if ergebnis is None:
            ergebnis = {"status": "gescheitert", "grund": "kein API-Schlüssel"}
        self.regeln_merken(kennung, dict(ergebnis, hinweis=hinweis))
        text = ("Vorschlag für eine bessere CLAUDE.md liegt bereit" if ergebnis["status"] == "vorschlag"
                else f"CLAUDE.md nicht überarbeitet: {ergebnis.get('grund', '')}")
        self.tagebuch.schreiben("regeln", text, kennung)
        self.melder.senden(f"Tower: Regeln {projekt.titel}", text, "default", "memo")

    def regeln_schreiben(self, kennung, text, meldung):
        text = text.strip()
        if len(text) < 20 or len(text) > KiHilfe.GROESSE:
            self.tagebuch.schreiben("regeln", "CLAUDE.md nicht gespeichert: Text zu kurz oder zu lang", kennung)
            return
        projekt = Projekt(kennung)
        self.regeldatei(kennung)
        alt = projekt.regeln_lesen()
        if alt:
            (Ort.REGELN / f"{kennung}-{time.strftime('%Y%m%d-%H%M%S')}.md").write_text(alt)
        zwischen = projekt.regelwerk.with_suffix(".tmp")
        zwischen.write_text(text + "\n")
        zwischen.chmod(0o644)
        os.replace(zwischen, projekt.regelwerk)
        projekt.regeln_einspielen()
        self.tagebuch.schreiben("regeln", meldung, kennung)

    def momentaufnahme(self, projekt, voll=False, roadmap=True):
        try:
            Momentaufnahme(self.ki, self.tagebuch).aufnehmen(projekt, voll)
        except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as fehler:
            self.log(f"Momentaufnahme {projekt.kennung} gescheitert: {fehler!r}")
        if roadmap:
            self.roadmap_pflegen(projekt)

    def roadmap_pflegen(self, projekt, erzwingen=False):
        try:
            Roadmap(self.ki, self.tagebuch).pflegen(projekt, erzwingen)
        except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as fehler:
            self.log(f"Roadmap {projekt.kennung} gescheitert: {fehler!r}")

    def roadmap(self, brief):
        kennung = str(brief.get("projekt", ""))
        if Projekt.bekannt(kennung):
            self.roadmap_pflegen(Projekt(kennung), erzwingen=True)

    def chronik_einrichten(self, brief):
        kennung = str(brief.get("projekt", ""))
        if not Projekt.bekannt(kennung) or not Projekt(kennung).repo:
            return
        projekt = Projekt(kennung)
        try:
            projekt.holen()
            git = Git(projekt.ordner)
            if git("ls-files", "CHANGELOG.md"):
                self.tagebuch.schreiben("chronik", "der CHANGELOG liegt schon auf GitHub", kennung)
                return
            sperrliste = projekt.ordner / ".gitignore"
            if sperrliste.is_file():
                zeilen = sperrliste.read_text().splitlines()
                rest = [zeile for zeile in zeilen if zeile.strip() not in ("CHANGELOG.md", "/CHANGELOG.md")]
                if rest != zeilen:
                    sperrliste.write_text("\n".join(rest) + "\n")
                    git("add", ".gitignore")
            text = Chronist(self.ki).anfang(projekt)
            if not text:
                self.tagebuch.schreiben("chronik", "CHANGELOG nicht angelegt: die KI hat keinen geliefert", kennung)
                git("reset", "--quiet", "--hard", "HEAD")
                return
            (projekt.ordner / "CHANGELOG.md").write_text(text)
            git("add", "CHANGELOG.md")
            aenderung = git.flicken("--cached")
            git("reset", "--quiet", "--hard", "HEAD")
            (projekt.ordner / "CHANGELOG.md").unlink(missing_ok=True)
            projekt.regeln_einspielen()
        except (RuntimeError, OSError, subprocess.SubprocessError) as fehler:
            self.tagebuch.schreiben("chronik", f"CHANGELOG nicht angelegt: {str(fehler)[:300]}", kennung)
            return
        name = f"{kennung}-{time.strftime('%Y%m%d-%H%M%S')}-chronik"
        ordner = Ort.BERICHTE / name
        ordner.mkdir(mode=0o755, parents=True)
        (ordner / "reparatur.patch").write_text(aenderung)
        (ordner / "bericht.md").write_text("# CHANGELOG.md auf GitHub\n\nDer Tower legt den CHANGELOG aus der "
                                           "Git-Geschichte an. Ab jetzt bekommt jede Version dort ihren Eintrag.\n")
        for datei in ordner.iterdir():
            datei.chmod(0o644)
        Briefkasten(Ort.VORSCHLAEGE).einwerfen({"art": "neu", "projekt": kennung, "bericht": name,
                                                "titel": "CHANGELOG.md mit allen bisherigen Versionen"})
        self.tagebuch.schreiben("chronik", "CHANGELOG wird auf GitHub angelegt", kennung)

    def moment(self, brief):
        kennung = str(brief.get("projekt", ""))
        if not Projekt.bekannt(kennung):
            return
        projekt = Projekt(kennung)
        aufnahme = Momentaufnahme(self.ki, self.tagebuch)
        aufnahme.vormerken(kennung, "holen", "voll")
        try:
            projekt.holen()
        except RuntimeError as fehler:
            if not projekt.ordner.is_dir():
                aufnahme.merken(kennung, dict(aufnahme.lesen(kennung), status="gescheitert",
                                              grund=f"GitHub ließ sich nicht holen: {str(fehler)[:200]}"))
                return
            self.tagebuch.schreiben("moment", f"neuer Stand ließ sich nicht holen: {str(fehler)[:200]}", kennung)
        aufnahme.vormerken(kennung, "zählen", "voll")
        self.momentaufnahme(projekt, voll=True)

    def regeln_auslagern(self, brief):
        kennung = str(brief.get("projekt", ""))
        if not Projekt.bekannt(kennung) or not Projekt(kennung).repo:
            return
        projekt = Projekt(kennung)
        self.regeldatei(kennung)
        try:
            projekt.holen()
            if not projekt.regelwerk.is_file() and projekt.regeln_im_repo():
                projekt.regelwerk.write_text(projekt.regeln_im_repo())
                projekt.regelwerk.chmod(0o644)
            git = Git(projekt.ordner)
            dateien = [pfad for pfad in git("ls-files").splitlines() if Path(pfad).name.lower() == "claude.md"]
            sperrliste = projekt.ordner / ".gitignore"
            inhalt = sperrliste.read_text() if sperrliste.is_file() else ""
            eingetragen = any(zeile.strip() in ("CLAUDE.md", "/CLAUDE.md", "**/CLAUDE.md") for zeile in inhalt.splitlines())
            if not dateien and eingetragen:
                self.tagebuch.schreiben("regeln", "die CLAUDE.md liegt schon nur auf dem Tower", kennung)
                return
            if not eingetragen:
                sperrliste.write_text(inhalt + ("\n" if inhalt and not inhalt.endswith("\n") else "") + "CLAUDE.md\n")
                git("add", ".gitignore")
            if dateien:
                git("rm", "--cached", "--quiet", "--", *dateien)
            aenderung = git.flicken("--cached")
            git("reset", "--quiet", "--hard", "HEAD")
            projekt.regeln_einspielen()
        except (RuntimeError, OSError, subprocess.SubprocessError) as fehler:
            self.tagebuch.schreiben("regeln", f"CLAUDE.md nicht ausgelagert: {str(fehler)[:300]}", kennung)
            return
        name = f"{kennung}-{time.strftime('%Y%m%d-%H%M%S')}-regeln"
        ordner = Ort.BERICHTE / name
        ordner.mkdir(mode=0o755, parents=True)
        (ordner / "reparatur.patch").write_text(aenderung)
        (ordner / "bericht.md").write_text(
            "# CLAUDE.md nur noch auf dem Tower\n\nDie CLAUDE.md steht jetzt in der .gitignore und ist nicht mehr im "
            "Repository und nicht mehr in den Paketen. Der Tower bewahrt sie auf und legt sie nach jedem Holen "
            f"wieder ins Projekt.\n\nEntfernt: {', '.join(dateien) or 'nichts'}\n")
        for datei in ordner.iterdir():
            datei.chmod(0o644)
        Briefkasten(Ort.VORSCHLAEGE).einwerfen({"art": "neu", "projekt": kennung, "bericht": name,
                                                "titel": "CLAUDE.md nur noch auf dem Tower"})
        self.tagebuch.schreiben("regeln", "CLAUDE.md wird aus GitHub genommen, sie liegt künftig nur auf dem Tower",
                                kennung)

    def regeln_uebernehmen(self, brief):
        kennung = str(brief.get("projekt", ""))
        if not Projekt.bekannt(kennung):
            return
        datei = self.regeldatei(kennung)
        try:
            vorschlag = json.loads(datei.read_text())
        except (OSError, ValueError):
            return
        if vorschlag.get("status") != "vorschlag" or not vorschlag.get("text"):
            return
        regelwerk = Projekt(kennung).regelwerk
        if regelwerk.is_file() and regelwerk.stat().st_mtime > datei.stat().st_mtime:
            datei.unlink(missing_ok=True)
            self.tagebuch.schreiben("regeln", "Vorschlag war älter als die CLAUDE.md und wurde nicht übernommen, "
                                              "die KI schreibt einen neuen", kennung)
            self.regeln({"projekt": kennung, "hinweis": vorschlag.get("hinweis", "")})
            return
        eigen = str(brief.get("text") or "")
        self.regeln_schreiben(kennung, eigen or vorschlag["text"],
                              "angepasster Vorschlag übernommen, die alte CLAUDE.md liegt als Sicherung bereit" if eigen
                              else "neue CLAUDE.md übernommen, die alte liegt als Sicherung bereit")
        datei.unlink(missing_ok=True)

    def regeln_speichern(self, brief):
        kennung = str(brief.get("projekt", ""))
        if Projekt.bekannt(kennung):
            self.regeln_schreiben(kennung, str(brief.get("text") or ""),
                                  "CLAUDE.md von dir bearbeitet, die alte liegt als Sicherung bereit")

    def regeln_verwerfen(self, brief):
        kennung = str(brief.get("projekt", ""))
        if Projekt.bekannt(kennung):
            self.regeldatei(kennung).unlink(missing_ok=True)
            self.tagebuch.schreiben("regeln", "Vorschlag für die CLAUDE.md verworfen", kennung)

    ALARM_VERSUCHE = 10
    ERLEDIGT = 10
    WARTESCHLANGE = 20
    aktiv = None
    KURZ = 60
    AKTIV = ("neu", "baut", "veröffentlicht gerade", "pausiert")
    FREIGABE_FEHLER = 3
    FREIGABE_PAUSE = 2 * 60 * 60
    BELEGT = AKTIV + ("prüft", "eingeschätzt")

    def auftrag(self, kennung):
        eintrag = self.zustand.projekt(kennung)
        return eintrag, eintrag.get("auftrag")

    def sichern(self, kennung, auftrag):
        eintrag = self.zustand.projekt(kennung)
        eintrag["auftrag"] = auftrag
        self.zustand.setzen(kennung, eintrag)

    @staticmethod
    def ziel(roh):
        if not isinstance(roh, dict):
            return None
        name, titel = str(roh.get("name") or "").strip()[:120], str(roh.get("titel") or "").strip()[:120]
        abschnitt, von = roh.get("abschnitt"), roh.get("von")
        if not name or not all(isinstance(zahl, int) and not isinstance(zahl, bool) for zahl in (abschnitt, von)):
            return None
        if not 1 <= abschnitt <= von <= 50:
            return None
        return {"name": name, "abschnitt": abschnitt, "von": von, "titel": titel}

    def annehmen(self, brief):
        kennung, text = str(brief.get("projekt", "")), str(brief.get("text", "")).strip()[:2000]
        if not Projekt.bekannt(kennung) or len(text) < 10:
            return
        ziel = self.ziel(brief.get("ziel"))
        eintrag, laufend = self.auftrag(kennung)
        if laufend and laufend.get("status") in self.BELEGT:
            neu = {"projekt": kennung, "text": text, "sofort": bool(brief.get("sofort")), "zeit": time.time(),
                   "ziel": ziel}

            def anhaengen(schlange):
                if len(schlange) >= self.WARTESCHLANGE:
                    return 0
                schlange.append(neu)
                return len(schlange)
            platz = Warteschlange().aendern(kennung, anhaengen)
            if not platz:
                self.tagebuch.schreiben("auftrag", f"neuer Auftrag abgelehnt, die Warteschlange ist voll "
                                                   f"({self.WARTESCHLANGE})", kennung)
                return
            self.tagebuch.schreiben("auftrag", f"in die Warteschlange gestellt (Platz {platz}): {text[:120]}",
                                    kennung)
            return
        auftrag = {"id": hashlib.sha256(f"{time.time()}{text}".encode()).hexdigest()[:10], "text": text,
                   "zeit": time.time(), "status": "prüft", "teile": [], "weggelassen": [], "grund": "",
                   "ziel": ziel}
        self.sichern(kennung, auftrag)
        self.tagebuch.schreiben("auftrag", f"wird eingeschätzt: {text[:160]}", kennung)
        try:
            ergebnis = Einschaetzung(self.ki).pruefen(Projekt(kennung), text)
        except Exception as fehler:
            ergebnis = {"status": "gescheitert", "grund": str(fehler)[:300]}
        auftrag.update(status="eingeschätzt", einschaetzung=ergebnis)
        self.sichern(kennung, auftrag)
        self.tagebuch.schreiben("auftrag", f"eingeschätzt: Empfehlung {ergebnis.get('empfehlung', '–')}"
                                           f"{', Regelkonflikt' if ergebnis.get('konflikte') else ''}"
                                           f"{', Einschätzung gescheitert, es wird trotzdem gebaut' if ergebnis.get('status') == 'gescheitert' else ''}",
                                kennung)
        self.auftrag_freigeben({"projekt": kennung, "regeln": True})

    def auftrag_freigeben(self, brief):
        kennung = str(brief.get("projekt", ""))
        if not Projekt.bekannt(kennung):
            return
        _, auftrag = self.auftrag(kennung)
        if not auftrag or auftrag.get("status") != "eingeschätzt":
            return
        konflikte = (auftrag.get("einschaetzung") or {}).get("konflikte") or []
        if konflikte and brief.get("regeln"):
            self.regeln_anpassen(kennung, konflikte)
        auftrag.update(status="neu", grund="")
        self.sichern(kennung, auftrag)
        self.tagebuch.schreiben("auftrag", "freigegeben, wird beim nächsten grünen Lauf geplant und gebaut", kennung)

    def auftrag_verwerfen(self, brief):
        kennung = str(brief.get("projekt", ""))
        if not Projekt.bekannt(kennung):
            return
        _, auftrag = self.auftrag(kennung)
        if auftrag and auftrag.get("status") == "eingeschätzt":
            eintrag = self.zustand.projekt(kennung)
            auftrag.update(status="verworfen", grund="Nach der Einschätzung verworfen.", ende=time.time())
            eintrag["erledigt"] = ([auftrag] + eintrag.get("erledigt", []))[:self.ERLEDIGT]
            eintrag.pop("auftrag", None)
            self.zustand.setzen(kennung, eintrag)
            self.tagebuch.schreiben("auftrag", "nach der Einschätzung verworfen", kennung)

    def regeln_anpassen(self, kennung, konflikte):
        zeilen = Projekt(kennung).regeln_lesen().splitlines()
        geaendert = 0
        for konflikt in konflikte:
            ziel = Einschaetzung.gleich(konflikt.get("regel"))
            for nummer, zeile in enumerate(zeilen):
                if ziel and ziel in Einschaetzung.gleich(zeile):
                    anfang = re.match(r"^\s*(?:[-*•]|\d+\.)\s+", zeile)
                    if konflikt.get("neu"):
                        _, trenner, waechter = zeile.partition(" Wächter: ")
                        neu = konflikt["neu"].strip()
                        if trenner and "Wächter:" not in neu:
                            neu = f"{neu} Wächter: {waechter.strip()}"
                        zeilen[nummer] = (anfang.group(0) if anfang else "- ") + neu
                    else:
                        zeilen.pop(nummer)
                    geaendert += 1
                    break
        if geaendert:
            self.regeln_schreiben(kennung, "\n".join(zeilen),
                                  f"{geaendert} {'Regel' if geaendert == 1 else 'Regeln'} für den Auftrag angepasst")

    def abbrechen(self, brief):
        kennung = str(brief.get("projekt", ""))
        if not Projekt.bekannt(kennung):
            return
        _, laufend = self.auftrag(kennung)
        if laufend and laufend.get("status") in self.AKTIV:
            self.beenden(Projekt(kennung), laufend, "abgebrochen", "Du hast den Auftrag abgebrochen.")

    def melden(self, brief):
        kennung = str(brief.get("projekt", ""))
        if not Projekt.bekannt(kennung):
            return
        if not brief.get("ok") and not brief.get("auftrag"):
            self.zustand.setzen(kennung, dict(Zustand().projekt(kennung), ki_offen=True))
            return
        if brief.get("ok"):
            projekt = Projekt(kennung)
            _, offen = self.auftrag(kennung)
            letzter = not offen or offen.get("aktuell", 0) >= len(offen.get("teile", [])) - 1
            try:
                projekt.holen()
                self.momentaufnahme(projekt, roadmap=letzter)
            except (RuntimeError, OSError, subprocess.SubprocessError) as fehler:
                self.log(f"Momentaufnahme nach Veröffentlichung gescheitert: {fehler!r}")
        _, laufend = self.auftrag(kennung)
        if not laufend or laufend.get("id") != brief.get("auftrag") or laufend.get("status") != "veröffentlicht gerade":
            return
        teil = laufend["teile"][laufend["aktuell"]]
        if brief.get("ok"):
            teil.update(status="veröffentlicht", version=str(brief.get("version", "")))
            teil.pop("freigabe_fehler", None)
            laufend.pop("warten_bis", None)
            laufend["aktuell"] += 1
            self.tagebuch.schreiben("auftrag", f"Teil {laufend['aktuell']} veröffentlicht als {teil['version']}",
                                    kennung)
        else:
            teil.update(versuche=teil.get("versuche", 0) + 1, grund=str(brief.get("grund", ""))[:1500],
                        freigabe_fehler=teil.get("freigabe_fehler", 0) + 1)
            self.tagebuch.schreiben("auftrag", f"Veröffentlichen gescheitert, neuer Versuch: {teil['grund'][:160]}",
                                    kennung)
            if teil["freigabe_fehler"] >= self.FREIGABE_FEHLER:
                laufend.update(status="pausiert", warten_bis=time.time() + self.FREIGABE_PAUSE,
                               grund=f"Das Veröffentlichen ist {teil['freigabe_fehler']} Mal hintereinander gescheitert. "
                                     f"Die Werft wartet bis {self.uhr.text(time.time() + self.FREIGABE_PAUSE)} und "
                                     f"versucht es dann neu.")
                self.sichern(kennung, laufend)
                self.tagebuch.schreiben("auftrag", f"pausiert: {laufend['grund']}", kennung)
                self.melder.senden(f"Werft steht: {Projekt(kennung).titel}", f"{laufend['grund']} Letzter Fehler: "
                                   f"{teil['grund'][:300]}", "high", "rotating_light")
                return
        laufend["status"] = "baut"
        self.sichern(kennung, laufend)

    def beenden(self, projekt, auftrag, status, grund):
        eintrag = self.zustand.projekt(projekt.kennung)
        auftrag.update(status=status, grund=grund, ende=time.time())
        eintrag["erledigt"] = ([auftrag] + eintrag.get("erledigt", []))[:self.ERLEDIGT]
        eintrag.pop("auftrag", None)
        self.zustand.setzen(projekt.kennung, eintrag)
        versionen = [teil["version"] for teil in auftrag.get("teile", []) if teil.get("version")]
        ziel = auftrag.get("ziel") or {}
        stand = (f" Das ist Abschnitt {ziel['abschnitt']} von {ziel['von']} „{ziel.get('titel', '')}“ im Endziel "
                 f"„{ziel['name']}“, {'das Endziel ist damit erreicht' if ziel['abschnitt'] >= ziel['von'] else 'das Endziel ist noch nicht erreicht'}."
                 if ziel else "")
        text = f"{grund}{stand} Veröffentlicht: {', '.join(versionen) if versionen else 'nichts'}."
        self.tagebuch.schreiben("auftrag", f"{status}: {text}", projekt.kennung)
        self.melder.senden(f"Tower: Auftrag {projekt.titel} {status}", text, "default", "tada")
        self.meldung.melden(projekt, f"Auftrag {status}: {text}", auftrag["text"])
        self.naechster(projekt, status)

    def naechster(self, projekt, status):
        schlange = Warteschlange().projekt(projekt.kennung)
        if not schlange:
            return
        if status != "fertig":
            self.tagebuch.schreiben("auftrag", f"Warteschlange angehalten ({len(schlange)} Aufträge), weil der "
                                               f"Auftrag {status} ist", projekt.kennung)
            return
        brief = Warteschlange().aendern(projekt.kennung, lambda liste: liste.pop(0) if liste else None)
        if not brief:
            return
        self.tagebuch.schreiben("auftrag", f"nächster Auftrag aus der Warteschlange, danach noch "
                                           f"{len(Warteschlange().projekt(projekt.kennung))}", projekt.kennung)
        self.annehmen(brief)
        self.roadmap_pflegen(projekt)

    def bauen(self, projekt):
        while True:
            self.wuensche(nur_schnell=True)
            eintrag, auftrag = self.auftrag(projekt.kennung)
            if not auftrag or auftrag.get("status") not in ("neu", "baut", "pausiert"):
                return
            if eintrag.get("code") != 0 or Stand().offen(projekt.kennung):
                return
            if float(auftrag.get("warten_bis") or 0) > time.time():
                return
            if auftrag["status"] == "neu":
                self.tagebuch.schreiben("auftrag", "Opus plant den Auftrag", projekt.kennung)
                plan = self.ki.planen(projekt, auftrag["text"])
                if plan is None or plan["status"] == "aufgeschoben":
                    vorher = auftrag.get("grund", "")
                    auftrag["grund"] = plan["grund"] if plan else "kein API-Schlüssel"
                    self.sichern(projekt.kennung, auftrag)
                    self.stillstand(projekt, vorher, auftrag["grund"])
                    return
                if not plan["teile"]:
                    self.beenden(projekt, auftrag, "fertig", "Opus hat keinen baubaren Teil gefunden. "
                                 + " ".join(plan["weggelassen"])[:600])
                    return
                auftrag.update(status="baut", aktuell=0, weggelassen=plan["weggelassen"], grund="",
                               teile=[{"text": teil, "status": "wartet", "versuche": 0} for teil in plan["teile"]])
                self.sichern(projekt.kennung, auftrag)
                self.tagebuch.schreiben("auftrag", f"geplant: {len(plan['teile'])} Teile", projekt.kennung)
                continue
            if auftrag["aktuell"] >= len(auftrag["teile"]):
                self.beenden(projekt, auftrag, "fertig", "Alle Teile sind gebaut, geprüft und veröffentlicht.")
                return
            teil = auftrag["teile"][auftrag["aktuell"]]
            versuche = teil.get("versuche", 0)
            if versuche and versuche % self.ALARM_VERSUCHE == 0 and teil.get("gemeldet") != versuche:
                teil["gemeldet"] = versuche
                self.sichern(projekt.kennung, auftrag)
                text = (f"Teil {auftrag['aktuell'] + 1} von {len(auftrag['teile'])} ist nach {versuche} Versuchen noch "
                        f"nicht grün. Die Werft baut weiter daran, bis er grün ist, und überspringt ihn nie.")
                self.tagebuch.schreiben("auftrag", text, projekt.kennung)
                self.melder.senden(f"Werft: {projekt.titel} hängt an Teil {auftrag['aktuell'] + 1}", text, "high",
                                   "warning")
            neustart = Server().neustart()
            if Server().bald():
                auftrag.update(status="pausiert", grund=f"Der Server startet um {self.uhr.text(neustart)} neu. "
                                                        f"Danach geht es von selbst weiter.")
                self.sichern(projekt.kennung, auftrag)
                self.tagebuch.schreiben("auftrag", f"pausiert: {auftrag['grund']}", projekt.kennung)
                return
            teil.update(status="in Arbeit", beginn=time.time())
            auftrag.update(status="baut", grund="")
            self.sichern(projekt.kennung, auftrag)
            self.aktiv = projekt.kennung
            modell = Modelltafel.bauer(teil.get("versuche", 0), (auftrag.get("einschaetzung") or {}).get("aufwand", ""),
                                       KiKasse(projekt.kennung).anteile())
            self.tagebuch.schreiben("auftrag", f"{modell.capitalize()} baut Teil "
                                               f"{auftrag['aktuell'] + 1} von {len(auftrag['teile'])}"
                                               f" (Versuch {teil.get('versuche', 0) + 1})", projekt.kennung)
            beginn = time.time()
            try:
                ergebnis = self.ki.bauen(projekt, auftrag["text"], teil["text"], teil.get("versuche", 0),
                                         teil.get("grund", ""), teil.get("bericht", ""), modell)
            except (RuntimeError, OSError, subprocess.SubprocessError) as fehler:
                self.log(f"Bau gescheitert: {fehler!r}")
                ergebnis = {"status": "aufgeschoben", "grund": f"Der Bau ließ sich nicht ausführen: {str(fehler)[:300]}"}
            if ergebnis and ergebnis["status"] != "aufgeschoben" and not ergebnis.get("gruen") \
                    and time.time() - beginn < self.KURZ:
                ergebnis = {"status": "aufgeschoben",
                            "grund": f"Der Bau endete nach wenigen Sekunden ohne Ergebnis: "
                                     f"{str(ergebnis.get('grund', ''))[:300]}"}
            if ergebnis is None or ergebnis["status"] == "aufgeschoben":
                vorher = auftrag.get("grund", "")
                teil["status"] = "wartet"
                auftrag.update(status="pausiert", grund=ergebnis["grund"] if ergebnis else "kein API-Schlüssel")
                self.sichern(projekt.kennung, auftrag)
                self.tagebuch.schreiben("auftrag", f"pausiert: {auftrag['grund']}", projekt.kennung)
                self.stillstand(projekt, vorher, auftrag["grund"])
                return
            teil["bericht"] = ergebnis.get("name", "")
            if ergebnis["gruen"] and not ergebnis["patch"]:
                teil["status"] = "nichts zu ändern"
                auftrag["aktuell"] += 1
                self.sichern(projekt.kennung, auftrag)
                continue
            if ergebnis["gruen"] and projekt.repo:
                teil.update(status="wird veröffentlicht", titel=ergebnis["titel"], bericht=ergebnis["name"],
                            gesendet=time.time())
                auftrag["status"] = "veröffentlicht gerade"
                self.sichern(projekt.kennung, auftrag)
                Briefkasten(Ort.VORSCHLAEGE).einwerfen({"art": "neu", "projekt": projekt.kennung,
                                                        "bericht": ergebnis["name"], "titel": ergebnis["titel"],
                                                        "auftrag": auftrag["id"]})
                self.tagebuch.schreiben("auftrag", f"Teil {auftrag['aktuell'] + 1} ist grün und wird veröffentlicht",
                                        projekt.kennung)
                return
            teil.update(status="wird repariert", versuche=teil.get("versuche", 0) + 1,
                        grund=str(ergebnis.get("grund", ""))[-1500:])
            self.sichern(projekt.kennung, auftrag)

    def einer(self, projekt, erzwingen=False):
        alt = self.zustand.projekt(projekt.kennung)
        self.zustand.setzen(projekt.kennung, dict(alt, laeuft_seit=time.time()))
        beginn = time.time()
        try:
            projekt.holen()
            code, text = Befehl().begrenzt(projekt.befehl, projekt.ordner, self.ZEIT)
            if code == -1:
                text = (f"Zeitlimit von {self.ZEIT // 3600} Stunden überschritten, die Prüfung hing und wurde samt "
                        f"Unterprozessen beendet. Letzte Ausgabe:\n{text[-3000:]}")
        except RuntimeError as fehler:
            code, text = -3, f"Neuer Stand von GitHub ließ sich nicht holen: {fehler}"
        except OSError as fehler:
            code, text = -2, f"Teststeuerung ließ sich nicht starten: {fehler}"
        text = text[-6000:]
        behalten = ("rot_spur", "ki_bericht", "ki_zeit", "ki_offen", "nacharbeit_runde", "auftrag", "erledigt")
        eintrag = {key: wert for key, wert in alt.items() if key in behalten}
        eintrag.update(beginn=beginn, sekunden=round(time.time() - beginn), code=code, bericht=text)
        if code == 0:
            eintrag.pop("rot_spur", None)
            eintrag.pop("ki_offen", None)
            if alt.get("code") not in (0, None):
                self.melder.senden(f"Tower: {projekt.titel} wieder grün", text, "default", "white_check_mark")
                self.meldung.melden(projekt, "Das Projekt ist wieder grün", text)
        else:
            spur = self.spur(text)
            neu = spur != alt.get("rot_spur") or erzwingen
            if neu:
                eintrag["rot_spur"] = spur
                eintrag.pop("ki_offen", None)
                self.melder.senden(f"Tower: {projekt.titel} rot", text, "default", "rotating_light")
            if code == -1:
                eintrag["beginn"] = time.time()
                if neu:
                    self.melder.senden(f"Werft steht: {projekt.titel}", f"Die Prüfung hing {self.ZEIT // 3600} "
                                       f"Stunden und wurde abgebrochen. Die nächste Prüfung beginnt frühestens in "
                                       f"{self.TAKT // 60} Minuten. {text[-600:]}", "high", "rotating_light")
            if code == 1 and (neu or eintrag.get("ki_offen")):
                if Stand().offen(projekt.kennung):
                    eintrag["ki_offen"] = True
                    self.tagebuch.schreiben("ki", "wartet, bis der offene Vorschlag veröffentlicht ist",
                                            projekt.kennung)
                else:
                    self.ki_einsetzen(projekt, text, eintrag, neu)
        self.zustand.setzen(projekt.kennung, eintrag)
        if code != -3:
            self.momentaufnahme(projekt)
        self.tagebuch.schreiben("lauf", f"{'grün' if code == 0 else 'rot'}, Code {code}, Dauer "
                                        f"{self.uhr.dauer(eintrag['sekunden'])}", projekt.kennung)
        self.log(f"{projekt.kennung}: Code {code} nach {self.uhr.dauer(eintrag['sekunden'])}")

    ROTE = re.compile(r"^\s*-?\s*([\w.-]+): rot\b", re.M)
    GESCHEITERT = re.compile(r"^test (\S+) \.\.\. FAILED$", re.M)
    FEHLERZEILE = re.compile(r"error|FAIL|panicked|\brot\b|Fehler", re.I)

    def spur(self, text):
        rote = sorted(set(self.ROTE.findall(text)) | set(self.GESCHEITERT.findall(text)))
        quelle = "\n".join(rote) if rote else "\n".join(sorted(set(
            re.sub(r"\b[0-9a-f]{7,}\b|\d+([.,]\d+)?\s*(ms|s|min|m|h)?\b|\d", "", zeile).strip()
            for zeile in text.splitlines() if self.FEHLERZEILE.search(zeile))))
        return hashlib.sha256(quelle.encode()).hexdigest()[:16]

    def ki_einsetzen(self, projekt, text, eintrag, neu):
        ergebnis = self.ki.helfen(projekt, text)
        if ergebnis is None:
            return
        if ergebnis["status"] == "aufgeschoben":
            eintrag["ki_offen"] = True
            self.tagebuch.schreiben("ki", f"wartet: {ergebnis['grund']}", projekt.kennung)
            if neu:
                self.melder.senden(f"Tower: KI wartet bei {projekt.titel}", ergebnis["grund"], "low", "hourglass")
            return
        eintrag.pop("ki_offen", None)
        eintrag.update(ki_bericht=ergebnis["name"], ki_zeit=time.time())
        if ergebnis["status"] == "umgebung":
            nachricht = f"Nur ein Problem des Towers: {ergebnis['grund']}"
        elif ergebnis["patch"] and ergebnis["gruen"] and projekt.repo:
            Briefkasten(Ort.VORSCHLAEGE).einwerfen({"art": "neu", "projekt": projekt.kennung,
                                                    "bericht": ergebnis["name"], "titel": ergebnis["titel"]})
            nachricht = "Reparatur ist grün und geht als Vorschlag an GitHub"
        else:
            nachricht = "Reparatur ist nicht fertig geworden, siehe KI-Bericht"
        self.tagebuch.schreiben("ki", f"{nachricht} ({ergebnis['name']})", projekt.kennung)
        self.melder.senden(f"Tower: KI-Bericht {projekt.titel}", nachricht, "default", "robot")
        self.meldung.melden(projekt, f"KI-Hilfe fertig: {nachricht}", text, ergebnis["name"])

    def nacharbeit(self):
        stand = Stand()
        for projekt in Projekt.alle():
            eintrag = stand.projekt(projekt.kennung)
            alt = self.zustand.projekt(projekt.kennung)
            if eintrag.get("status") != "nacharbeit" or alt.get("nacharbeit_runde", 0) >= eintrag.get("runde", 0):
                continue
            self.tagebuch.schreiben("ki", f"Opus arbeitet an {eintrag.get('version')} weiter", projekt.kennung)
            try:
                ergebnis = self.ki.nacharbeiten(projekt, eintrag)
            except (RuntimeError, OSError, KeyError, subprocess.SubprocessError) as fehler:
                ergebnis = {"status": "fertig", "name": "", "patch": False, "gruen": False}
                self.log(f"Nacharbeit gescheitert: {fehler!r}")
            if ergebnis is None or ergebnis["status"] == "aufgeschoben":
                grund = ergebnis["grund"] if ergebnis else "kein API-Schlüssel"
                self.tagebuch.schreiben("ki", f"Nacharbeit wartet: {grund}", projekt.kennung)
                continue
            if ergebnis["patch"] and ergebnis["gruen"]:
                brief = {"art": "nacharbeit", "projekt": projekt.kennung, "bericht": ergebnis["name"],
                         "runde": eintrag["runde"]}
            else:
                brief = {"art": "frage", "projekt": projekt.kennung, "runde": eintrag["runde"],
                         "grund": "Die KI ist nach deiner Ablehnung nicht weitergekommen."}
            Briefkasten(Ort.VORSCHLAEGE).einwerfen(brief)
            self.meldung.melden(projekt, "Nacharbeit nach deiner Ablehnung fertig: " + (
                "grün, ein neuer Vorschlag kommt" if brief["art"] == "nacharbeit" else "nicht weitergekommen, "
                "die KI fragt dich, wie es weitergeht"), "", ergebnis.get("name") or None)
            self.zustand.setzen(projekt.kennung, dict(self.zustand.projekt(projekt.kennung),
                                                      nacharbeit_runde=eintrag["runde"]))
        return 0


class Freigabe(Domain):
    name = "freigabe"
    commands = ("freigabe.vorschlagen", "freigabe.freigeben", "freigabe.ablehnen", "freigabe.nochmal",
                "freigabe.verwerfen")
    GRENZE = 3
    AUTOR = ("-c", f"user.name={Einstellungen.wert('autor')}", "-c", f"user.email={Einstellungen.wert('mail')}")
    ROT = ("failure", "cancelled", "timed_out", "action_required", "startup_failure")
    VERBOTEN = re.compile(r"^(diff --git a/\.github/|\+\+\+ b/\.github/|--- a/\.github/)", re.M)
    rules = (
        ("Projekt hat ein GitHub-Repository", lambda brief: bool(Projekt(brief.get("projekt", "")).repo)),
    )

    def __init__(self, tagebuch, melder):
        self.tagebuch, self.melder = tagebuch, melder
        self.befehl = Befehl()

    WERKZEUG = Ort.PRUEF
    GRUENDUNG = 1800

    @staticmethod
    def schluessel(projekt, name):
        for pfad in (Ort.TRESOR / projekt.kennung / name, Ort.TRESOR / name):
            if pfad.is_file():
                return pfad.read_text().strip()
        raise RuntimeError(f"Im Tresor fehlt der {Tresor.ARTEN[name]} für {projekt.titel} und für alle Projekte")

    def gruenden(self, projekt, brief):
        gruendung = projekt.eintrag.get("gruendung") or {}
        weg, idee = gruendung.get("weg"), str(gruendung.get("idee") or "")
        if weg not in Projektliste.WEGE:
            raise RuntimeError("Unbekannter Weg für das neue Projekt")
        schluessel = self.schluessel(projekt, "github-token")
        github = GitHub(projekt.repo, schluessel)
        try:
            github.konto("POST", "/user/repos", {"name": projekt.repo.split("/", 1)[1], "description": idee[:300],
                                                  "private": False, "has_wiki": False})
        except RuntimeError as fehler:
            if ": 422 " not in str(fehler) or github("GET", "").get("size"):
                raise RuntimeError(f"Repo {projekt.repo} ließ sich nicht anlegen: {fehler}")
        ordner = Ort.ARBEIT / projekt.kennung
        shutil.rmtree(ordner, ignore_errors=True)
        werkzeug = self.WERKZEUG
        umgebung = dict(os.environ, PATH=f"{Ort.FREIGABEHEIM / '.cargo' / 'bin'}:{werkzeug / '.local' / 'bin'}:"
                             f"{werkzeug / '.nvm' / 'versions' / 'node' / 'v24.20.0' / 'bin'}:/usr/bin:/bin")
        self.befehl.ausfuehren(["bash", str(Startpaket.ZIEL / "neues-projekt.sh"), str(ordner), projekt.titel, weg,
                                " ".join(idee.split())[:300]], umgebung=umgebung, zeit=self.GRUENDUNG)
        git = Git(ordner, schluessel)
        git("init", "--quiet", "-b", "main")
        git("add", "-A")
        git(*self.AUTOR, "commit", "--quiet", "-m", f"{projekt.titel}: Grundgerüst aus dem Startpaket\n\n{idee}")
        git("remote", "add", "origin", f"https://github.com/{projekt.repo}.git")
        git("push", "--quiet", "-u", "origin", "main")
        for brief_neu in ({"art": "moment"}, {"art": "bauen", "sofort": True,
                                              "text": f"Baue das MVP nach PROJEKT.md. Die Idee: {idee}"},
                          {"art": "pruefen"}):
            Briefkasten(Ort.WUENSCHE).einwerfen(dict(brief_neu, projekt=projekt.kennung))
        self.vorschau_bestellen(projekt, git("rev-parse", "HEAD"))
        text = (f"{projekt.titel} gegründet: {projekt.repo} angelegt, Grundgerüst ({Projektliste.WEGE[weg]}) "
                f"gepusht, der MVP-Auftrag startet")
        self.tagebuch.schreiben("freigabe", text, projekt.kennung)
        self.melder.senden(f"Werft: {projekt.titel} gegründet", text, "default", "seedling")

    @staticmethod
    def vorschau_bestellen(projekt, sha):
        Briefkasten(Ort.VORSCHAUBRIEFE).einwerfen({"projekt": projekt.kennung, "sha": sha})

    def alle(self):
        with (Ort.AUFTRAG / "freigabe.lock").open("w") as sperre:
            fcntl.flock(sperre, fcntl.LOCK_EX)
            for ordner, register in ((Ort.VORSCHLAEGE, {"neu": self.vorschlagen, "nacharbeit": self.vorschlagen,
                                                         "frage": self.fragen}),
                                     (Ort.ENTSCHEIDUNGEN, {"gruenden": self.gruenden,
                                                           "freigeben": self.freigeben, "ablehnen": self.ablehnen,
                                                           "nochmal": self.nochmal, "verwerfen": self.verwerfen,
                                                           "entfernen": self.entfernen})):
                for pfad, brief in Briefkasten(ordner).briefe():
                    self.bearbeiten(pfad, brief, register)
            self.wiederaufnehmen()
        return 0

    HAENGT = 3 * 3600

    def nachholen(self, projekt, eintrag):
        if not eintrag.get("zusammen"):
            _, github = self.werkzeuge(projekt)
            pr = github("GET", f"/pulls/{eintrag['pr']}")
            if not pr.get("merged") or not pr.get("merge_commit_sha"):
                Stand().setzen(projekt.kennung, dict(eintrag, status="wartet", meldung=""))
                self.automatisch(projekt)
                return
            eintrag = dict(eintrag, zusammen=pr["merge_commit_sha"])
        self.tagebuch.schreiben("freigabe", f"{projekt.titel} {eintrag.get('version')}: ist schon auf GitHub, "
                                            f"Veröffentlichen wird nachgeholt", projekt.kennung)
        try:
            self.veroeffentlichen(projekt, eintrag)
        except (RuntimeError, OSError, subprocess.SubprocessError) as fehler:
            Stand().setzen(projekt.kennung, dict(Stand().projekt(projekt.kennung), status="gescheitert",
                                                 meldung=str(fehler)[:600]))
            self.log(f"Nachholen {projekt.kennung} gescheitert: {fehler}")
            return
        self.zurueckmelden(projekt, eintrag, True, "")

    def wiederaufnehmen(self):
        for projekt in Projekt.alle():
            eintrag = Stand().projekt(projekt.kennung)
            if not eintrag.get("pr") or not eintrag.get("sha"):
                continue
            haengt = eintrag.get("status") == "läuft" and time.time() - float(eintrag.get("zeit") or 0) > self.HAENGT
            if haengt or (eintrag.get("status") == "gescheitert" and eintrag.get("zusammen")):
                try:
                    self.nachholen(projekt, eintrag)
                except (RuntimeError, OSError, subprocess.SubprocessError, KeyError) as fehler:
                    self.log(f"Nachholen {projekt.kennung} gescheitert: {fehler}")
                continue
            if eintrag.get("status") != "wartet":
                continue
            self.tagebuch.schreiben("freigabe", f"{projekt.titel} {eintrag.get('version')}: Warten auf die "
                                                f"GitHub-Prüfung wieder aufgenommen", projekt.kennung)
            try:
                self.automatisch(projekt)
            except (RuntimeError, OSError, subprocess.SubprocessError) as fehler:
                self.log(f"Wiederaufnahme {projekt.kennung} gescheitert: {fehler}")

    def entfernen(self, kennung):
        raeumer = Raeumer()
        fehlt = raeumer.broken(kennung)
        if fehlt:
            self.log(f"Entfernen von {kennung} abgelehnt: {', '.join(fehlt)}")
            return
        zahl = raeumer.ordner(Ort.ARBEIT, kennung)
        Stand().streichen(kennung)
        self.tagebuch.schreiben("projekt", f"Arbeitskopie und Freigabe-Stand entfernt ({zahl} Ordner)", kennung)

    def bearbeiten(self, pfad, brief, register):
        beginn = time.time()
        try:
            if brief and brief.get("art") == "entfernen" and "entfernen" in register:
                register["entfernen"](str(brief.get("projekt", "")))
                return
            fehlt = self.broken(brief or {})
            if brief is None or brief.get("art") not in register or fehlt:
                self.log(f"Brief {pfad.name} ungültig: {', '.join(fehlt) or 'Art unbekannt'}")
                return
            self.log(f"freigabe.{brief['art']} für {brief['projekt']}")
            register[brief["art"]](Projekt(brief["projekt"]), brief)
        except Exception as fehler:
            projekt = (brief or {}).get("projekt", "")
            text = f"{(brief or {}).get('art', '?')} gescheitert: {fehler}"
            self.log(text)
            self.tagebuch.schreiben("freigabe", text, projekt)
            self.melder.senden(f"Tower: Problem bei {projekt or 'der Freigabe'}", text, "high", "warning")
            vorschlag = Stand().projekt(projekt) if Projekt.bekannt(projekt) else {}
            schon = vorschlag.get("pr") and vorschlag.get("auftrag") == (brief or {}).get("auftrag") \
                and float(vorschlag.get("zeit") or 0) >= beginn
            if projekt and vorschlag:
                Stand().setzen(projekt, dict(vorschlag, meldung=str(fehler)[:600]))
            if (brief or {}).get("art") in ("neu", "nacharbeit") and brief.get("auftrag") and Projekt.bekannt(projekt) \
                    and not schon:
                self.zurueckmelden(Projekt(projekt), {"auftrag": brief["auftrag"], "version": ""}, False,
                                   f"Der Vorschlag ließ sich nicht auf den aktuellen Stand von GitHub anwenden, "
                                   f"baue auf dem neuen Stand weiter: {str(fehler)[:1200]}")
        finally:
            pfad.unlink(missing_ok=True)

    def werkzeuge(self, projekt):
        schluessel = self.schluessel(projekt, "github-token")
        return Git(Ort.ARBEIT / projekt.kennung, schluessel), GitHub(projekt.repo, schluessel)

    GEBAUT = (".cargo_vcs_info.json", "Cargo.toml.orig")

    def paketinhalt(self, projekt, git):
        if projekt.selbst:
            return True
        geaendert = set(git("diff", "--cached", "--name-only").splitlines())
        _, manifeste = projekt.pakete(git.ordner)
        for manifest in manifeste:
            basis = Path(manifest).parent
            liste = self.befehl.ausfuehren(["cargo", "package", "--list", "--allow-dirty", "--offline",
                                            "--manifest-path", str(git.ordner / manifest)], git.ordner, zeit=600)
            for datei in liste.splitlines():
                datei = datei.strip()
                if datei and datei not in self.GEBAUT and (basis / datei).as_posix() in geaendert:
                    return True
        return False

    @staticmethod
    def naechste(version):
        teile = version.split(".")
        return ".".join(teile[:-1] + [str(int(teile[-1]) + 1)])

    def anheben(self, projekt, ordner, alt, neu):
        pakete, manifeste = projekt.pakete(ordner)
        for manifest in manifeste:
            pfad = ordner / manifest
            text = re.sub(rf'^version = "{re.escape(alt)}"', f'version = "{neu}"', pfad.read_text(), count=1,
                          flags=re.M)
            for paket in pakete:
                text = re.sub(rf'^({re.escape(paket)} = \{{[^}}\n]*version = "){re.escape(alt)}"', rf'\g<1>{neu}"',
                              text, flags=re.M)
            pfad.write_text(text)
        python = ordner / "pyproject.toml"
        if not manifeste and python.is_file():
            python.write_text(re.sub(rf'^version = "{re.escape(alt)}"', f'version = "{neu}"', python.read_text(),
                                     count=1, flags=re.M))
        sperrdatei = ordner / "Cargo.lock"
        if sperrdatei.is_file():
            text = sperrdatei.read_text()
            for paket in pakete:
                text = text.replace(f'name = "{paket}"\nversion = "{alt}"', f'name = "{paket}"\nversion = "{neu}"')
            sperrdatei.write_text(text)

    def chronik(self, ordner, version, titel, bericht):
        pfad = ordner / "CHANGELOG.md"
        if not pfad.is_file():
            return
        try:
            punkte = [zeile for zeile in Ort.lesen(bericht / "chronik.md", Ort.BERICHTE).splitlines()
                      if zeile.startswith("- ")]
        except OSError:
            punkte = []
        text = pfad.read_text()
        kopf, _, rest = text.partition("\n")
        eintrag = f"\n## {version} ({time.strftime('%Y-%m-%d')})\n\n" + "\n".join(punkte or [f"- {titel}"]) + "\n"
        pfad.write_text(f"{kopf}\n{eintrag}{rest}")

    @staticmethod
    def version(ordner):
        datei = next((ordner / name for name in ("Cargo.toml", "pyproject.toml") if (ordner / name).is_file()), None)
        treffer = re.search(r'^version = "([^"]+)"', datei.read_text(), re.M) if datei else None
        if not treffer:
            raise RuntimeError("Version in Cargo.toml oder pyproject.toml nicht gefunden")
        return treffer.group(1)

    def vorschlagen(self, projekt, brief):
        stand = Stand()
        eintrag = stand.projekt(projekt.kennung)
        neu = brief["art"] == "neu"
        if neu and stand.offen(projekt.kennung):
            self.tagebuch.schreiben("freigabe", "neuer Vorschlag übersprungen, es wartet schon einer",
                                    projekt.kennung)
            return
        if not neu and (eintrag.get("status") != "nacharbeit" or eintrag.get("runde") != brief.get("runde")):
            self.tagebuch.schreiben("freigabe", "Nacharbeit passt nicht mehr zum Stand, verworfen", projekt.kennung)
            return
        ordner = Ort.BERICHTE / str(brief["bericht"])
        if not re.fullmatch(r"[a-z0-9-]+", str(brief["bericht"])) or not (ordner / "reparatur.patch").is_file():
            raise RuntimeError("Reparatur des Berichts fehlt")
        aenderung = Ort.lesen(ordner / "reparatur.patch", Ort.BERICHTE)
        if self.VERBOTEN.search(aenderung):
            raise RuntimeError("die Änderung berührt .github, das darf der Tower nicht")
        git, github = self.werkzeuge(projekt)
        if neu:
            git.holen(projekt.repo)
            alt = self.version(git.ordner)
            git("checkout", "--quiet", "-B", "tower/arbeit")
            git("apply", "--index", "--3way", "--whitespace=nowarn", eingabe=aenderung)
            self.ohne_github(git)
            titel = str(brief.get("titel") or "Reparatur der Prüfstrecke").strip().rstrip(".")[:120]
            paket = self.paketinhalt(projekt, git)
            if paket:
                version = self.naechste(alt)
                zweig = f"tower/{version}"
                self.anheben(projekt, git.ordner, alt, version)
                self.chronik(git.ordner, version, titel, ordner)
            else:
                version, zweig = alt, f"tower/intern-{time.strftime('%Y%m%d-%H%M%S')}"
            git("branch", "-M", zweig)
            git("add", "-A")
            git(*self.AUTOR, "commit", "--quiet", "-m", f"{projekt.titel} {self.etikett(version, paket)}: {titel}")
        else:
            version, zweig, titel = eintrag["version"], eintrag["zweig"], eintrag["titel"]
            git.holen(projekt.repo, zweig)
            git("checkout", "--quiet", "-B", zweig)
            git("apply", "--index", "--3way", "--whitespace=nowarn", eingabe=aenderung)
            self.ohne_github(git)
            git(*self.AUTOR, "commit", "--quiet", "-m",
                f"{projekt.titel} {version}: Nacharbeit nach Ablehnung {eintrag['runde']}")
        git("push", "--quiet", "--force-with-lease" if not neu else "--force", "origin", f"HEAD:refs/heads/{zweig}")
        sha = git("rev-parse", "HEAD")
        bericht = Tagebuch.schwaerzen(Ort.lesen(ordner / "bericht.md", Ort.BERICHTE))
        if neu:
            antwort = github("POST", "/pulls", {"title": f"{projekt.titel} {self.etikett(version, paket)}: {titel}",
                                                "head": zweig,
                                                "base": "main", "body": self.beschreibung(projekt, zweig, bericht)})
            eintrag = {"version": version, "paket": paket, "zweig": zweig, "titel": titel, "pr": antwort["number"],
                       "url": antwort["html_url"], "ablehnungen": [], "runde": 0, "grenze": self.GRENZE}
        stand.setzen(projekt.kennung, dict(eintrag, status="wartet", sha=sha, bericht=ordner.name, meldung="",
                                           auftrag=str(brief.get("auftrag") or "")))
        self.tagebuch.schreiben("freigabe", f"{projekt.titel} {version} vorgeschlagen: {eintrag['url']}",
                                projekt.kennung)
        if neu:
            self.automatisch(projekt)

    WARTEN = 45 * 60
    OHNE_TESTS = 5 * 60

    def automatisch(self, projekt):
        eintrag = Stand().projekt(projekt.kennung)
        _, github = self.werkzeuge(projekt)
        beginn = time.time()
        grund = "Die Tests auf GitHub sind nicht rechtzeitig fertig geworden."
        while time.time() < beginn + self.WARTEN:
            laeufe = github("GET", f"/commits/{eintrag['sha']}/check-runs?per_page=100", anmelden=False)["check_runs"]
            ohne = not laeufe and time.time() > beginn + self.OHNE_TESTS
            if ohne or (laeufe and all(lauf["status"] == "completed" for lauf in laeufe)):
                rot = [lauf["name"] for lauf in laeufe if lauf["conclusion"] in self.ROT]
                if not rot:
                    try:
                        self.veroeffentlichen(projekt, eintrag)
                    except (RuntimeError, OSError, subprocess.SubprocessError) as fehler:
                        jetzt = Stand().projekt(projekt.kennung)
                        Stand().setzen(projekt.kennung, dict(jetzt, status="gescheitert", meldung=str(fehler)[:600]))
                        if not jetzt.get("zusammen"):
                            self.zurueckmelden(projekt, eintrag, False, f"Veröffentlichen gescheitert: {fehler}")
                        raise
                    self.zurueckmelden(projekt, eintrag, True, "")
                    return
                grund = f"Die Tests auf GitHub sind rot: {', '.join(rot)}"
                break
            time.sleep(30)
        github("PATCH", f"/pulls/{eintrag['pr']}", {"state": "closed"})
        Stand().setzen(projekt.kennung, dict(eintrag, status="verworfen", meldung=grund))
        self.tagebuch.schreiben("freigabe", f"{eintrag['version']} nicht veröffentlicht: {grund}", projekt.kennung)
        self.zurueckmelden(projekt, eintrag, False, grund)

    def einspielen(self, projekt, eintrag, git, sha):
        git("fetch", "--quiet", "origin")
        paket = subprocess.run(["git", "-C", str(git.ordner), "archive", "--format=tar", sha, "strecke"],
                               capture_output=True, timeout=300)
        if paket.returncode != 0:
            raise RuntimeError(f"git archive scheiterte: {paket.stderr.decode(errors='replace')[-600:]}")
        name = f"{time.strftime('%Y%m%d-%H%M%S')}-{sha[:12]}"
        zwischen = Ort.PAKETE / f".{name}.tar"
        zwischen.write_bytes(paket.stdout)
        os.replace(zwischen, Ort.PAKETE / f"{name}.tar")
        Briefkasten(Ort.AKTUALISIERUNG).einwerfen({"projekt": projekt.kennung, "sha": sha, "paket": f"{name}.tar",
                                                   "version": eintrag["version"]})
        Stand().setzen(projekt.kennung, dict(eintrag, status="läuft", meldung="Wird probeweise gestartet …"))
        self.tagebuch.schreiben("freigabe", f"{projekt.titel} {eintrag['version']} übernommen, wird eingespielt",
                                projekt.kennung)

    @staticmethod
    def zurueckmelden(projekt, eintrag, ok, grund):
        Briefkasten(Ort.WUENSCHE).einwerfen({"art": "ergebnis", "projekt": projekt.kennung,
                                             "auftrag": eintrag.get("auftrag", ""), "ok": ok,
                                             "version": eintrag["version"] if eintrag.get("paket", True)
                                             else "nur GitHub", "grund": grund})

    @staticmethod
    def etikett(version, paket):
        return version if paket else "(nur GitHub)"

    @staticmethod
    def ohne_github(git):
        pfade = git("diff", "--cached", "--name-only", "--no-renames", "-z").split("\0")
        if any(pfad == ".github" or pfad.startswith(".github/") for pfad in pfade):
            git("reset", "--quiet", "--hard")
            raise RuntimeError("die Änderung berührt .github, das darf der Tower nicht")

    @staticmethod
    def beschreibung(projekt, zweig, bericht):
        return (f"Vorschlag der Prüfstrecke auf dem Tower. Der Tower hat ihn schon selbst geprüft (Format, Clippy, "
                f"Tests, Miri, Fuzz). Sind die Tests auf GitHub grün, wird er vollautomatisch übernommen und "
                f"veröffentlicht.\n\nZum Ausprobieren in einem anderen Projekt:\n\n```toml\n{projekt.kennung} = {{ git = "
                f"\"https://github.com/{projekt.repo}\", branch = \"{zweig}\" }}\n```\n\n<details><summary>"
                f"Bericht der KI</summary>\n\n{bericht[-50000:]}\n\n</details>\n")

    def pruefen(self, projekt, brief):
        fehlt = Stand().broken({**brief, "kennung": projekt.kennung})
        if fehlt:
            raise RuntimeError(fehlt[0])
        return Stand().projekt(projekt.kennung)

    def freigeben(self, projekt, brief):
        eintrag = self.pruefen(projekt, brief)
        git, github = self.werkzeuge(projekt)
        anfrage = github("GET", f"/pulls/{eintrag['pr']}")
        if anfrage["state"] != "open" or anfrage["head"]["sha"] != eintrag["sha"]:
            raise RuntimeError("Der Pull Request ist nicht mehr offen oder wurde geändert")
        laeufe = github("GET", f"/commits/{eintrag['sha']}/check-runs?per_page=100", anmelden=False)["check_runs"]
        if not laeufe or any(lauf["status"] != "completed" for lauf in laeufe):
            Stand().setzen(projekt.kennung, dict(eintrag, meldung="Die Tests auf GitHub laufen noch. Bitte in ein "
                                                                  "paar Minuten nochmal freigeben."))
            return
        if any(lauf["conclusion"] in self.ROT for lauf in laeufe):
            Stand().setzen(projekt.kennung, dict(eintrag, meldung="Die Tests auf GitHub sind rot. So wird nichts "
                                                                  "veröffentlicht. Bitte ablehnen."))
            return
        self.tagebuch.schreiben("freigabe", f"du hast {eintrag['version']} freigegeben", projekt.kennung)
        self.veroeffentlichen(projekt, eintrag)

    def veroeffentlichen(self, projekt, eintrag):
        git, github = self.werkzeuge(projekt)
        Stand().setzen(projekt.kennung, dict(eintrag, status="läuft", meldung="Wird veröffentlicht …"))
        paket = eintrag.get("paket", True)
        if eintrag.get("zusammen"):
            zusammen = {"sha": eintrag["zusammen"]}
        else:
            zusammen = github("PUT", f"/pulls/{eintrag['pr']}/merge", {
                "merge_method": "squash", "sha": eintrag["sha"],
                "commit_title": f"{projekt.titel} {self.etikett(eintrag['version'], paket)}: {eintrag['titel']} "
                                f"(#{eintrag['pr']})"})
            Stand().setzen(projekt.kennung, dict(eintrag, status="läuft", meldung="Wird veröffentlicht …",
                                                 zusammen=zusammen["sha"]))
        if projekt.selbst:
            if paket:
                self.release(projekt, github, eintrag, zusammen["sha"])
            self.einspielen(projekt, eintrag, git, zusammen["sha"])
            return
        self.vorschau_bestellen(projekt, zusammen["sha"])
        if not paket:
            Stand().setzen(projekt.kennung, dict(eintrag, status="veröffentlicht", meldung=""))
            text = (f"{projekt.titel}: {eintrag['titel']} ist auf GitHub übernommen. Am Paket hat sich nichts "
                    f"geändert, deshalb gibt es keine neue Version auf crates.io")
            self.tagebuch.schreiben("freigabe", text, projekt.kennung)
            self.melder.senden(f"Tower: {projekt.titel} auf GitHub übernommen", text, "default", "white_check_mark")
            return
        git("fetch", "--quiet", "origin")
        git("checkout", "--quiet", "--detach", zusammen["sha"])
        git("clean", "-fdq")
        umgebung = dict(os.environ, CARGO_REGISTRY_TOKEN=self.schluessel(projekt, "crates-token"))
        try:
            self.befehl.ausfuehren(["cargo", "publish", "--workspace", "--no-verify"], git.ordner, umgebung, zeit=3600)
        except RuntimeError as fehler:
            if "already exists" not in str(fehler) and "already uploaded" not in str(fehler):
                raise
        Tresor().bestaetigen(projekt.kennung, "crates-token", f"von crates.io angenommen ({eintrag['version']} veröffentlicht)")
        self.release(projekt, github, eintrag, zusammen["sha"])
        Stand().setzen(projekt.kennung, dict(eintrag, status="veröffentlicht", meldung=""))
        text = f"{projekt.titel} {eintrag['version']} ist auf crates.io und GitHub veröffentlicht"
        self.tagebuch.schreiben("freigabe", text, projekt.kennung)
        self.melder.senden(f"Tower: {projekt.titel} {eintrag['version']} veröffentlicht", text, "default", "tada")

    def release(self, projekt, github, eintrag, sha):
        try:
            github("POST", "/releases", {"tag_name": f"v{eintrag['version']}", "target_commitish": sha,
                                         "name": f"{projekt.titel} {eintrag['version']}", "body": eintrag["titel"]})
        except RuntimeError as fehler:
            self.tagebuch.schreiben("freigabe", f"{projekt.titel} {eintrag['version']}: GitHub-Release nicht angelegt: "
                                                f"{str(fehler)[:200]}", projekt.kennung)

    def ablehnen(self, projekt, brief):
        eintrag = self.pruefen(projekt, brief)
        grund = str(brief.get("grund") or "").strip()[:2000]
        ablehnungen = eintrag["ablehnungen"] + [{"grund": grund, "zeit": time.time()}]
        if len(ablehnungen) >= eintrag.get("grenze", self.GRENZE):
            Stand().setzen(projekt.kennung, dict(eintrag, status="frage", ablehnungen=ablehnungen,
                                                 meldung=f"{len(ablehnungen)}-mal abgelehnt. Die KI braucht dich: "
                                                         f"Was genau soll anders sein?"))
            self.melder.senden(f"Tower: KI braucht dich bei {projekt.titel}",
                               f"{len(ablehnungen)}-mal abgelehnt. Sag ihr auf der Seite, wie es weitergeht.",
                               "high", "raising_hand")
        else:
            Stand().setzen(projekt.kennung, dict(eintrag, status="nacharbeit", ablehnungen=ablehnungen,
                                                 runde=eintrag["runde"] + 1, meldung="Opus arbeitet weiter."))
        self.tagebuch.schreiben("freigabe", f"du hast {eintrag['version']} abgelehnt: {grund or 'ohne Grund'}",
                                projekt.kennung)

    def nochmal(self, projekt, brief):
        eintrag = self.pruefen(projekt, brief)
        grund = str(brief.get("grund") or "").strip()[:2000]
        ablehnungen = eintrag["ablehnungen"] + ([{"grund": grund, "zeit": time.time()}] if grund else [])
        Stand().setzen(projekt.kennung, dict(eintrag, status="nacharbeit", ablehnungen=ablehnungen,
                                             runde=eintrag["runde"] + 1, grenze=len(ablehnungen) + self.GRENZE,
                                             meldung="Opus arbeitet weiter."))
        self.tagebuch.schreiben("freigabe", f"neuer Versuch für {eintrag['version']}: {grund or 'ohne Hinweis'}",
                                projekt.kennung)

    def verwerfen(self, projekt, brief):
        eintrag = self.pruefen(projekt, brief)
        _, github = self.werkzeuge(projekt)
        github("PATCH", f"/pulls/{eintrag['pr']}", {"state": "closed"})
        Stand().setzen(projekt.kennung, dict(eintrag, status="verworfen", meldung=""))
        self.tagebuch.schreiben("freigabe", f"du hast {eintrag['version']} verworfen", projekt.kennung)

    def fragen(self, projekt, brief):
        eintrag = Stand().projekt(projekt.kennung)
        if eintrag.get("status") != "nacharbeit" or eintrag.get("runde") != brief.get("runde"):
            return
        Stand().setzen(projekt.kennung, dict(eintrag, status="frage", meldung=str(brief.get("grund"))[:600]))
        self.melder.senden(f"Tower: KI braucht dich bei {projekt.titel}", str(brief.get("grund")), "high",
                           "raising_hand")


class Vorschau(Domain):
    name = "vorschau"
    commands = ("vorschau.einspielen", "vorschau.zeigen")
    CODE = Ort.VORSCHAU / "projekte"
    DATEN = Ort.VORSCHAU / "daten"
    PORTE = range(9001, 9021)
    BENUTZER = "vorschau"
    WARTEN = 90
    BAUZEIT = 1800
    UMGEBUNG = {"HOME": str(Ort.VORSCHAU), "LANG": "C.UTF-8", "TMPDIR": "/tmp",
                "PATH": f"{Ort.VORSCHAU}/.cargo/bin:{Ort.VORSCHAU}/.local/bin:/usr/local/bin:/usr/bin:/bin"}
    SCHUTZ = ("NoNewPrivileges=yes", "PrivateTmp=yes", "PrivateDevices=yes", "ProtectSystem=strict", "ProtectHome=yes",
              "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectControlGroups=yes",
              "RestrictSUIDSGID=yes", "LockPersonality=yes", f"ReadWritePaths={Ort.VORSCHAU}",
              f"InaccessiblePaths={Ort.PRUEF} {Ort.FREIGABEHEIM} {Ort.SEITENHEIM} {Ort.AUFTRAG} "
              + " ".join(f"-{pfad}" for pfad in Einstellungen.wert("gesperrt")),
              f"ReadOnlyPaths={Ort.VORSCHAUSTAND.parent}", "MemoryMax=8G", "TasksMax=1024", "CPUQuota=800%")
    EINHEIT = Path("/etc/systemd/system/werft-vorschau@.service")
    rules = (("Das Einspielen läuft als root", lambda brief: os.geteuid() == 0),
             ("Der Brief nennt ein Projekt mit GitHub-Repo", lambda brief: isinstance(brief, dict)
              and Projekt.bekannt(str(brief.get("projekt", ""))) and bool(Projekt(str(brief["projekt"])).repo)
              and not Projekt(str(brief["projekt"])).selbst))

    def __init__(self, tagebuch=None):
        self.tagebuch = tagebuch

    @staticmethod
    def stand():
        try:
            return json.loads(Ort.VORSCHAUSTAND.read_text())
        except (OSError, ValueError):
            return {}

    def merken(self, kennung, **felder):
        stand = self.stand()
        if felder.get("weg"):
            stand.pop(kennung, None)
        else:
            stand[kennung] = dict(stand.get(kennung, {}), **felder, zeit=time.time())
        Ort.VORSCHAUSTAND.parent.mkdir(mode=0o755, exist_ok=True)
        zwischen = Ort.VORSCHAUSTAND.with_suffix(".tmp")
        zwischen.write_text(json.dumps(stand, ensure_ascii=False, indent=1))
        zwischen.chmod(0o644)
        os.replace(zwischen, Ort.VORSCHAUSTAND)

    def port(self, kennung):
        stand = self.stand()
        if stand.get(kennung, {}).get("port") in self.PORTE:
            return stand[kennung]["port"]
        belegt = {eintrag.get("port") for eintrag in stand.values()}
        frei = next((port for port in self.PORTE if port not in belegt), None)
        if frei is None:
            raise RuntimeError(f"Alle {len(self.PORTE)} Vorschau-Ports sind belegt")
        return frei

    @staticmethod
    def art(ordner):
        if (ordner / "Cargo.toml").is_file() and (ordner / "src" / "main.rs").is_file():
            return "rust"
        if (ordner / "pyproject.toml").is_file() and (ordner / "main.py").is_file():
            return "python"
        if (ordner / "static" / "index.html").is_file() or (ordner / "index.html").is_file():
            return "statisch"
        return None

    @staticmethod
    def programm(ordner):
        try:
            return str(tomllib.loads((ordner / "Cargo.toml").read_text())["package"]["name"])
        except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError):
            raise RuntimeError("Cargo.toml nennt kein Paket, das sich starten lässt")

    def einheit(self):
        return "\n".join([
            "[Unit]", "Description=Werft: Vorschau von %i", "After=network-online.target", "", "[Service]",
            f"User={self.BENUTZER}", f"Group={self.BENUTZER}",
            *[f"Environment={schluessel}={wert}" for schluessel, wert in self.UMGEBUNG.items()],
            f"ExecStart={sys.executable} -B {Ort.CODE / 'strecke.py'} zeigen %i", "Restart=on-failure", "RestartSec=5",
            *self.SCHUTZ, "", "[Install]", "WantedBy=multi-user.target", ""])

    def einrichten(self):
        text = self.einheit()
        if self.EINHEIT.is_file() and self.EINHEIT.read_text() == text:
            return
        zwischen = self.EINHEIT.with_name(f".{self.EINHEIT.name}.neu")
        zwischen.write_text(text)
        zwischen.chmod(0o644)
        os.replace(zwischen, self.EINHEIT)
        self.dienst("daemon-reload")

    def als(self, befehl, ordner, zeit):
        fertig = subprocess.run(["systemd-run", "--quiet", "--wait", "--pipe", "--collect", f"--uid={self.BENUTZER}",
                                 f"--gid={self.BENUTZER}", f"--working-directory={ordner}",
                                 *[f"--property={eigenschaft}" for eigenschaft in self.SCHUTZ],
                                 *[f"--setenv={schluessel}={wert}" for schluessel, wert in self.UMGEBUNG.items()],
                                 shutil.which(befehl[0], path=self.UMGEBUNG["PATH"]) or befehl[0], *befehl[1:]],
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                                timeout=zeit)
        if fertig.returncode != 0:
            raise RuntimeError(f"{' '.join(befehl[:3])} scheiterte: {(fertig.stderr or fertig.stdout).strip()[-800:]}")
        return fertig.stdout.strip()

    def bauen(self, art, ordner):
        if art == "rust":
            self.als(["cargo", "build", "--release", "--quiet"], ordner, self.BAUZEIT)
            if not (ordner / "target" / "release" / self.programm(ordner)).is_file():
                raise RuntimeError("Nach dem Bauen fehlt das Programm")
        elif art == "python":
            self.als(["uv", "sync", "--quiet", *(["--frozen"] if (ordner / "uv.lock").is_file() else [])], ordner,
                     self.BAUZEIT)

    @staticmethod
    def antwortet(port, warten):
        ende = time.time() + warten
        while time.time() < ende:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5):
                    return True
            except urllib.error.HTTPError:
                return True
            except OSError:
                time.sleep(1)
        return False

    @staticmethod
    def dienst(*argumente):
        subprocess.run(["systemctl", *argumente], capture_output=True, timeout=120)

    def alle(self):
        self.einrichten()
        neueste = {}
        for pfad, brief in Briefkasten(Ort.VORSCHAUBRIEFE).briefe():
            pfad.unlink(missing_ok=True)
            kennung = str((brief or {}).get("projekt", ""))
            if Projektliste.KENNUNG.match(kennung):
                neueste[kennung] = brief
        for kennung, brief in neueste.items():
            if brief.get("art") == "entfernen":
                self.entfernen(kennung)
                continue
            fehlt = self.broken(brief)
            if fehlt:
                self.log(f"Vorschau {kennung} abgelehnt: {', '.join(fehlt)}")
                continue
            self.einspielen(Projekt(kennung))
        return 0

    def einspielen(self, projekt):
        kennung = projekt.kennung
        ziel, neu, alt = self.CODE / kennung, self.CODE / f"{kennung}.neu", self.CODE / f"{kennung}.alt"
        vorher = ziel.is_dir()
        try:
            port = self.port(kennung)
            self.merken(kennung, port=port, zustand="baut", meldung="")
            self.als(["mkdir", "-p", str(self.CODE), str(self.DATEN / kennung)], Ort.VORSCHAU, 60)
            shutil.rmtree(neu, ignore_errors=True)
            self.als(["git", "clone", "--quiet", "--depth", "1", f"https://github.com/{projekt.repo}.git", str(neu)],
                     self.CODE, 600)
            art = self.art(neu)
            if art is None:
                shutil.rmtree(neu, ignore_errors=True)
                self.merken(kennung, zustand="keine", art="", meldung="Kein Server und keine Seite zum Zeigen.")
                return
            self.bauen(art, neu)
            sha = self.als(["git", "-C", str(neu), "rev-parse", "--short", "HEAD"], self.CODE, 60)
            shutil.rmtree(alt, ignore_errors=True)
            if vorher:
                ziel.rename(alt)
            neu.rename(ziel)
            self.merken(kennung, art=art, programm=self.programm(ziel) if art == "rust" else "")
            self.dienst("enable", "--quiet", f"werft-vorschau@{kennung}.service")
            self.dienst("restart", f"werft-vorschau@{kennung}.service")
            if not self.antwortet(port, self.WARTEN):
                self.zurueck(kennung, ziel, alt, vorher)
                raise RuntimeError("Die neue Fassung antwortet nicht" + (", die alte läuft weiter" if vorher else ""))
            self.merken(kennung, zustand="läuft", sha=sha, meldung="")
            self.melden(f"{projekt.titel}: Vorschau läuft auf Port {port} ({sha})", kennung)
        except (RuntimeError, OSError, subprocess.SubprocessError) as fehler:
            shutil.rmtree(neu, ignore_errors=True)
            port = self.stand().get(kennung, {}).get("port")
            bereit = bool(port) and self.antwortet(port, 3)
            self.merken(kennung, zustand="läuft" if bereit else "fehler", meldung=str(fehler)[:600])
            self.melden(f"{projekt.titel}: Vorschau nicht erneuert: {fehler}", kennung)

    def zurueck(self, kennung, ziel, alt, vorher):
        if not vorher:
            return
        kaputt = self.CODE / f"{kennung}.kaputt"
        shutil.rmtree(kaputt, ignore_errors=True)
        ziel.rename(kaputt)
        alt.rename(ziel)
        self.dienst("restart", f"werft-vorschau@{kennung}.service")

    def entfernen(self, kennung):
        self.dienst("disable", "--now", f"werft-vorschau@{kennung}.service")
        for ordner in (self.CODE / kennung, self.CODE / f"{kennung}.neu", self.CODE / f"{kennung}.alt",
                       self.CODE / f"{kennung}.kaputt", self.DATEN / kennung):
            shutil.rmtree(ordner, ignore_errors=True)
        self.merken(kennung, weg=True)
        self.melden("Vorschau entfernt", kennung)

    def melden(self, text, kennung):
        if self.tagebuch:
            self.tagebuch.schreiben("vorschau", text, kennung)

    def zeigen(self, kennung):
        eintrag = self.stand().get(kennung) if Projektliste.KENNUNG.match(kennung) else None
        if not eintrag or eintrag.get("port") not in self.PORTE:
            self.log(f"Für {kennung} ist keine Vorschau eingerichtet")
            return 2
        ordner, port = self.CODE / kennung, eintrag["port"]
        umgebung = dict(os.environ, APP_HOST="0.0.0.0", APP_PORT=str(port), APP_ENV="development",
                        APP_DB=str(self.DATEN / kennung / "daten.sqlite"))
        befehle = {"rust": [str(ordner / "target" / "release" / str(eintrag.get("programm", "")))],
                   "python": ["uv", "run", "--quiet", *(["--frozen"] if (ordner / "uv.lock").is_file() else []),
                              "main.py"],
                   "statisch": [sys.executable, "-m", "http.server", str(port), "--bind", "0.0.0.0", "--directory",
                                str(ordner / "static" if (ordner / "static").is_dir() else ordner)]}
        befehl = befehle.get(eintrag.get("art"))
        if not befehl:
            self.log(f"{kennung} hat nichts zum Zeigen")
            return 2
        os.chdir(ordner)
        os.execvpe(befehl[0], befehl, umgebung)


class Einrichtung(Domain):
    name = "einrichtung"
    commands = ("einrichtung.installieren", "einrichtung.pruefen")
    PAKETE = ("git", "curl", "jq", "perl", "lsof", "openssl", "ufw", "build-essential", "pkg-config", "python3",
              "ca-certificates", "iproute2", "unzip")
    BENUTZER = (("pruef", ()), ("seite", ()), ("freigabe", ("pruef",)), ("vorschau", ()))
    ORDNER = (
        (Ort.PRUEF, "pruef", "pruef", 0o750), (Ort.PROJEKTE, "pruef", "pruef", 0o775),
        (Ort.STRECKE, "pruef", "pruef", 0o755), (Ort.BERICHTE, "pruef", "pruef", 0o775),
        (Ort.KI, "pruef", "pruef", 0o775),
        (Ort.PRUEF / ".claude", "pruef", "pruef", 0o775),
        (Ort.SEITENHEIM, "seite", "seite", 0o755), (Ort.TLS, "seite", "seite", 0o700),
        (Ort.FREIGABEHEIM, "freigabe", "freigabe", 0o700), (Ort.ARBEIT, "freigabe", "freigabe", 0o700),
        (Ort.FREIGABEHEIM / ".config", "freigabe", "freigabe", 0o700), (Ort.TRESOR, "freigabe", "freigabe", 0o700),
        (Ort.AUFTRAG, "freigabe", "freigabe", 0o755), (Ort.AKTUALISIERUNG, "freigabe", "freigabe", 0o755),
        (Ort.PAKETE, "freigabe", "freigabe", 0o755), (Ort.ENTSCHEIDUNGEN, "freigabe", "seite", 0o2770),
        (Ort.SCHLUESSELBRIEFE, "root", "seite", 0o730), (Ort.VORSCHLAEGE, "freigabe", "pruef", 0o2770),
        (Ort.WUENSCHE, "seite", "pruef", 0o2770), (Ort.VORSCHAUBRIEFE, "freigabe", "seite", 0o2770),
        (Ort.VORSCHAU, "vorschau", "vorschau", 0o755), (Ort.VORSCHAU / "projekte", "vorschau", "vorschau", 0o755),
        (Ort.VORSCHAU / "daten", "vorschau", "vorschau", 0o755), (Ort.VORSCHAUSTAND.parent, "root", "root", 0o755),
        (Ort.CLAUDE.parent, "root", "root", 0o755), (Einstellungen.DATEI.parent, "root", "root", 0o755),
    )
    ZIEL = Path("/opt/strecke")
    WEG = ("systemd", "tower-pruef", "__pycache__", ".DS_Store")
    NODE = "v24.20.0"
    PNPM = "11.24.0"
    RUST = {"pruef": ("--profile", "default"), "freigabe": ("--profile", "minimal"),
            "vorschau": ("--profile", "minimal")}
    STARTEN = ("pruef-seite.service", "pruef-lauf.timer", "pruef-nacharbeit.path", "pruef-wunsch.path",
               "freigabe.path", "freigabe.timer", "tresor.path", "console.path", "console.timer", "werft-update.path",
               "werft-vorschau-bau.path")
    PORTE = ("22", "443", "9001:9020")
    GESCHUETZT = ("pruef-lauf.service", "pruef-nacharbeit.service", "pruef-seite.service", "freigabe.service",
                  "tresor.service", "console.service")
    rules = (("Die Einrichtung läuft als root", lambda fall: os.geteuid() == 0),
             ("Der Rechner läuft mit Ubuntu", lambda fall: Path("/etc/os-release").is_file()
             and "ubuntu" in Path("/etc/os-release").read_text().lower()),
             ("Python ist mindestens 3.12", lambda fall: sys.version_info >= (3, 12)))

    def schritte(self):
        return (
            ("Systempakete", self.pakete_fehlen, self.pakete),
            ("Benutzer pruef, seite, freigabe, vorschau", self.benutzer_fehlen, self.benutzer),
            ("Ordner und Rechte unter /srv", self.ordner_falsch, self.ordner),
            ("Einstellungen dieses Rechners", lambda: not Einstellungen.DATEI.is_file(), self.einstellungen),
            ("Programm der Werft nach /opt/strecke", self.code_anders, self.code),
            ("Rust für pruef, freigabe, vorschau", self.rust_fehlt, self.rust),
            ("uv für pruef und vorschau", self.uv_fehlt, self.uv),
            ("Node, pnpm, pyright und Playwright für pruef", self.node_fehlt, self.node),
            ("Claude Code als KI-Werkzeug", self.claude_alt, self.claude),
            ("Startpaket mit Gesetzen und Riegeln", lambda: not (Startpaket.ZIEL / "CLAUDE.md").is_file(),
             self.startpaket),
            ("Dienste der Werft", self.einheiten_anders, self.einheiten),
            ("Firewall für Seite, Vorschau und SSH aus dem Heimnetz", self.firewall_fehlt, self.firewall),
        )

    @staticmethod
    def befehl(befehl, zeit=1800, umgebung=None, pruefen=True):
        fertig = subprocess.run(befehl, capture_output=True, text=True, errors="replace", timeout=zeit,
                                env={**os.environ, **(umgebung or {})}, stdin=subprocess.DEVNULL)
        if pruefen and fertig.returncode != 0:
            raise RuntimeError(f"{' '.join(befehl[:4])} scheiterte: {(fertig.stderr or fertig.stdout).strip()[-800:]}")
        return fertig

    def als(self, benutzer, skript, zeit=3600):
        heim = f"/srv/{benutzer}"
        return self.befehl(["runuser", "-u", benutzer, "--", "env", "-i", f"HOME={heim}", "TMPDIR=/tmp",
                            "LANG=C.UTF-8", f"PATH={heim}/.cargo/bin:{heim}/.local/bin:{self.knoten(heim)}:/usr/bin:/bin",
                            "sh", "-c", skript], zeit)

    def knoten(self, heim):
        return f"{heim}/.nvm/versions/node/{self.NODE}/bin"

    def ausfuehren(self, nur_pruefen):
        fehlt = self.broken(None)
        if fehlt:
            print(f"Abbruch: {', '.join(fehlt)}")
            return 2
        offen = 0
        for titel, noetig, tun in self.schritte():
            if not noetig():
                print(f"- {titel}: fertig")
                continue
            offen += 1
            if nur_pruefen:
                print(f"- {titel}: fehlt")
                continue
            print(f"- {titel}: wird eingerichtet …", flush=True)
            tun()
            print(f"  {titel}: fertig", flush=True)
        if nur_pruefen:
            print(f"{offen} Schritte offen" if offen else "Alles eingerichtet")
            return 1 if offen else 0
        print(f"Die Werft läuft: https://{Einstellungen.wert('adresse')}  Schlüssel trägst du dort im Tresor ein.")
        return 0

    def pakete_fehlen(self):
        return any(self.befehl(["dpkg", "-s", paket], pruefen=False).returncode for paket in self.PAKETE)

    def pakete(self):
        umgebung = {"DEBIAN_FRONTEND": "noninteractive"}
        self.befehl(["apt-get", "update", "-q"], umgebung=umgebung)
        self.befehl(["apt-get", "install", "-y", "-q", *self.PAKETE], umgebung=umgebung)

    def benutzer_fehlen(self):
        for name, gruppen in self.BENUTZER:
            if self.befehl(["id", "-nG", name], pruefen=False).returncode:
                return True
            if not set(gruppen) <= set(self.befehl(["id", "-nG", name]).stdout.split()):
                return True
        return False

    def benutzer(self):
        for name, gruppen in self.BENUTZER:
            if self.befehl(["id", name], pruefen=False).returncode:
                self.befehl(["useradd", "--system", "--home-dir", f"/srv/{name}", "--create-home", "--shell",
                             "/usr/sbin/nologin", name])
        for name, gruppen in self.BENUTZER:
            for gruppe in gruppen:
                self.befehl(["usermod", "-aG", gruppe, name])

    def ordner_falsch(self):
        for pfad, besitzer, gruppe, modus in self.ORDNER:
            if not pfad.is_dir():
                return True
            stand = pfad.stat()
            if (pfad.owner(), pfad.group(), stand.st_mode & 0o7777) != (besitzer, gruppe, modus):
                return True
        return False

    def ordner(self):
        for pfad, besitzer, gruppe, modus in self.ORDNER:
            pfad.mkdir(parents=True, exist_ok=True)
            shutil.chown(pfad, besitzer, gruppe)
            pfad.chmod(modus)

    def einstellungen(self):
        daten = Einstellungen.erkennen()
        zwischen = Einstellungen.DATEI.with_suffix(".neu")
        zwischen.write_text(json.dumps(daten, ensure_ascii=False, indent=1))
        zwischen.chmod(0o644)
        os.replace(zwischen, Einstellungen.DATEI)
        Einstellungen._daten = None

    def dateien(self, wurzel):
        return {pfad.relative_to(wurzel): pfad for pfad in wurzel.rglob("*")
                if pfad.is_file() and not set(pfad.relative_to(wurzel).parts) & set(self.WEG)}

    def code_anders(self):
        if Ort.CODE == self.ZIEL:
            return False
        neu, alt = self.dateien(Ort.CODE), self.dateien(self.ZIEL) if self.ZIEL.is_dir() else {}
        return neu.keys() != alt.keys() or any(neu[name].read_bytes() != alt[name].read_bytes() for name in neu)

    def code(self):
        zwischen = self.ZIEL.with_name("strecke.einrichtung")
        shutil.rmtree(zwischen, ignore_errors=True)
        shutil.copytree(Ort.CODE, zwischen, ignore=shutil.ignore_patterns(*self.WEG))
        for pfad in [zwischen, *zwischen.rglob("*")]:
            shutil.chown(pfad, "root", "root")
            pfad.chmod(0o755 if pfad.is_dir() else 0o644)
        alt = self.ZIEL.with_name("strecke.alt")
        shutil.rmtree(alt, ignore_errors=True)
        if self.ZIEL.is_dir():
            self.ZIEL.rename(alt)
        zwischen.rename(self.ZIEL)

    def rust_fehlt(self):
        return not all(Path(f"/srv/{name}/.cargo/bin/cargo").is_file() for name in self.RUST) or \
            not Path("/srv/pruef/.cargo/bin/cargo-miri").is_file()

    def rust(self):
        for name, profil in self.RUST.items():
            if not Path(f"/srv/{name}/.cargo/bin/cargo").is_file():
                self.als(name, "curl --proto =https --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path "
                               + " ".join(profil))
        self.als("pruef", "rustup toolchain install nightly --profile minimal --component miri,rust-src "
                          "&& rustup target add wasm32-unknown-unknown")

    def uv_fehlt(self):
        return not all(Path(f"/srv/{name}/.local/bin/uv").is_file() for name in ("pruef", "vorschau"))

    def uv(self):
        for name in ("pruef", "vorschau"):
            if not Path(f"/srv/{name}/.local/bin/uv").is_file():
                self.als(name, "curl -LsSf https://astral.sh/uv/install.sh | env UV_NO_MODIFY_PATH=1 sh")

    def node_fehlt(self):
        return not Path(self.knoten("/srv/pruef"), "pnpm").is_file() or \
            not Path("/srv/pruef/.local/bin/pyright").is_file()

    def node(self):
        self.als("pruef", "curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh | PROFILE=/dev/null bash"
                          f" && . $HOME/.nvm/nvm.sh && nvm install {self.NODE.lstrip('v')} && corepack enable"
                          f" && corepack prepare pnpm@{self.PNPM} --activate")
        self.als("pruef", "uv tool install pyright && pnpm dlx playwright@1 install chromium-headless-shell")
        pnpm = Path(self.knoten("/srv/pruef"), "pnpm")
        self.befehl([str(pnpm), "dlx", "playwright@1", "install-deps", "chromium"],
                    umgebung={"PATH": f"{self.knoten('/srv/pruef')}:/usr/bin:/bin", "HOME": "/root"}, pruefen=False)

    KI_FRISCH = 7 * 86400

    @classmethod
    def claude_alt(cls, ziel=None):
        ziel = ziel or Ort.CLAUDE
        try:
            return time.time() - ziel.stat().st_mtime > cls.KI_FRISCH
        except OSError:
            return True

    def claude(self):
        heim = Path("/root/werft-claude")
        neu = Ort.CLAUDE.with_name("claude.neu")
        shutil.rmtree(heim, ignore_errors=True)
        heim.mkdir(mode=0o700)
        try:
            self.befehl(["sh", "-c", "curl -fsSL https://claude.ai/install.sh | bash"],
                        umgebung={"HOME": str(heim), "CLAUDE_INSTALL_ALLOW_SUDO": "1"})
            programm = (heim / ".local" / "bin" / "claude").resolve(strict=True)
            shutil.copy(programm, neu)
            neu.chmod(0o755)
            fassung = self.befehl([str(neu), "--version"], zeit=60, umgebung={"HOME": str(heim)}).stdout.strip()
            os.replace(neu, Ort.CLAUDE)
            self.log(f"Claude Code aufgefrischt: {fassung}")
        finally:
            neu.unlink(missing_ok=True)
            shutil.rmtree(heim, ignore_errors=True)

    def auffrischen(self):
        if not self.claude_alt():
            return
        try:
            self.claude()
        except (RuntimeError, OSError, subprocess.SubprocessError) as fehler:
            self.log(f"Claude Code nicht aufgefrischt, die alte Fassung bleibt: {fehler}")

    def startpaket(self):
        quelle = Path("/root/werft-startpaket")
        shutil.rmtree(quelle, ignore_errors=True)
        try:
            self.befehl(["git", "clone", "--quiet", "--depth", "1", Einstellungen.wert("startpaket"), str(quelle)])
            Startpaket().einrichten(quelle)
        finally:
            shutil.rmtree(quelle, ignore_errors=True)

    def einheiten_anders(self):
        ordner = Path("/etc/systemd/system")
        for datei in sorted((Ort.CODE / "systemd").glob("*.*")):
            ziel = ordner / datei.name
            if not ziel.is_file() or ziel.read_bytes() != datei.read_bytes():
                return True
        if any(not datei.is_file() or datei.read_text() != inhalt for datei, inhalt in self.sperren()):
            return True
        aktiv = self.befehl(["systemctl", "is-enabled", *self.STARTEN], pruefen=False).stdout.split()
        return aktiv != ["enabled"] * len(self.STARTEN)

    def einheiten(self):
        for datei in sorted((Ort.CODE / "systemd").glob("*.*")):
            ziel = Path("/etc/systemd/system") / datei.name
            shutil.copyfile(datei, ziel)
            ziel.chmod(0o644)
        for datei, inhalt in self.sperren():
            datei.parent.mkdir(mode=0o755, exist_ok=True)
            datei.write_text(inhalt)
            datei.chmod(0o644)
        Vorschau().einrichten()
        self.befehl(["systemctl", "daemon-reload"])
        self.befehl(["systemctl", "enable", "--now", *self.STARTEN])

    def sperren(self):
        pfade = " ".join(f"-{pfad}" for pfad in Einstellungen.wert("gesperrt"))
        inhalt = f"[Service]\nInaccessiblePaths={pfade}\n" if pfade else "[Service]\n"
        return [(Path("/etc/systemd/system") / f"{einheit}.d" / "werft-sperre.conf", inhalt)
                for einheit in self.GESCHUETZT]

    def firewall_fehlt(self):
        stand = self.befehl(["ufw", "status"], pruefen=False).stdout
        return "Status: active" not in stand or any(
            not any(port in zeile and netz in zeile for zeile in stand.splitlines())
            for port in self.PORTE for netz in Einstellungen.wert("netze"))

    def firewall(self):
        for netz in Einstellungen.wert("netze"):
            for port in self.PORTE:
                self.befehl(["ufw", "allow", "from", netz, "to", "any", "port", port, "proto", "tcp",
                             "comment", f"werft {port}"])
        if "Status: active" not in self.befehl(["ufw", "status"]).stdout:
            self.befehl(["ufw", "--force", "enable"])


class Aktualisierung(Domain):
    name = "aktualisierung"
    commands = ("aktualisierung.einspielen",)
    ZIEL = Path("/opt/strecke")
    NEU = Path("/opt/strecke.neu")
    ALT = Path("/opt/strecke.alt")
    PROBE = 8443
    WARTEN = 45
    WEG = ("systemd", "tower-pruef")
    SEITEN = ("/api/status", "/", "/app.js", "/styles.css")
    rules = (("Das Einspielen läuft als root", lambda brief: os.geteuid() == 0),
             ("Der Brief nennt ein Paket der Werft", lambda brief: isinstance(brief, dict)
              and re.fullmatch(r"[0-9-]+-[0-9a-f]{12}\.tar", str(brief.get("paket", ""))) is not None
              and Projekt.bekannt(str(brief.get("projekt", ""))) and Projekt(str(brief["projekt"])).selbst))

    def __init__(self, tagebuch, melder):
        self.tagebuch, self.melder = tagebuch, melder

    def alle(self):
        briefe = list(Briefkasten(Ort.AKTUALISIERUNG).briefe())
        for alt in Ort.PAKETE.glob("*.tar"):
            if alt.stat().st_mtime < time.time() - 86400:
                alt.unlink(missing_ok=True)
        for pfad, brief in briefe[:-1]:
            self.wegraeumen(pfad, brief)
        if briefe:
            pfad, brief = briefe[-1]
            try:
                fehlt = self.broken(brief)
                if fehlt:
                    self.log(f"Brief {pfad.name} abgelehnt: {', '.join(fehlt)}")
                else:
                    self.einspielen(brief)
            finally:
                self.wegraeumen(pfad, brief)
        Einrichtung().auffrischen()
        return 0

    @staticmethod
    def wegraeumen(pfad, brief):
        if isinstance(brief, dict) and re.fullmatch(r"[0-9-]+-[0-9a-f]{12}\.tar", str(brief.get("paket", ""))):
            (Ort.PAKETE / brief["paket"]).unlink(missing_ok=True)
        pfad.unlink(missing_ok=True)

    def einspielen(self, brief):
        projekt = Projekt(brief["projekt"])
        eintrag = Stand().projekt(projekt.kennung)
        try:
            self.auspacken(Ort.PAKETE / brief["paket"])
            self.probe()
            self.umschalten()
        except (RuntimeError, OSError, subprocess.SubprocessError, tarfile.TarError) as fehler:
            self.ende(projekt, eintrag, brief, False, str(fehler))
            return
        self.ende(projekt, eintrag, brief, True, "")

    def auspacken(self, datei):
        zwischen = self.NEU.with_name("strecke.paket")
        for ordner in (zwischen, self.NEU):
            shutil.rmtree(ordner, ignore_errors=True)
        zwischen.mkdir(mode=0o755)
        with tarfile.open(fileobj=io.BytesIO(datei.read_bytes())) as paket:
            paket.extractall(zwischen, filter="data")
        quelle = zwischen / "strecke"
        if not (quelle / "strecke.py").is_file():
            raise RuntimeError("Im Paket fehlt strecke/strecke.py")
        for name in self.WEG:
            ziel = quelle / name
            if ziel.is_dir():
                shutil.rmtree(ziel)
            else:
                ziel.unlink(missing_ok=True)
        quelle.rename(self.NEU)
        shutil.rmtree(zwischen, ignore_errors=True)
        for pfad in [self.NEU, *self.NEU.rglob("*")]:
            pfad.chmod(0o755 if pfad.is_dir() else 0o644)
        fertig = subprocess.run([sys.executable, "-m", "compileall", "-q", str(self.NEU)], capture_output=True,
                                text=True, errors="replace", timeout=120,
                                env=dict(os.environ, PYTHONPYCACHEPREFIX="/tmp/werft-pycache"))
        if fertig.returncode != 0:
            raise RuntimeError(f"Die neue Fassung lässt sich nicht übersetzen: {fertig.stdout[-600:]}")

    def probe(self):
        befehl = ["runuser", "-u", "seite", "--", "env", "HOME=/srv/seite", f"WERFT_PORT={self.PROBE}",
                  "PATH=/usr/local/bin:/usr/bin:/bin", sys.executable, "-B", str(self.NEU / "strecke.py"), "seite"]
        prozess = subprocess.Popen(befehl, cwd=self.NEU, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   start_new_session=True)
        try:
            bereit = self.antwortet(self.PROBE, prozess)
        finally:
            try:
                os.killpg(prozess.pid, 15)
                prozess.wait(10)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                os.killpg(prozess.pid, 9)
        if not bereit:
            raise RuntimeError("Die neue Werft antwortet im Probelauf nicht. Die alte läuft unverändert weiter")

    def antwortet(self, port, prozess=None):
        kontext = ssl.create_default_context()
        kontext.check_hostname = False
        kontext.verify_mode = ssl.CERT_NONE
        ende = time.time() + self.WARTEN
        while time.time() < ende:
            if prozess is not None and prozess.poll() is not None:
                return False
            try:
                for pfad in self.SEITEN:
                    with urllib.request.urlopen(f"https://127.0.0.1:{port}{pfad}", context=kontext, timeout=5) as antwort:
                        inhalt = antwort.read()
                    if pfad == "/api/status":
                        json.loads(inhalt)["projekte"]
                return True
            except (OSError, ValueError, KeyError):
                time.sleep(1)
        return False

    def umschalten(self):
        shutil.rmtree(self.ALT, ignore_errors=True)
        self.ZIEL.rename(self.ALT)
        self.NEU.rename(self.ZIEL)
        self.neustart()
        if self.antwortet(Ort.PORT):
            return
        self.ZIEL.rename(self.NEU)
        self.ALT.rename(self.ZIEL)
        self.neustart()
        raise RuntimeError("Die neue Werft lief nach dem Umschalten nicht. Die alte Fassung läuft wieder")

    @staticmethod
    def neustart():
        subprocess.run(["systemctl", "restart", "pruef-seite.service"], capture_output=True, timeout=90)

    def ende(self, projekt, eintrag, brief, ok, grund):
        version = str(brief.get("version") or eintrag.get("version") or "")
        if eintrag:
            Stand().setzen(projekt.kennung, dict(eintrag, status="veröffentlicht" if ok else "verworfen",
                                                 meldung=grund[:600]))
            shutil.chown(Ort.STAND, "freigabe", "freigabe")
        text = (f"{projekt.titel} {version} läuft jetzt auf dem Tower" if ok
                else f"{projekt.titel} {version} nicht eingespielt: {grund}")
        self.tagebuch.schreiben("freigabe", text, projekt.kennung)
        self.melder.senden(f"Werft: {projekt.titel} {version} {'eingespielt' if ok else 'nicht eingespielt'}", text,
                           "default", "tada" if ok else "warning")
        Freigabe.zurueckmelden(projekt, dict(eintrag, version=version), ok, grund)


class Tower(Domain):
    name = "tower"
    DIENSTE = (
        ("pruef-lauf.timer", "Prüfstrecke"),
        ("pruef-nacharbeit.path", "Nacharbeit"),
        ("freigabe.path", "Briefträger"),
        ("tresor.path", "Tresor"),
        ("console.timer", "Console-Abfrage"),
        ("pruef-seite.service", "Diese Seite"),
        ("werft-update.path", "Selbst-Update"),
        ("werft-vorschau-bau.path", "Vorschau"),
    ) + tuple((str(einheit), str(titel)) for einheit, titel in Einstellungen.wert("dienste"))

    def zahlen(self):
        werte = {}
        for zeile in Path("/proc/meminfo").read_text().splitlines():
            schluessel, _, rest = zeile.partition(":")
            werte[schluessel] = int(rest.split()[0]) * 1024
        daten, system = shutil.disk_usage("/srv"), shutil.disk_usage("/")
        return {
            "laeuft": float(Path("/proc/uptime").read_text().split()[0]),
            "last": Path("/proc/loadavg").read_text().split()[0],
            "kerne": os.cpu_count(),
            "ram_frei": werte.get("MemAvailable", 0),
            "ram_gesamt": werte.get("MemTotal", 0),
            "daten_frei": daten.free,
            "daten_gesamt": daten.total,
            "ssd_frei": system.free,
            "ssd_gesamt": system.total,
            "temp": self.temperatur(),
        }

    FUEHLER = ("k10temp", "coretemp", "zenpower")

    def temperatur(self):
        for ordner in sorted(Path("/sys/class/hwmon").glob("hwmon*")):
            try:
                if (ordner / "name").read_text().strip() in self.FUEHLER:
                    return int((ordner / "temp1_input").read_text()) / 1000
            except (OSError, ValueError):
                continue
        return None

    def dienste(self):
        einheiten = [einheit for einheit, _ in self.DIENSTE]
        try:
            antwort = subprocess.run(["systemctl", "is-active", *einheiten], capture_output=True, text=True, errors="replace",
                                     timeout=5).stdout.split()
        except (OSError, subprocess.TimeoutExpired):
            antwort = []
        antwort += ["unbekannt"] * (len(einheiten) - len(antwort))
        return [(titel, zustand) for (_, titel), zustand in zip(self.DIENSTE, antwort)]

    TAETIGKEITEN = (
        ("strecke.py lauf", "Prüflauf aller Projekte"),
        ("strecke.py nacharbeit", "Nacharbeit nach einer Ablehnung"),
        ("claude -p", "KI {modell} arbeitet{ort}"),
        ("pruefung.py", "Teststeuerung läuft{ort}"),
        ("miri", "Miri prüft{ort}"),
        ("fuzz", "Fuzzing läuft{ort}"),
        ("cargo test", "Tests laufen{ort}"),
        ("clippy", "Clippy läuft{ort}"),
    )
    KOPIE = re.compile(r"/srv/pruef/ki/([a-z0-9-]+)")
    MODELL = re.compile(r"--model (\w+)")

    def arbeit(self):
        try:
            zeilen = subprocess.run(["ps", "-u", "pruef", "-o", "etimes=,args="], capture_output=True, text=True, errors="replace",
                                    timeout=5).stdout.splitlines()
        except (OSError, subprocess.TimeoutExpired):
            return []
        gefunden = {}
        for zeile in zeilen:
            sekunden, _, befehl = zeile.strip().partition(" ")
            for muster, text in self.TAETIGKEITEN:
                if muster not in befehl:
                    continue
                modell = self.MODELL.search(befehl)
                kopie = self.KOPIE.search(befehl)
                was = text.format(modell=modell.group(1).capitalize() if modell else "",
                                  ort=f" in der Kopie {kopie.group(1)}" if kopie else "")
                gefunden[was] = max(gefunden.get(was, 0), int(sekunden) if sekunden.isdigit() else 0)
                break
        return [{"was": was, "sekunden": sekunden} for was, sekunden in gefunden.items()]

    def naechster_lauf(self):
        try:
            wert = subprocess.run(["systemctl", "show", "pruef-lauf.timer", "-p", "NextElapseUSecRealtime",
                                   "--value", "--timestamp=unix"], capture_output=True, text=True, errors="replace",
                                  timeout=5).stdout.strip()
            return float(wert.lstrip("@")) if wert.lstrip("@").replace(".", "").isdigit() else None
        except (OSError, subprocess.TimeoutExpired):
            return None


class Seite(Interface):
    name = "seite"
    BERICHT = re.compile(r"^/api/bericht/([a-z0-9-]+)$")
    DATEIEN = {
        "/app.js": ("app.js", "text/javascript; charset=utf-8"),
        "/styles.css": ("styles.css", "text/css; charset=utf-8"),
        "/favicon.svg": ("favicon.svg", "image/svg+xml"),
        "/sprache/rust.svg": ("sprache/rust.svg", "image/svg+xml"),
        "/sprache/python.svg": ("sprache/python.svg", "image/svg+xml"),
        "/favicon.ico": ("icons/favicon.ico", "image/x-icon"),
        "/icons/apple-touch-icon.png": ("icons/apple-touch-icon.png", "image/png"),
        "/icons/android-chrome-192x192.png": ("icons/android-chrome-192x192.png", "image/png"),
        "/icons/android-chrome-512x512.png": ("icons/android-chrome-512x512.png", "image/png"),
        "/icons/maskable-icon-512x512.png": ("icons/maskable-icon-512x512.png", "image/png"),
        "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json"),
        "/tower-ca.crt": (str(Ort.TLS / "ca.crt"), "application/x-x509-ca-cert"),
    }
    JSON = "application/json; charset=utf-8"

    def __init__(self, tower, uhr, tagebuch, gespraech):
        self.tower, self.uhr, self.tagebuch, self.gespraech = tower, uhr, tagebuch, gespraech
        self.routen = {
            "/api/chat": ("ki.fragen", self.chat),
            "/api/chat/neu": ("ki.neu", self.neues_gespraech),
            "/api/aktion": ("ki.aktion", self.aktion),
            "/api/auftrag": ("auftrag.geben", self.auftrag),
            "/api/auftrag/abbrechen": ("auftrag.abbrechen", self.abbrechen),
            "/api/regeln": ("regeln.verbessern", self.regeln_wunsch),
            "/api/regeln/uebernehmen": ("regeln.uebernehmen", self.regeln_wunsch),
            "/api/regeln/verwerfen": ("regeln.verwerfen", self.regeln_wunsch),
            "/api/regeln/speichern": ("regeln.speichern", self.regeln_wunsch),
            "/api/regeln/auslagern": ("regeln.auslagern", self.regeln_wunsch),
            "/api/regeln/helfer": ("regeln.helfen", self.regeln_helfer),
            "/api/regeln/ordnen": ("regeln.ordnen", self.regeln_wunsch),
            "/api/moment": ("moment.aufnehmen", self.moment_wunsch),
            "/api/auftrag/bauen": ("auftrag.bauen", self.auftrag_entscheiden),
            "/api/auftrag/verwerfen": ("auftrag.verwerfen", self.auftrag_entscheiden),
            "/api/roadmap": ("roadmap.pflegen", self.einfach_wunsch),
            "/api/chronik": ("chronik.einrichten", self.einfach_wunsch),
            "/api/anweisung": ("anweisung.merken", self.merken),
            "/api/anweisung/loeschen": ("anweisung.loeschen", self.loeschen),
            "/api/entscheidung": ("freigabe.entscheiden", self.entscheiden),
            "/api/tresor": ("tresor.hineinlegen", self.hineinlegen),
            "/api/projekt": ("projekt.anlegen", self.anlegen),
            "/api/projekt/entfernen": ("projekt.entfernen", self.entfernen),
            "/api/projekt/pruefen": ("projekt.pruefen", self.vorpruefen),
            "/api/projekt/aendern": ("projekt.aendern", self.aendern),
            "/api/budget": ("kasse.budget", self.budget),
        }

    @property
    def commands(self):
        return tuple(befehl for befehl, _ in self.routen.values())

    def annehmen(self, pfad, daten):
        if pfad not in self.routen:
            return 404, self.fehler("not_found", "Unbekannte Anfrage.")
        befehl, ausfuehren = self.routen[pfad]
        self.log(befehl)
        status, antwort = ausfuehren(daten)
        return status, json.dumps(antwort, ensure_ascii=False).encode()

    @staticmethod
    def problem(code, text):
        return {"error": {"code": code, "message": text}}

    CHAT_OHNE = ("regeln", "einrichtung", "moment", "roadmap", "erledigt", "kostenbuch")

    def chat(self, daten):
        frage = str(daten.get("text") or "")
        fehlt = self.gespraech.broken(frage)
        if fehlt:
            return 422, self.problem("invalid", f"{fehlt[0]}.")
        lage = self.lage()
        for projekt in lage.get("projekte", []):
            for schluessel in self.CHAT_OHNE:
                projekt.pop(schluessel, None)
        arbeit = lage["ki"].pop("arbeitet_gerade")
        ergebnis, grund = self.gespraech.fragen(frage, json.dumps(lage, ensure_ascii=False), arbeit)
        if grund:
            return 503, self.problem("ki", grund)
        return 200, ergebnis

    def auftrag(self, daten):
        text, kennung = str(daten.get("text") or "").strip(), str(daten.get("projekt") or "")
        if not Projekt.bekannt(kennung):
            return 422, self.problem("invalid", "Dieses Projekt gibt es nicht.")
        if not 10 <= len(text) <= 2000:
            return 422, self.problem("invalid", "Beschreibe den Auftrag in 10 bis 2000 Zeichen.")
        status = Zustand().projekt(kennung).get("auftrag", {}).get("status")
        if status in Lauf.AKTIV:
            return 409, self.problem("busy", "Es läuft schon ein Auftrag. Der nächste geht, wenn er fertig ist.")
        if status == "prüft" and time.time() - float(Zustand().projekt(kennung)["auftrag"].get("zeit") or 0) < self.HAENGT:
            return 409, self.problem("busy", "Die Einschätzung läuft noch. Gleich ist sie fertig.")
        Briefkasten(Ort.WUENSCHE).einwerfen({"art": "bauen", "projekt": kennung, "text": text})
        self.tagebuch.schreiben("entscheidung", f"du hast beauftragt: {text[:160]}", kennung)
        return 200, {"ok": True}

    def regeln_helfer(self, daten):
        kennung, frage = str(daten.get("projekt") or ""), str(daten.get("text") or "")
        if not Projekt.bekannt(kennung):
            return 404, self.problem("not_found", "Dieses Projekt gibt es nicht.")
        helfer = RegelHelfer(self.gespraech.ki)
        fehlt = helfer.broken(frage)
        if fehlt:
            return 422, self.problem("invalid", f"{fehlt[0]}.")
        verlauf = daten.get("verlauf") if isinstance(daten.get("verlauf"), list) else []
        verlauf = "\n".join(f"{'Mensch' if eintrag.get('wer') == 'du' else 'Helfer'}: {str(eintrag.get('text', ''))[:500]}"
                            for eintrag in verlauf[-6:] if isinstance(eintrag, dict))
        ergebnis, grund = helfer.helfen(Projekt(kennung), frage, verlauf)
        if grund:
            return 503, self.problem("ki", grund)
        return 200, ergebnis

    def regeln_wunsch(self, daten):
        kennung, art = str(daten.get("projekt") or ""), str(daten.get("art") or "")
        if not Projekt.bekannt(kennung) or art not in ("regeln", "regeln-uebernehmen", "regeln-verwerfen",
                                                       "regeln-speichern", "regeln-auslagern", "regeln-ordnen"):
            return 422, self.problem("invalid", "Diese Anfrage gibt es nicht.")
        text = str(daten.get("text") or "").strip()
        if art == "regeln-ordnen":
            art = "regeln"
            daten = dict(daten, hinweis=(
                "Baue die CLAUDE.md in das feste Tower-System um. Sie hat danach genau diese Abschnitte in dieser "
                "Reihenfolge, jeweils als Überschrift mit ##: "
                + "; ".join(f"{titel} ({hilfe})" for titel, _, hilfe in RegelHelfer.KAESTEN)
                + ". Jede Regel ist eine eigene Zeile mit \"- \" am Anfang, ein klarer Satz. Behalte jede bestehende "
                "Regel und jede Wächter-Angabe, sortiere sie nur in den passenden Kasten, fasse doppelte zusammen. "
                "Nichts erfinden."))
        if len(text) > KiHilfe.GROESSE or (art == "regeln-speichern" and len(text) < 20):
            return 422, self.problem("invalid", "Die CLAUDE.md ist leer oder zu lang.")
        Briefkasten(Ort.WUENSCHE).einwerfen({"art": art, "projekt": kennung, "text": text,
                                             "hinweis": str(daten.get("hinweis") or "").strip()[:2000]})
        texte = {"regeln": "du lässt die CLAUDE.md von Sonnet prüfen und ins Tower-System einsortieren",
                 "regeln-uebernehmen": "du übernimmst die neue CLAUDE.md",
                 "regeln-verwerfen": "du verwirfst den Vorschlag für die CLAUDE.md",
                 "regeln-speichern": "du speicherst deine bearbeitete CLAUDE.md",
                 "regeln-auslagern": "du nimmst die CLAUDE.md aus GitHub, sie liegt nur noch auf dem Tower"}
        self.tagebuch.schreiben("entscheidung", texte[art], kennung)
        return 200, {"ok": True}

    HAENGT = 50 * 60

    def vorschau(self, projekt):
        eintrag = Vorschau.stand().get(projekt.kennung, {})
        return {"port": eintrag.get("port"), "zustand": eintrag.get("zustand", ""), "meldung": eintrag.get("meldung", ""),
                "sha": eintrag.get("sha", ""), "zeit": self.uhr.text(eintrag.get("zeit"))} if eintrag else None

    def veroeffentlichung(self, projekt):
        eintrag = Stand().projekt(projekt.kennung)
        if not eintrag:
            return None
        return {"status": eintrag.get("status", ""), "version": eintrag.get("version", ""),
                "paket": eintrag.get("paket", True), "titel": eintrag.get("titel", ""), "url": eintrag.get("url", ""),
                "meldung": eintrag.get("meldung", ""), "zeit": self.uhr.text(eintrag.get("zeit"))}

    def haengt(self, daten):
        if daten.get("status") == "läuft" and time.time() - float(daten.get("beginn") or 0) > self.HAENGT:
            return dict(daten, status="gescheitert", grund="Abgebrochen, es kam nach 50 Minuten kein Ergebnis.")
        return daten

    def roadmap_sicht(self, projekt):
        daten = self.haengt(Roadmap.lesen(projekt.kennung))
        if not daten:
            return {"status": "leer"}
        return dict(daten, zeit=self.uhr.text(daten.get("zeit")))

    def moment_sicht(self, projekt):
        daten = self.haengt(Momentaufnahme.lesen(projekt.kennung))
        if not daten:
            return {"status": "leer"}
        git = (daten.get("fakten") or {}).get("git") or {}
        return dict(daten, zeit=self.uhr.text(daten.get("zeit")), bild_zeit=self.uhr.text(daten.get("bild_zeit")),
                    fortschritt=Momentaufnahme.fortschritt(projekt.kennung, daten),
                    fakten=dict(daten.get("fakten") or {}, git=dict(git, zeit=self.uhr.text(git.get("zeit")))))

    def auftrag_entscheiden(self, daten):
        kennung, art = str(daten.get("projekt") or ""), str(daten.get("art") or "")
        if not Projekt.bekannt(kennung) or art not in ("auftrag-bauen", "auftrag-verwerfen"):
            return 422, self.problem("invalid", "Diese Anfrage gibt es nicht.")
        if Zustand().projekt(kennung).get("auftrag", {}).get("status") != "eingeschätzt":
            return 409, self.problem("busy", "Es wartet kein eingeschätzter Auftrag.")
        regeln = bool(daten.get("regeln"))
        Briefkasten(Ort.WUENSCHE).einwerfen({"art": art, "projekt": kennung, "regeln": regeln})
        texte = {"auftrag-bauen": "du gibst den Auftrag zum Bauen frei" + (" und passt die Regel an" if regeln else ""),
                 "auftrag-verwerfen": "du verwirfst den Auftrag nach der Einschätzung"}
        self.tagebuch.schreiben("entscheidung", texte[art], kennung)
        return 200, {"ok": True}

    def einfach_wunsch(self, daten):
        kennung, art = str(daten.get("projekt") or ""), str(daten.get("art") or "")
        texte = {"roadmap": "du lässt die Roadmap neu einschätzen",
                 "chronik": "du legst den CHANGELOG auf GitHub an"}
        if not Projekt.bekannt(kennung) or art not in texte:
            return 422, self.problem("invalid", "Diese Anfrage gibt es nicht.")
        Briefkasten(Ort.WUENSCHE).einwerfen({"art": art, "projekt": kennung})
        self.tagebuch.schreiben("entscheidung", texte[art], kennung)
        return 200, {"ok": True}

    def moment_wunsch(self, daten):
        kennung = str(daten.get("projekt") or "")
        if not Projekt.bekannt(kennung):
            return 422, self.problem("invalid", "Dieses Projekt gibt es nicht.")
        Briefkasten(Ort.WUENSCHE).einwerfen({"art": "moment", "projekt": kennung})
        self.tagebuch.schreiben("entscheidung", "du lässt das ganze Projekt neu lesen", kennung)
        return 200, {"ok": True}

    def abbrechen(self, daten):
        kennung = str(daten.get("projekt") or "")
        if not Projekt.bekannt(kennung):
            return 422, self.problem("invalid", "Dieses Projekt gibt es nicht.")
        Briefkasten(Ort.WUENSCHE).einwerfen({"art": "abbrechen", "projekt": kennung})
        self.tagebuch.schreiben("entscheidung", "du hast den Auftrag abgebrochen", kennung)
        return 200, {"ok": True}

    def aktion(self, daten):
        art, kennung = str(daten.get("art") or ""), str(daten.get("projekt") or "")
        if art not in Gespraech.AKTIONEN or not Projekt.bekannt(kennung):
            return 422, self.problem("invalid", "Diese Aktion gibt es nicht.")
        Briefkasten(Ort.WUENSCHE).einwerfen({"art": art, "projekt": kennung})
        self.tagebuch.schreiben("entscheidung", f"du hast angestoßen: {Gespraech.AKTIONEN[art]}", kennung)
        return 200, {"ok": True}

    def hineinlegen(self, daten):
        brief = {"projekt": str(daten.get("projekt") or ""), "art": str(daten.get("art") or ""),
                 "wert": str(daten.get("wert") or "").strip()}
        fehlt = Tresor().broken(brief)
        if fehlt:
            return 422, self.problem("invalid", f"{fehlt[0]}.")
        Briefkasten(Ort.SCHLUESSELBRIEFE).einwerfen(brief)
        titel = Projekt(brief["projekt"]).titel if brief["projekt"] else "allgemein"
        self.tagebuch.schreiben("tresor", f"{Tresor.ARTEN[brief['art']]} hineingelegt ({titel})", brief["projekt"])
        return 200, {"ok": True}

    PAKETE = 8

    @staticmethod
    def manifest(github, pfad):
        inhalt = github("GET", f"/contents/{urllib.parse.quote(pfad)}")
        return tomllib.loads(base64.b64decode(inhalt.get("content", "")).decode("utf-8", "replace"))

    def pakete(self, repo, wert):
        github = GitHub(repo, wert)
        wurzel = self.manifest(github, "Cargo.toml")
        namen = [wurzel["package"]["name"]] if wurzel.get("package", {}).get("name") else []
        for mitglied in wurzel.get("workspace", {}).get("members", [])[:self.PAKETE]:
            if not any(zeichen in mitglied for zeichen in "*?[") and re.fullmatch(r"[A-Za-z0-9._/-]{1,100}", mitglied):
                name = self.manifest(github, f"{mitglied.strip('/')}/Cargo.toml").get("package", {}).get("name")
                if name and name not in namen:
                    namen.append(name)
        ergebnis = []
        for name in namen[:self.PAKETE]:
            online = Crates.paket(name)
            ergebnis.append({"name": name, "version": online["version"] if online else ""})
        return ergebnis

    NACHPRUEFEN = 30

    def nachpruefen(self, projekt, art):
        brief = {"projekt": projekt, "art": art, "nachpruefen": True}
        fehlt = Tresor().broken({**brief, "wert": "x" * 20})
        if fehlt:
            return 422, self.problem("invalid", f"{fehlt[0]}.")
        platz = Tresor.platz(projekt, art)
        vorher = Tresor().stand().get(platz, {}).get("zeit", 0)
        Briefkasten(Ort.SCHLUESSELBRIEFE).einwerfen(brief)
        ende = time.monotonic() + self.NACHPRUEFEN
        while time.monotonic() < ende:
            eintrag = Tresor().stand().get(platz, {})
            if eintrag.get("zeit", 0) > vorher:
                return 200, {"ok": eintrag.get("ok"), "text": f"gespeicherter Schlüssel: {eintrag.get('pruefung', '')}"}
            time.sleep(0.5)
        return 200, {"ok": False, "text": "Der Tresor hat nicht rechtzeitig geantwortet. Bitte gleich noch einmal testen."}

    def vorpruefen(self, daten):
        art, repo, wert = str(daten.get("art") or ""), str(daten.get("github") or "").strip(), str(daten.get("wert") or "").strip()
        if art not in Tresor.ARTEN:
            return 422, self.problem("invalid", "Diese Schlüsselart gibt es nicht.")
        if not wert:
            return self.nachpruefen(str(daten.get("projekt") or ""), art)
        if not Tresor.WERT.match(wert):
            return 200, {"ok": False, "text": "sieht nicht richtig aus (20 bis 300 Zeichen, ohne Leerzeichen)"}
        if art == "crates-token":
            if not wert.startswith("cio"):
                return 200, {"ok": False, "text": "ein crates.io-Token beginnt mit cio"}
            return 200, {"ok": None, "text": "Format stimmt, crates.io prüft ihn beim ersten Veröffentlichen"}
        if art == "github-token" and not repo:
            gut, text = Tresor().pruefen("", art, wert)
            return 200, {"ok": gut, "text": text}
        if art == "github-token" and not Projektliste.REPO.match(repo):
            return 200, {"ok": False, "text": "zuerst das Repo als BESITZER/NAME eintragen"}
        gut, text = Tresor().pruefen("", art, wert, repo)
        antwort = {"ok": gut, "text": text}
        if gut and art == "github-token":
            try:
                antwort["pakete"] = self.pakete(repo, wert)
            except (RuntimeError, OSError, ValueError, KeyError, TypeError, tomllib.TOMLDecodeError):
                antwort["pakete"] = []
                antwort["text"] += ", aber keine Cargo.toml im Repo gefunden"
        return 200, antwort

    @staticmethod
    def schluesselbund(daten):
        roh = daten.get("schluessel") if isinstance(daten.get("schluessel"), dict) else {}
        bund = {art: str(roh.get(art) or "").strip() for art in Tresor.PROJEKTARTEN}
        for art, wert in bund.items():
            if wert and not Tresor.WERT.match(wert):
                return None, f"Der {Tresor.ARTEN[art]} sieht nicht richtig aus."
        return bund, ""

    def einlegen(self, kennung, titel, bund):
        for art, wert in bund.items():
            if wert:
                Briefkasten(Ort.SCHLUESSELBRIEFE).einwerfen({"projekt": kennung, "art": art, "wert": wert})
                self.tagebuch.schreiben("tresor", f"{Tresor.ARTEN[art]} hineingelegt ({titel})", kennung)

    def aendern(self, daten):
        kennung = str(daten.get("projekt") or "")
        if not Projekt.bekannt(kennung):
            return 404, self.problem("not_found", "Dieses Projekt gibt es nicht.")
        titel, betrag = str(daten.get("titel") or "").strip(), Projektliste.betrag(daten.get("budget"))
        if not 2 <= len(titel) <= 40:
            return 422, self.problem("invalid", "Der Name ist 2 bis 40 Zeichen lang.")
        if betrag is None:
            return 422, self.problem("invalid", "Das Budget liegt zwischen 1 und 10000 $.")
        bund, fehler = self.schluesselbund(daten)
        if bund is None:
            return 422, self.problem("invalid", fehler)
        with Projektliste.SPERRE:
            liste = Projektliste()
            zuviel = liste.passt(kennung, betrag)
            if zuviel:
                return 422, self.problem("invalid", f"{zuviel}.")
            liste.aendern(kennung, titel, betrag)
        self.einlegen(kennung, titel, bund)
        self.tagebuch.schreiben("projekt", f"geändert: {titel}, Budget {betrag:.0f} $ im Monat", kennung)
        return 200, {"ok": True}

    def gruenden(self, daten):
        konto = Tresor().stand().get(Tresor.platz("", "github-token"), {}).get("konto", "")
        if not konto:
            return 422, self.problem("invalid", "Erst den GitHub-Token für alle Projekte in den Tresor legen.")
        titel = str(daten.get("titel") or "").strip()
        neu = {"titel": titel, "github": f"{konto}/{Projektliste.slug(titel)}", "budget": daten.get("budget"),
               "gruendung": {"weg": str(daten.get("weg") or ""), "idee": str(daten.get("idee") or "").strip()[:2000],
                             "zeit": time.time()}}
        with Projektliste.SPERRE:
            fehlt = Projektliste().broken(neu)
            zuviel = None if fehlt else Projektliste().passt(None, Projektliste.betrag(neu["budget"]))
            fehlt = fehlt or ([zuviel] if zuviel else [])
            if fehlt:
                return 422, self.problem("invalid", f"{fehlt[0]}.")
            kennung = Projektliste().anlegen(neu)
        Briefkasten(Ort.ENTSCHEIDUNGEN).einwerfen({"art": "gruenden", "projekt": kennung})
        self.tagebuch.schreiben("projekt", f"wird gegründet: {titel} ({Projektliste.WEGE[neu['gruendung']['weg']]}) als "
                                           f"{neu['github']}, Budget {Projektliste.betrag(neu['budget']):.0f} $ im Monat",
                                kennung)
        return 200, {"kennung": kennung}

    def anlegen(self, daten):
        if daten.get("neu"):
            return self.gruenden(daten)
        neu = {"titel": str(daten.get("titel") or "").strip(), "github": str(daten.get("github") or "").strip(),
               "budget": daten.get("budget")}
        bund, fehler = self.schluesselbund(daten)
        if bund is None:
            return 422, self.problem("invalid", fehler)
        with Projektliste.SPERRE:
            fehlt = Projektliste().broken(neu)
            zuviel = None if fehlt else Projektliste().passt(None, Projektliste.betrag(neu["budget"]))
            fehlt = fehlt or ([zuviel] if zuviel else [])
            if fehlt:
                return 422, self.problem("invalid", f"{fehlt[0]}.")
            kennung = Projektliste().anlegen(neu)
        self.einlegen(kennung, neu["titel"], bund)
        self.tagebuch.schreiben("projekt", f"neu angelegt: {neu['titel']} ({neu['github']}), Budget "
                                           f"{Projektliste.betrag(neu['budget']):.0f} $ im Monat", kennung)
        Briefkasten(Ort.WUENSCHE).einwerfen({"art": "moment", "projekt": kennung})
        Briefkasten(Ort.WUENSCHE).einwerfen({"art": "pruefen", "projekt": kennung})
        return 200, {"kennung": kennung}

    def entfernen(self, daten):
        kennung = str(daten.get("projekt") or "")
        if not Projekt.bekannt(kennung):
            return 404, self.problem("not_found", "Dieses Projekt gibt es nicht.")
        if str(daten.get("bestaetigung") or "") != Projekt(kennung).titel:
            return 422, self.problem("invalid", "Zur Bestätigung den Namen des Projekts genau eintippen.")
        if Zustand().projekt(kennung).get("auftrag"):
            return 409, self.problem("busy", "Erst den laufenden Auftrag abbrechen.")
        if Stand().offen(kennung):
            return 409, self.problem("busy", "Erst die offene Freigabe abschließen.")
        titel = Projekt(kennung).titel
        with Projektliste.SPERRE:
            Projektliste().streichen(kennung)
        KiKasse(kennung).streichen()
        for ordner in (Ort.WUENSCHE, Ort.ENTSCHEIDUNGEN, Ort.SCHLUESSELBRIEFE, Ort.VORSCHAUBRIEFE):
            Briefkasten(ordner).einwerfen({"art": "entfernen", "projekt": kennung})
        self.tagebuch.schreiben("projekt", f"{titel} wird vom Tower entfernt (GitHub und crates.io bleiben)", kennung)
        return 200, {"ok": True}

    def budget(self, daten):
        konto = str(daten.get("konto") or "")
        if konto == "gesamt":
            return self.gesamtbudget(daten)
        betrag = Projektliste.betrag(daten.get("budget"))
        if konto != "chat" and not Projekt.bekannt(konto):
            return 404, self.problem("not_found", "Dieses Projekt gibt es nicht.")
        if betrag is None:
            return 422, self.problem("invalid", "Das Budget liegt zwischen 1 und 10000 $.")
        teilung = str(daten.get("teilung") or "")
        if teilung and teilung not in Projektliste.TEILUNGEN:
            return 422, self.problem("invalid", "Teilung ist tag, woche oder monat.")
        with Projektliste.SPERRE:
            liste = Projektliste()
            zuviel = liste.passt(konto, betrag) if konto != "chat" else None
            if zuviel:
                return 422, self.problem("invalid", f"{zuviel}.")
            liste.budget_setzen(konto, betrag, teilung or None)
        titel = "Chat" if konto == "chat" else Projekt(konto).titel
        geteilt = {"tag": ", täglich geteilt", "woche": ", wöchentlich geteilt", "monat": ", frei im Monat"}.get(teilung, "")
        self.tagebuch.schreiben("kasse", f"Budget {titel}: {betrag:.0f} $ im Monat{geteilt}",
                                "" if konto == "chat" else konto)
        return 200, {"ok": True}

    def gesamtbudget(self, daten):
        try:
            betrag = round(float(daten.get("budget")), 2)
        except (TypeError, ValueError):
            return 422, self.problem("invalid", "Das Gesamtbudget ist eine Zahl.")
        with Projektliste.SPERRE:
            liste = Projektliste()
            if not 1 <= betrag <= Projektliste.GESAMT_GRENZE:
                return 422, self.problem("invalid", f"Das Gesamtbudget liegt zwischen 1 und {Projektliste.GESAMT_GRENZE} $.")
            if betrag < len(liste.projekte()):
                return 422, self.problem("invalid", "Jedes Projekt braucht mindestens 1 $.")
            tag, uhrzeit = daten.get("tag"), str(daten.get("uhrzeit") or "")
            if tag is not None and not Projektliste.abrechnung_gueltig(tag, uhrzeit):
                return 422, self.problem("invalid", "Der Reset ist an einem Tag 1 bis 28 um HH:MM.")
            gekuerzt = liste.gesamt_setzen(betrag)
            if tag is not None:
                liste.abrechnung_setzen(tag, uhrzeit)
        self.tagebuch.schreiben("kasse", f"Gesamtbudget: {betrag:.0f} $ im Monat"
                                         f"{f', Reset am {tag}. um {uhrzeit}' if tag is not None else ''}"
                                         f"{', alle Projekte anteilig gekürzt' if gekuerzt else ''}", "")
        return 200, {"ok": True, "gekuerzt": gekuerzt}

    def neues_gespraech(self, daten):
        self.gespraech.neu()
        return 200, {"ok": True}

    def merken(self, daten):
        text = str(daten.get("text") or "")
        fehlt = Anweisungen().broken(text)
        if fehlt:
            return 422, self.problem("invalid", f"{fehlt[0]}.")
        eintrag = Anweisungen().hinzufuegen(text)
        self.tagebuch.schreiben("anweisung", f"neu: {eintrag['text']}")
        return 200, eintrag

    def loeschen(self, daten):
        eintrag = Anweisungen().entfernen(str(daten.get("id") or ""))
        if eintrag is None:
            return 404, self.problem("not_found", "Diese Anweisung gibt es nicht mehr.")
        self.tagebuch.schreiben("anweisung", f"gelöscht: {eintrag['text']}")
        return 200, {"id": eintrag["id"]}

    def entscheiden(self, daten):
        brief = {"art": str(daten.get("art") or ""), "projekt": str(daten.get("projekt") or ""),
                 "sha": str(daten.get("sha") or ""), "grund": str(daten.get("grund") or "").strip()[:2000]}
        fehlt = Stand().broken({**brief, "kennung": brief["projekt"]})
        if fehlt:
            return 409, self.problem("conflict", f"{fehlt[0]}.")
        Briefkasten(Ort.ENTSCHEIDUNGEN).einwerfen(brief)
        self.tagebuch.schreiben("entscheidung", f"{brief['art']}{': ' + brief['grund'] if brief['grund'] else ''}",
                                brief["projekt"])
        return 200, {"ok": True}

    def freigaben(self):
        stand = Stand()
        liste = []
        for projekt in Projekt.alle():
            eintrag = stand.projekt(projekt.kennung)
            if not eintrag:
                continue
            liste.append({
                "projekt": projekt.kennung, "titel": projekt.titel, "status": eintrag.get("status", ""),
                "version": eintrag.get("version", ""), "zweig": eintrag.get("zweig", ""),
                "url": eintrag.get("url", ""), "sha": eintrag.get("sha", ""), "titel_vorschlag": eintrag.get("titel", ""),
                "bericht": eintrag.get("bericht", ""), "meldung": eintrag.get("meldung", ""),
                "zeit": self.uhr.text(eintrag.get("zeit")),
                "ablehnungen": [{"grund": ablehnung.get("grund", ""), "zeit": self.uhr.text(ablehnung.get("zeit"))}
                                for ablehnung in eintrag.get("ablehnungen", [])],
            })
        return liste

    fassung_wert = ""

    def fassung(self):
        if not self.fassung_wert:
            summe = hashlib.sha256()
            for name in ("index.html", "app.js", "styles.css"):
                try:
                    summe.update((Ort.SEITE / name).read_bytes())
                except OSError:
                    summe.update(name.encode())
            type(self).fassung_wert = summe.hexdigest()[:16]
        return self.fassung_wert

    def ausliefern(self, pfad):
        if pfad in self.DATEIEN:
            datei, typ = self.DATEIEN[pfad]
            return 200, typ, (Ort.SEITE / datei).read_bytes(), "no-cache"
        if pfad == "/api/status":
            return 200, self.JSON, json.dumps(self.status(), ensure_ascii=False).encode(), "no-store"
        treffer = self.BERICHT.match(pfad)
        if treffer:
            if not (Ort.BERICHTE / treffer.group(1)).is_dir():
                return 404, self.JSON, self.fehler("not_found", "Diesen Bericht gibt es nicht."), "no-store"
            return 200, self.JSON, json.dumps(self.bericht(treffer.group(1)), ensure_ascii=False).encode(), "no-store"
        if pfad.startswith("/api/"):
            return 404, self.JSON, self.fehler("not_found", "Unbekannte Anfrage."), "no-store"
        return 200, "text/html; charset=utf-8", (Ort.SEITE / "index.html").read_bytes(), "no-cache"

    @staticmethod
    def fehler(code, text):
        return json.dumps(Seite.problem(code, text), ensure_ascii=False).encode()

    @staticmethod
    def gb(zahl):
        return f"{zahl / 1e9:,.0f} GB".replace(",", ".")

    @staticmethod
    def menge(zahl):
        return (f"{zahl / 1e12:.1f} TB" if zahl >= 1e12 else f"{zahl / 1e9:.0f} GB").replace(".", ",")

    @staticmethod
    def ergebnis(eintrag, laeuft=True):
        if laeuft and eintrag.get("laeuft_seit") and eintrag.get("beginn", 0) < eintrag["laeuft_seit"]:
            return "läuft"
        if "code" not in eintrag:
            return "noch nie"
        return "grün" if eintrag["code"] == 0 else "rot"

    def pruefungen(self, projekt, eintrag, laeuft):
        seit = eintrag.get("laeuft_seit", 0) if self.ergebnis(eintrag, laeuft) == "läuft" else 0
        liste, vorne = [], True
        for name, daten in projekt.pruefungen().items():
            stand = "grün" if daten.get("result") == "ok" else "rot"
            if seit and daten.get("attempt_at", 0) < seit:
                stand, vorne = ("läuft" if vorne else "wartet"), False
            liste.append({"name": name, "stand": stand, "erfolg": str(daten.get("success_iso") or "–")[:16],
                          "faellig": str(daten.get("next_due") or "–")})
        return liste

    VERBOT = ("kein", "keine", "keinen", "nie", "niemals", "verboten", "nur")
    PFLICHT = ("jede", "jeder", "jedes", "immer", "pflicht")

    def regelart(self, text):
        wort = re.sub(r"[^\wäöüß]", "", text.split(" ", 1)[0].lower())
        if wort in self.VERBOT:
            return "verbot"
        if wort in self.PFLICHT or " ist pflicht" in text.lower() or " muss " in f" {text.lower()} ":
            return "pflicht"
        return "regel"

    def gliedern(self, text):
        titel, abschnitte, block = "", [], False
        for nummer, zeile in enumerate(text.splitlines()):
            rein = zeile.strip()
            if rein.startswith("```"):
                block = not block
                continue
            if block or not rein:
                continue
            if rein.startswith("# ") and not titel:
                titel = rein[2:].strip()
                continue
            if rein.startswith("#"):
                abschnitte.append({"titel": rein.lstrip("#").strip(), "zeilen": [], "tabelle": [], "zeile": nummer})
                continue
            if not abschnitte:
                abschnitte.append({"titel": "Grundsatz", "zeilen": [], "tabelle": [], "zeile": -1})
            teil = abschnitte[-1]
            if rein.startswith("|"):
                zellen = [zelle.strip() for zelle in rein.strip("|").split("|")]
                if not all(re.fullmatch(r":?-{3,}:?", zelle) for zelle in zellen if zelle):
                    teil["tabelle"].append(zellen)
                continue
            rein = re.sub(r"^([-*•]|\d+\.)\s+", "", rein)
            if rein.startswith("Wächter:") or rein.startswith("Heimat:"):
                art, _, rest = rein.partition(":")
                if teil["zeilen"]:
                    teil["zeilen"][-1][art.lower().replace("ä", "ae")] = rest.strip()
                    teil["zeilen"][-1]["bis"] = nummer
                    continue
            regel, _, waechter = rein.partition(" Wächter: ")
            teil["zeilen"].append({"text": regel.strip(), "art": self.regelart(regel), "waechter": waechter.strip(),
                                   "zeile": nummer, "bis": nummer})
        bewacht = sum(1 for teil in abschnitte for zeile in teil["zeilen"]
                      if zeile.get("waechter") and "nichts prüft" not in zeile["waechter"])
        return {"titel": titel, "abschnitte": abschnitte, "bewacht": bewacht,
                "regeln": sum(len(teil["zeilen"]) for teil in abschnitte)}

    def regeln(self, projekt):
        text = projekt.regeln_lesen()[:KiHilfe.GROESSE]
        try:
            vorschlag = json.loads((Ort.REGELN / f"{projekt.kennung}.json").read_text())
        except (OSError, ValueError):
            vorschlag = None
        if vorschlag:
            vorschlag["zeit"] = self.uhr.text(vorschlag.get("zeit"))
            if vorschlag.get("text"):
                vorschlag.update(self.gliedern(vorschlag["text"]))
        return dict(self.gliedern(text), text=text, vorschlag=vorschlag,
                    system=[{"titel": titel, "art": art, "hilfe": hilfe} for titel, art, hilfe in RegelHelfer.KAESTEN])

    LIVE_ALTER = 20 * 60

    def schaetzung(self, auftrag, beginn):
        teile = auftrag["teile"]
        fertig = min(auftrag.get("aktuell", 0), len(teile))
        jetzt = time.time()
        laufend = jetzt - beginn if beginn else 0
        start = float(teile[0].get("beginn") or auftrag.get("zeit") or 0)
        if fertig and start and beginn:
            schnitt = max(60.0, (beginn - start) / fertig)
        elif fertig and start:
            schnitt = max(60.0, (jetzt - start) / (fertig + 0.5))
            laufend = schnitt / 2
        else:
            schnitt = None
        anteil = min(0.95, laufend / schnitt) if schnitt else 0.0
        fortschritt = round((fertig + anteil) / len(teile) * 100)
        if schnitt is None:
            return {"fortschritt": fortschritt, "rest": "", "fertig_um": ""}
        rest = max(60.0, schnitt * (len(teile) - fertig) - laufend)
        return {"fortschritt": fortschritt, "rest": f"ca. {self.uhr.dauer(rest)}", "fertig_um": self.uhr.text(jetzt + rest)}

    def grob(self, sekunden):
        if sekunden < 60:
            return "weniger als 1 min"
        return f"{int(sekunden // 60)} min" if sekunden < 7200 else self.uhr.dauer(sekunden)

    def jetzt_live(self, kennung, auftrag):
        if auftrag.get("status") not in ("baut", "veröffentlicht gerade") or not auftrag.get("teile"):
            return None
        teil = auftrag["teile"][min(auftrag.get("aktuell", 0), len(auftrag["teile"]) - 1)]
        beginn = float(teil.get("beginn") or 0)
        sicht = {"seit": self.grob(time.time() - beginn) if beginn else "", "modell": "", "art": "", "text": "",
                 "vor": "", "teil": min(auftrag.get("aktuell", 0) + 1, len(auftrag["teile"])),
                 "teile": len(auftrag["teile"]), **self.schaetzung(auftrag, beginn)}
        if teil.get("status") != "in Arbeit":
            return sicht
        try:
            ordner = max((pfad for pfad in Ort.BERICHTE.glob(f"{kennung}-*") if pfad.is_dir()), default=None,
                         key=lambda pfad: pfad.name)
            datei = ordner / "verlauf.jsonl" if ordner else None
            if not datei or not datei.is_file() or time.time() - datei.stat().st_mtime > self.LIVE_ALTER:
                return sicht
            with datei.open("rb") as quelle:
                quelle.seek(max(0, datei.stat().st_size - 8192))
                zeilen = quelle.read().decode(errors="replace").splitlines()
            for zeile in reversed(zeilen):
                try:
                    letzter = json.loads(zeile)
                except ValueError:
                    continue
                if isinstance(letzter, dict) and letzter.get("art") in ("tut", "denkt", "start", "ende"):
                    sicht.update(modell=str(letzter.get("modell", "")), art=str(letzter.get("art", "")),
                                 text=str(letzter.get("text", ""))[:240],
                                 vor=self.grob(time.time() - float(letzter.get("zeit") or time.time())))
                    break
        except OSError as fehler:
            self.log(f"Live-Verlauf {kennung} nicht lesbar: {fehler}")
        return sicht

    def auftrag_sicht(self, auftrag, kennung=""):
        if not auftrag:
            return None
        return {"text": auftrag["text"], "status": auftrag["status"], "grund": auftrag.get("grund", ""),
                "live": self.jetzt_live(kennung, auftrag) if kennung else None,
                "zeit": self.uhr.text(auftrag.get("zeit")), "aktuell": auftrag.get("aktuell", 0),
                "weggelassen": auftrag.get("weggelassen", []), "einschaetzung": auftrag.get("einschaetzung"),
                "ziel": Lauf.ziel(auftrag.get("ziel")),
                "teile": [{"text": teil["text"], "status": teil["status"], "versuche": teil.get("versuche", 0),
                           "version": teil.get("version", ""), "titel": teil.get("titel", ""),
                           "bericht": teil.get("bericht", "")} for teil in auftrag.get("teile", [])]}

    def fingerabdruck(self):
        daten = self.status()
        daten.pop("stand", None)
        daten["tower"] = daten["tower"]["dienste"]
        daten["ki"]["arbeitet_gerade"] = [eintrag["was"] for eintrag in daten["ki"]["arbeitet_gerade"]]
        return hashlib.sha256(json.dumps(daten, sort_keys=True, ensure_ascii=False).encode()).hexdigest()

    def eintrag(self, eintrag):
        return {"zeit": self.uhr.text(eintrag.get("zeit")), "art": eintrag.get("art", ""),
                "projekt": eintrag.get("projekt", ""), "text": eintrag.get("text", "")}

    def status(self):
        daten = self.lage()
        daten["fassung"] = self.fassung()
        daten["tagebuch"] = [self.eintrag(eintrag) for eintrag in self.tagebuch.lesen(
            60, ("lauf", "ki", "anweisung", "system", "freigabe", "entscheidung", "tresor", "projekt", "kasse", "auftrag", "regeln"))][::-1]
        daten["gespraech"] = [self.eintrag(eintrag) for eintrag in self.gespraech.verlauf(30)]
        daten["ki"]["verlauf"] = self.verlauf()
        daten["tresor"] = self.tresor()
        liste, kasse, console = Projektliste(), KiKasse("chat"), Console.letzte()
        verbraucht = kasse.echt()
        echt = kasse.echt() > kasse.gesamt()
        daten["gesamt"] = {"budget": round(liste.gesamt(), 2), "reserviert": liste.reserviert(), "frei": liste.frei(),
                           "verbraucht": round(verbraucht, 2), "rest": round(max(0.0, liste.gesamt() - verbraucht), 2),
                           "quelle": "Console" if echt else "Tower",
                           "stand": self.uhr.text(datetime.fromisoformat(str(console["stand"]).replace("Z", "+00:00")).timestamp())
                           if echt and console.get("stand") else self.uhr.text(time.time()),
                           "console": {"ok": not console.get("fehler"), "fehler": str(console.get("fehler") or "")[:120],
                                       "kosten": (console.get("tower") or {}).get("kosten"),
                                       "bereich": (console.get("tower") or {}).get("name", ""),
                                       "bis": self.uhr.text(datetime.fromisoformat(str(console["stand"]).replace("Z", "+00:00"))
                                                            .timestamp())[-5:] if console.get("stand") else "",
                                       "abgefragt": self.uhr.text(console.get("zeit"))},
                           "modelle": {"anteile": kasse.anteile(), "ziel": Modelltafel.QUOTEN,
                                       "bauten": sum(kasse.bauten().values())},
                           "kostenbuch": Kostenbuch().bericht(), "abrechnung": liste.abrechnung(),
                           "beginn": kasse.zeitraum()[0].isoformat(timespec="minutes"),
                           "ende": kasse.zeitraum()[1].isoformat(timespec="minutes")}
        daten["anweisungen"] = [{"id": eintrag["id"], "text": eintrag["text"], "zeit": self.uhr.text(eintrag["zeit"])}
                                for eintrag in Anweisungen().alle()]
        return daten

    def einrichtung(self, projekt):
        try:
            pakete, _ = projekt.pakete(projekt.ordner)
            version = Freigabe.version(projekt.ordner)
        except (OSError, ValueError, RuntimeError):
            pakete, version = [], ""
        crates = []
        for name in pakete:
            online = Crates.paket(name)
            crates.append({"name": name, "url": f"https://crates.io/crates/{name}",
                           "version": online["version"] if online else "", "downloads": online["downloads"] if online else 0,
                           "zeit": self.uhr.text(datetime.fromisoformat(online["zeit"]).timestamp()) if online else "",
                           "erreichbar": online is not None})
        return {"ordner": str(projekt.ordner), "arbeitskopie": str(Ort.ARBEIT / projekt.kennung),
                "berichte": str(Ort.BERICHTE), "version": version, "crates": crates,
                "repo_url": f"https://github.com/{projekt.repo}" if projekt.repo else ""}

    def lage(self):
        zahlen = self.tower.zahlen()
        dienste = [{"titel": titel, "zustand": "an" if zustand == "active" else zustand}
                   for titel, zustand in self.tower.dienste()]
        zustand = Zustand()
        naechster = self.uhr.text(self.tower.naechster_lauf())
        arbeit = self.arbeit()
        laeuft = any(eintrag["was"].startswith("Prüflauf") for eintrag in arbeit)
        projekte = []
        for projekt in Projekt.alle():
            eintrag = zustand.projekt(projekt.kennung)
            fehlt = projekt.broken(projekt.kennung)
            kasse = KiKasse(projekt.kennung)
            projekte.append({
                "kennung": projekt.kennung,
                "titel": projekt.titel,
                "github": projekt.repo or "",
                "einrichtung": self.einrichtung(projekt),
                "kasse": kasse.lage(),
                "hochrechnung": Kostenbuch().hochrechnung(projekt.kennung, eintrag.get("auftrag")),
                "kostenbuch": Kostenbuch().bericht(projekt.kennung),
                "budget": projekt.budget,
                "kosten": round(kasse.monat_kosten(), 2),
                "sperre": kasse.sperre() or "",
                "ergebnis": "fehlt" if fehlt else self.ergebnis(eintrag, laeuft),
                "hinweis": ", ".join(fehlt),
                "letzter": self.uhr.text(eintrag.get("beginn")),
                "dauer": self.uhr.dauer(eintrag.get("sekunden")),
                "naechster": "nach diesem Lauf" if laeuft and naechster == "–" else naechster,
                "bericht": eintrag.get("bericht", ""),
                "ki_bericht": eintrag.get("ki_bericht"),
                "ki_offen": bool(eintrag.get("ki_offen")),
                "pruefungen": self.pruefungen(projekt, eintrag, laeuft),
                "auftrag": self.auftrag_sicht(eintrag.get("auftrag"), projekt.kennung),
                "regeln": self.regeln(projekt),
                "moment": self.moment_sicht(projekt),
                "roadmap": self.roadmap_sicht(projekt),
                "sprache": Sprache.sicht(projekt.ordner),
                "veroeffentlichung": self.veroeffentlichung(projekt),
                "vorschau": self.vorschau(projekt),
                "gruendung": Projektliste.WEGE.get((projekt.eintrag.get("gruendung") or {}).get("weg"), ""),
                "erledigt": [self.auftrag_sicht(item) for item in eintrag.get("erledigt", [])],
                "warteschlange": [{"text": str(item.get("text", ""))[:300], "zeit": self.uhr.text(item.get("zeit")),
                                   "ziel": Lauf.ziel(item.get("ziel"))}
                                  for item in Warteschlange().projekt(projekt.kennung)],
            })
        chat = KiKasse("chat")
        heute = chat.heute()
        budget = sum(eintrag["budget"] for eintrag in projekte) + chat.budget()
        berichte = sorted((ordner.name for ordner in Ort.BERICHTE.iterdir()), reverse=True)[:10] \
            if Ort.BERICHTE.is_dir() else []
        return {
            "stand": self.uhr.text(time.time()),
            "tower": {
                "laeuft": self.uhr.dauer(zahlen["laeuft"]),
                "last": f"{zahlen['last']} von {zahlen['kerne']}",
                "ram": f"{self.gb(zahlen['ram_frei'])} von {self.gb(zahlen['ram_gesamt'])} frei",
                "daten": f"{self.gb(zahlen['daten_frei'])} von {self.gb(zahlen['daten_gesamt'])} frei",
                "ssd": f"{self.gb(zahlen['ssd_frei'])} frei",
                "dienste": dienste,
                "messung": {
                    "cpu": min(100, round(float(zahlen["last"]) / max(1, zahlen["kerne"] or 1) * 100)),
                    "kerne": zahlen["kerne"],
                    "ram": round(100 - zahlen["ram_frei"] / max(1, zahlen["ram_gesamt"]) * 100),
                    "ram_text": f"{self.menge(zahlen['ram_gesamt'] - zahlen['ram_frei'])} / {self.menge(zahlen['ram_gesamt'])}",
                    "temp": zahlen["temp"],
                    "daten": round(100 - zahlen["daten_frei"] / max(1, zahlen["daten_gesamt"]) * 100),
                    "daten_text": f"{self.menge(zahlen['daten_frei'])} frei / {self.menge(zahlen['daten_gesamt'])}",
                    "ssd": round(100 - zahlen["ssd_frei"] / max(1, zahlen["ssd_gesamt"]) * 100),
                    "ssd_text": f"{self.menge(zahlen['ssd_frei'])} frei / {self.menge(zahlen['ssd_gesamt'])}",
                    "laeuft": self.uhr.dauer(zahlen["laeuft"]),
                },
                "neustart": self.uhr.text(Server().neustart()) if Server().neustart() else "",
                "neustart_noetig": Server().noetig(),
            },
            "projekte": projekte,
            "freigaben": self.freigaben(),
            "ki": {
                "monat": f"{self.geld(chat.gesamt())} $ von {budget:.0f} $",
                "heute": f"{self.geld(sum(e['tage'].get(heute, 0.0) for d in chat.alle for e in d['konten'].values()))} $",
                "reparaturen": f"{sum(e['reparaturen'].get(heute, 0) for d in chat.alle for e in d['konten'].values())}"
                               f" heute, ohne Grenze",
                "chat": f"{self.geld(chat.monat_kosten())} $ von {chat.budget():.0f} $",
                "zustand": "fehlt" if not Ort.SCHLUESSEL.is_file() else ("wartet" if chat.sperre() else "an"),
                "grund": chat.sperre() or "",
                "berichte": berichte,
                "arbeitet_gerade": arbeit,
            },
        }

    def arbeit(self):
        return [{"was": eintrag["was"], "seit": self.uhr.dauer(eintrag["sekunden"])} for eintrag in self.tower.arbeit()]

    @staticmethod
    def geld(betrag):
        return f"{betrag:.2f}".replace(".", ",")

    def tresor(self):
        stand = Tresor().stand()
        liste = Projektliste()

        def platz(projekt, art):
            eintrag = stand.get(Tresor.platz(projekt, art), {})
            return {"art": art, "titel": Tresor.ARTEN[art], "vorhanden": bool(eintrag),
                    "zeit": self.uhr.text(eintrag.get("zeit")), "ok": eintrag.get("ok"),
                    "pruefung": eintrag.get("pruefung", "fehlt noch")}

        try:
            console = json.loads(Ort.CONSOLE.read_text())
        except (OSError, ValueError):
            console = {}
        besitzer = [("allgemein", stand.get(Tresor.platz("", "anthropic-key"), {}).get("hinweis", ""))] + [
            (eintrag["titel"], stand.get(Tresor.platz(kennung, "anthropic-key"), {}).get("hinweis", ""))
            for kennung, eintrag in liste.projekte().items()]
        schluessel = [{"name": eintrag.get("name", ""), "kosten": eintrag.get("kosten", 0.0),
                       "anfragen": eintrag.get("anfragen", 0),
                       "gehoert": next((name for name, hinweis in besitzer
                                        if hinweis and Tresor.gleich(hinweis, eintrag.get("hinweis", ""))), "")}
                      for eintrag in console.get("schluessel", []) if eintrag.get("kosten") or eintrag.get("status") == "active"]
        return {
            "allgemein": [platz("", art) for art in Tresor.ALLGEMEIN],
            "projekte": [{"kennung": kennung, "titel": eintrag["titel"], "github": eintrag["github"],
                          "budget": eintrag["budget"], "schluessel": [platz(kennung, art) for art in Tresor.PROJEKTARTEN]}
                         for kennung, eintrag in liste.projekte().items()],
            "chat_budget": liste.budget("chat"),
            "console": {"zeit": self.uhr.text(console.get("zeit")), "fehler": console.get("fehler", ""),
                        "stand": str(console.get("stand") or "")[:16].replace("T", " "),
                        "gesamt": console.get("gesamt"), "anfragen": console.get("anfragen"),
                        "heute": console.get("heute"), "vormonat": console.get("vormonat"),
                        "modelle": console.get("modelle", []), "schluessel": schluessel,
                        "bereiche": console.get("bereiche", []), "tower": console.get("tower")},
        }

    def verlauf(self):
        try:
            ordner = max((eintrag for eintrag in Ort.BERICHTE.iterdir() if (eintrag / "verlauf.jsonl").is_file()),
                         key=lambda e: e.name)
            zeilen = Ort.lesen(ordner / "verlauf.jsonl", Ort.BERICHTE).splitlines()[-80:]
        except (OSError, ValueError):
            return {"name": "", "schritte": []}
        schritte = []
        for zeile in zeilen:
            try:
                eintrag = json.loads(zeile)
            except ValueError:
                continue
            schritte.append({"zeit": self.uhr.text(eintrag.get("zeit")), "modell": str(eintrag.get("modell", "")),
                             "art": str(eintrag.get("art", "")), "text": str(eintrag.get("text", ""))})
        return {"name": ordner.name, "schritte": schritte[::-1]}

    def bericht(self, name):
        ordner = Ort.BERICHTE / name
        lesen = lambda datei: Ort.lesen(ordner / datei, Ort.BERICHTE) if (ordner / datei).is_file() else ""
        return {"name": name, "bericht": lesen("bericht.md"), "patch": lesen("reparatur.patch")}


class Puls(Interface):
    name = "puls"
    TAKT = 2
    HERZSCHLAG = 20
    GRENZE = 16

    def __init__(self, messen):
        self.messen = messen
        self.bedingung = threading.Condition()
        self.stand = 0
        self.abdruck = None
        self.hoerer = 0
        self.faden = None

    def anmelden(self):
        with self.bedingung:
            if self.hoerer >= self.GRENZE:
                return False
            self.hoerer += 1
            if self.faden is None:
                self.faden = threading.Thread(target=self.schlagen, name="puls", daemon=True)
                self.faden.start()
            return True

    def abmelden(self):
        with self.bedingung:
            self.hoerer -= 1

    def schlagen(self):
        while True:
            with self.bedingung:
                if self.hoerer <= 0:
                    self.faden = None
                    return
            try:
                abdruck = self.messen()
            except Exception as fehler:
                self.log(f"Puls konnte nicht messen: {fehler!r}")
                abdruck = self.abdruck
            with self.bedingung:
                if abdruck != self.abdruck:
                    self.abdruck, self.stand = abdruck, self.stand + 1
                    self.bedingung.notify_all()
            time.sleep(self.TAKT)

    def warten(self, alt):
        with self.bedingung:
            self.bedingung.wait_for(lambda: self.stand != alt and self.abdruck is not None, timeout=self.HERZSCHLAG)
            return self.stand


class Anfrage(Interface, BaseHTTPRequestHandler):
    name = "anfrage"
    server_version = "tower"
    sys_version = ""
    timeout = 30
    TOWER = ("127.0.0.1", "::1", Einstellungen.wert("adresse"))
    HERKUNFT = f"https://{Einstellungen.wert('adresse')}"
    GROESSE = 131072
    KOPF = {
        "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
                                   "connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; "
                                   "frame-ancestors 'none'",
        "Strict-Transport-Security": "max-age=31536000",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "X-Frame-Options": "DENY",
        "X-Robots-Tag": "noindex, nofollow",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    }

    def lesen_erlaubt(self):
        adresse = self.client_address[0]
        if adresse in self.TOWER or Einstellungen.im_netz(adresse):
            return True
        self.senden(403, Seite.JSON, Seite.fehler("forbidden", "Nur aus dem eigenen Netz erlaubt."), "no-store", True)
        return False

    def do_GET(self):
        if not self.lesen_erlaubt():
            return
        if self.path.split("?", 1)[0] == "/api/live":
            self.strom()
            return
        self.antworten(True)

    def strom(self):
        puls = self.server.puls
        if not puls.anmelden():
            self.senden(503, Seite.JSON, Seite.fehler("busy", "Zu viele Live-Verbindungen."), "no-store", True)
            return
        try:
            self.send_response(200)
            for schluessel, wert in {**self.KOPF, "Content-Type": "text/event-stream",
                                     "Cache-Control": "no-store"}.items():
                self.send_header(schluessel, wert)
            self.end_headers()
            self.wfile.write(b"retry: 3000\n\n")
            stand = -1
            while True:
                neu = puls.warten(stand)
                self.wfile.write(f"event: neu\ndata: {neu}\n\n".encode() if neu != stand else b": puls\n\n")
                self.wfile.flush()
                stand = neu
        except OSError:
            pass
        finally:
            puls.abmelden()

    def do_HEAD(self):
        if self.lesen_erlaubt():
            self.antworten(False)

    def do_POST(self):
        seite = self.server.seite
        status, inhalt = self.pruefen()
        if status == 0:
            try:
                status, inhalt = seite.annehmen(self.path.split("?", 1)[0], self.daten)
            except Exception as fehler:
                self.log(f"Fehler bei {self.path}: {fehler!r}")
                status, inhalt = 500, Seite.fehler("server", "Das hat nicht geklappt. Details im Protokoll.")
        self.senden(status, Seite.JSON, inhalt, "no-store", True)

    def pruefen(self):
        adresse = self.client_address[0]
        if adresse in self.TOWER or not Einstellungen.im_netz(adresse):
            return 403, Seite.fehler("forbidden", "Nur aus dem eigenen Netz erlaubt.")
        if self.headers.get("Origin") != self.HERKUNFT or self.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin":
            return 403, Seite.fehler("forbidden", "Fremde Herkunft abgelehnt.")
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            return 415, Seite.fehler("type", "Nur JSON.")
        try:
            laenge = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            laenge = -1
        if not 0 < laenge <= self.GROESSE:
            return 413, Seite.fehler("too_large", "Die Anfrage ist zu groß.")
        try:
            self.daten = json.loads(self.rfile.read(laenge))
        except ValueError:
            return 400, Seite.fehler("format", "Unlesbare Anfrage.")
        if not isinstance(self.daten, dict):
            return 400, Seite.fehler("format", "Unlesbare Anfrage.")
        return 0, b""

    def antworten(self, mit_inhalt):
        seite = self.server.seite
        try:
            status, typ, inhalt, cache = seite.ausliefern(self.path.split("?", 1)[0])
        except Exception as fehler:
            self.log(f"Fehler bei {self.path}: {fehler!r}")
            status, typ, cache = 500, Seite.JSON, "no-store"
            inhalt = Seite.fehler("server", "Die Daten konnten nicht gelesen werden. Details im Protokoll.")
        self.senden(status, typ, inhalt, cache, mit_inhalt)

    def senden(self, status, typ, inhalt, cache, mit_inhalt):
        self.send_response(status)
        for schluessel, wert in {**self.KOPF, "Content-Type": typ, "Cache-Control": cache,
                                 "Content-Length": str(len(inhalt))}.items():
            self.send_header(schluessel, wert)
        self.end_headers()
        if mit_inhalt:
            self.wfile.write(inhalt)

    def log_message(self, format, *args):
        if not self.path.startswith(("/api/live", "/api/status")) or (args and str(args[1])[:1] in "45"):
            print(f"[anfrage] {self.client_address[0]} {format % args}", file=sys.stderr, flush=True)


class Bedienung(Interface, ThreadingHTTPServer):
    name = "bedienung"
    daemon_threads = True

    def __init__(self, adresse, seite, zertifikat):
        super().__init__(adresse, Anfrage)
        self.seite = seite
        self.puls = Puls(seite.fingerabdruck)
        self.zertifikat = zertifikat
        self.stempel = None
        self.kontext = None
        self.geprueft = time.time()

    def tls(self):
        if time.time() - self.geprueft > 86400:
            self.geprueft = time.time()
            try:
                self.zertifikat.sicherstellen()
            except (OSError, subprocess.SubprocessError) as fehler:
                self.log(f"Zertifikat konnte nicht erneuert werden: {fehler!r}")
        stempel = self.zertifikat.pfad("server.crt").stat().st_mtime
        if stempel != self.stempel:
            kontext = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            kontext.minimum_version = ssl.TLSVersion.TLSv1_2
            kontext.load_cert_chain(self.zertifikat.pfad("server.crt"), self.zertifikat.pfad("server.key"))
            self.kontext, self.stempel = kontext, stempel
        return self.kontext

    def get_request(self):
        verbindung, adresse = self.socket.accept()
        return self.tls().wrap_socket(verbindung, server_side=True, do_handshake_on_connect=False), adresse

    def handle_error(self, request, client_address):
        return None


class Strecke(Control):
    name = "strecke"
    commands = ("strecke.installieren", "strecke.vorschau", "strecke.zeigen", "strecke.aktualisieren", "strecke.lauf", "strecke.seite", "strecke.bericht", "strecke.zertifikat", "strecke.nacharbeit",
                "strecke.freigabe", "strecke.standard", "strecke.tresor", "strecke.tresor-bestand", "strecke.console", "strecke.startpaket")
    PORT = Ort.PORT

    def __init__(self):
        self.uhr = Uhr()
        self.ki = KiHilfe()
        self.tower = Tower()
        self.zertifikat = Zertifikat()
        self.tagebuch = Tagebuch()

    def ausfuehren(self, befehl):
        register = {"strecke.lauf": self.lauf, "strecke.seite": self.seite, "strecke.bericht": self.bericht,
                    "strecke.zertifikat": self.erneuern, "strecke.nacharbeit": self.nacharbeit,
                    "strecke.freigabe": self.freigabe, "strecke.standard": self.standard,
                    "strecke.tresor": self.tresor, "strecke.tresor-bestand": self.tresor_bestand,
                    "strecke.console": self.console, "strecke.startpaket": self.startpaket,
                    "strecke.aktualisieren": self.aktualisieren, "strecke.vorschau": self.vorschau,
                    "strecke.zeigen": self.zeigen, "strecke.installieren": self.installieren}
        if befehl not in register:
            self.log(f"unbekannter Befehl {befehl}, erlaubt: {', '.join(self.commands)}")
            return 2
        return register[befehl]()

    def lauf(self):
        lauf = Lauf(Zustand(), Melder(), self.ki, self.uhr, self.tagebuch)
        Server().abschied("Prüflauf", lauf.unterbrochen)
        return lauf.alle()

    def nacharbeit(self):
        lauf = Lauf(Zustand(), Melder(), self.ki, self.uhr, self.tagebuch)
        Server().abschied("Nacharbeit", lauf.unterbrochen)
        return lauf.nacharbeiten()

    def freigabe(self):
        Server().abschied("Freigabe")
        return Freigabe(self.tagebuch, Melder()).alle()

    def standard(self):
        return Standardpruefung().ausfuehren(Path.cwd())

    def tresor(self):
        return Tresor().einlagern()

    def vorschau(self):
        return Vorschau(self.tagebuch).alle()

    def installieren(self):
        return Einrichtung().ausfuehren("--pruefen" in sys.argv[2:])

    def zeigen(self):
        return Vorschau().zeigen(sys.argv[2] if len(sys.argv) > 2 else "")

    def aktualisieren(self):
        return Aktualisierung(self.tagebuch, Melder()).alle()

    def startpaket(self):
        return Startpaket().einrichten(Path.cwd())

    def tresor_bestand(self):
        return Tresor().bestand()

    def console(self):
        try:
            schluessel = (Ort.TRESOR / "admin-key").read_text().strip()
        except OSError:
            self.log("kein Admin-Schlüssel im Tresor, Console-Abfrage übersprungen")
            return 0
        return Console(schluessel).abfragen()

    def erneuern(self):
        try:
            if self.zertifikat.sicherstellen():
                self.tagebuch.schreiben("system", "Zertifikat der Seite erneuert")
        except (OSError, subprocess.SubprocessError) as fehler:
            self.log(f"Zertifikat konnte nicht erneuert werden: {fehler!r}")
            return 1
        return 0

    def seite(self):
        if self.erneuern() != 0:
            return 1
        server = Bedienung(("0.0.0.0", self.PORT), Seite(self.tower, self.uhr, self.tagebuch,
                                                          Gespraech(self.ki, self.tagebuch, self.uhr)), self.zertifikat)
        self.log(f"Seite auf Port {self.PORT}")
        server.serve_forever()
        return 0

    def bericht(self):
        zustand = Zustand()
        for projekt in Projekt.alle():
            eintrag = zustand.projekt(projekt.kennung)
            ergebnis = "noch nie" if "code" not in eintrag else ("grün" if eintrag["code"] == 0 else "rot")
            print(f"== {projekt.titel}: {ergebnis}, letzter Lauf {self.uhr.text(eintrag.get('beginn'))}")
            if eintrag.get("bericht"):
                print(eintrag["bericht"])
            if eintrag.get("ki_bericht"):
                print(f"KI-Bericht: {Ort.BERICHTE / eintrag['ki_bericht']}")
        print(f"Nächster Lauf: {self.uhr.text(self.tower.naechster_lauf())}")
        return 0


if __name__ == "__main__":
    sys.exit(Strecke().ausfuehren("strecke." + (sys.argv[1] if len(sys.argv) > 1 else "bericht")))
