import datetime
import importlib.util
import json
import pathlib
import sys
import time

QUELLE = pathlib.Path(__file__).resolve().parents[3] / "strecke" / "strecke.py"
WURZEL = pathlib.Path(__file__).resolve().parent / "wurzel"
JETZT = 1796814000.0
PRAEFIXE = ("/srv", "/etc", "/usr", "/run")


def verschieben(pfad):
    return WURZEL / str(pfad).lstrip("/") if isinstance(pfad, pathlib.Path) and str(pfad).startswith(PRAEFIXE) else pfad


def laden():
    spec = importlib.util.spec_from_file_location("strecke", QUELLE)
    modul = importlib.util.module_from_spec(spec)
    sys.modules["strecke"] = modul
    spec.loader.exec_module(modul)
    return modul


def umbiegen(modul):
    ort = modul.Ort
    for name, wert in list(vars(ort).items()):
        if isinstance(wert, pathlib.Path):
            setattr(ort, name, verschieben(wert))
        elif isinstance(wert, dict):
            setattr(ort, name, {verschieben(schluessel): verschieben(inhalt) for schluessel, inhalt in wert.items()})
    ort.HEIM = WURZEL / "srv" / "pruef"
    ort.SCHLUESSEL = ort.HEIM / ".config" / "pruef" / "anthropic-key"
    modul.KiKasse.DATEI = ort.KASSEN[ort.PRUEF]
    modul.Server.GEPLANT = verschieben(modul.Server.GEPLANT)
    modul.Server.NOETIG = verschieben(modul.Server.NOETIG)
    time.time = lambda: JETZT
    modul.KiKasse.jetzt = lambda self: datetime.datetime.fromtimestamp(JETZT, modul.KiKasse.ZONE)
    modul.Crates.paket = staticmethod(lambda name: {"version": "0.2.1", "downloads": 1234, "zeit": "2026-12-08T10:00:00.123456+00:00"})
    modul.Tower.DIENSTE = modul.Tower.DIENSTE[:8]
    modul.Tower.zahlen =lambda self: {
        "laeuft": 93784.55, "last": "0.52", "kerne": 8, "ram_frei": 8000000 * 1024, "ram_gesamt": 16000000 * 1024,
        "daten_frei": 250000000000, "daten_gesamt": 500000000000, "ssd_frei": 100000000000, "ssd_gesamt": 240000000000,
        "temp": 45.5}
    modul.Tower.dienste = lambda self: [(titel, "active" if nummer < 7 else "inactive") for nummer, (_, titel) in enumerate(modul.Tower.DIENSTE)]
    modul.Tower.arbeit = lambda self: [{"was": "KI Sonnet arbeitet in der Kopie beispiel", "sekunden": 125}]
    modul.Tower.naechster_lauf = lambda self: 1796900400.0


def main():
    modul = laden()
    umbiegen(modul)
    seite = modul.Seite(modul.Tower(), modul.Uhr(), None, None)
    text = json.dumps(seite.lage(), ensure_ascii=False, indent=1)
    (WURZEL.parent / "erwartet.json").write_text(text.replace(str(WURZEL), "@") + "\n")


main()
