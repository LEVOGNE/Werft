use std::{
    collections::BTreeMap,
    env,
    ffi::{OsStr, OsString},
    fmt::Write as _,
    fs,
    io::{self, Write as _},
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant, UNIX_EPOCH},
};

use rusqlite::{Connection, OptionalExtension, types::Value as SqlValue};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::fundament::*;
use crate::leser::*;
use crate::speicher::*;

pub(crate) struct Projekt {
    pub(crate) kennung: String,
    pub(crate) ordner: PathBuf,
    pub(crate) regeln: PathBuf,
    pub(crate) programm: PathBuf,
    pub(crate) eintrag: JsonWert,
    pub(crate) bekannt: bool,
}

impl Part for Projekt {
    type Level = Tier<3>;
    const NAME: &'static str = "Projekt";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Projekt ist in der Strecke angemeldet", holds: |projekt| projekt.bekannt },
        Rule { text: "Projekt ist gegründet", holds: |projekt| !projekt.eintrag.feld("gruendung").is_some_and(KiKasse::wahr) || projekt.ordner.join(".git").is_dir() },
    ];
}

impl Domain for Projekt {}

#[cfg_attr(not(test), expect(dead_code))]
impl Projekt {
    pub(crate) const STATUS: &'static str = "target/strecke/status.json";
    pub(crate) const PRUEFUNG: &'static str = "tools/pruefung.py";
    pub(crate) const PRUEFUNG_STATUS: &'static str = "target/pruefung/status.json";
    pub(crate) const REGELDATEI: &'static str = "CLAUDE.md";
    pub(crate) const REGELN_NEU: &'static str = "CLAUDE.md.neu";
    pub(crate) const MANIFEST: &'static str = "Cargo.toml";
    pub(crate) const ZWEIG: &'static str = "main";
    pub(crate) const RECHT: u32 = 0o644;
    pub(crate) const EIGENE: &'static [(&'static str, &'static str, bool)] = &[("werft", "selbst", true)];
    pub(crate) const PLATZHALTER: [char; 3] = ['*', '?', '['];

    pub(crate) fn neu(kennung: &str) -> Self {
        let programm = env::current_exe().unwrap_or_else(|_| Path::new(Ort::PROGRAMM).join("werft"));
        Self::aus(&Projektliste::laden(), kennung, Ort::fest(Ort::PROJEKTE), Ort::fest(Ort::REGELN), programm)
    }

    pub(crate) fn aus(liste: &Projektliste, kennung: &str, projekte: &Path, regeln: &Path, programm: PathBuf) -> Self {
        let mut eintrag = match liste.eintrag(kennung) {
            Some(JsonWert::Tafel(paare)) => JsonWert::Tafel(paare.clone()),
            _ => JsonWert::Tafel(Vec::new()),
        };
        for (eigen, feld, wert) in Self::EIGENE {
            if *eigen == kennung {
                eintrag.setzen(feld, JsonWert::Wahrheit(*wert));
            }
        }
        Self { kennung: kennung.to_string(), ordner: projekte.join(kennung), regeln: regeln.to_path_buf(), programm, eintrag, bekannt: liste.eintrag(kennung).is_some() }
    }

    pub(crate) fn titel(&self) -> String {
        match self.eintrag.feld("titel") {
            None => self.kennung.clone(),
            wert => Projektliste::wort(wert),
        }
    }

    pub(crate) fn budget(&self) -> f64 {
        self.eintrag.feld("budget").and_then(Projektliste::zahl).unwrap_or(0.0)
    }

    pub(crate) fn eigene_pruefung(&self) -> bool {
        self.ordner.join(Self::PRUEFUNG).is_file()
    }

    pub(crate) fn befehl(&self) -> Vec<OsString> {
        if let Some(befehl) = self.eintrag.feld("befehl") {
            let JsonWert::Liste(teile) = befehl else { return Vec::new() };
            return teile.iter().map(|teil| OsString::from(Projektliste::wort(Some(teil)))).collect();
        }
        if self.eigene_pruefung() {
            return ["uv", "run", "--no-project", "python", Self::PRUEFUNG, "nightly"].into_iter().map(OsString::from).collect();
        }
        vec![self.programm.clone().into_os_string(), OsString::from("standard")]
    }

    pub(crate) fn statusdatei(&self) -> PathBuf {
        if let Some(JsonWert::Text(status)) = self.eintrag.feld("status") {
            return self.ordner.join(status);
        }
        self.ordner.join(if self.eigene_pruefung() { Self::PRUEFUNG_STATUS } else { Self::STATUS })
    }

    pub(crate) fn pruefungen(&self) -> JsonWert {
        JsonLeser::datei_tafel::<Self>(&self.statusdatei()).map(JsonWert::Tafel).and_then(|status| status.feld("checks").cloned()).unwrap_or(JsonWert::Tafel(Vec::new()))
    }

    pub(crate) fn repo(&self) -> Option<&str> {
        match self.eintrag.feld("github") {
            Some(JsonWert::Text(repo)) if !repo.is_empty() => Some(repo),
            _ => None,
        }
    }

    pub(crate) fn selbst(&self) -> bool {
        self.eintrag.feld("selbst").is_some_and(KiKasse::wahr)
    }

    pub(crate) fn holen(&self) -> Result<bool, Fehlschlag> {
        self.holen_mit(&Git::neu(&self.ordner, None))
    }

    pub(crate) fn holen_mit<P: Prozess>(&self, git: &Git<P>) -> Result<bool, Fehlschlag> {
        let Some(repo) = self.repo() else { return Ok(false) };
        let beginn = Instant::now();
        git.holen(repo, Self::ZWEIG)?;
        self.regeln_sichern();
        let ziel = self.ordner.join(Self::REGELDATEI);
        self.regeln_einspielen().map_err(|grund| Fehlschlag::Ordner { wo: ziel.to_string_lossy().into_owned(), grund: grund.to_string() })?;
        Self::log(
            "holen",
            &[("wo", &self.ordner.to_string_lossy()), ("dauer", &format!("{:.1} s", beginn.elapsed().as_secs_f64())), ("ergebnis", "geholt"), ("projekt", &self.kennung), ("repo", repo)],
        );
        Ok(true)
    }

    pub(crate) fn regelwerk(&self) -> PathBuf {
        self.regeln.join(format!("{}.md", self.kennung))
    }

    pub(crate) fn text(datei: &Path) -> io::Result<String> {
        fs::read(datei).map(|roh| String::from_utf8_lossy(&roh).into_owned())
    }

    pub(crate) fn gefuellt(text: &str) -> bool {
        !text.trim_matches(Projektliste::leer).is_empty()
    }

    pub(crate) fn regeln_sichern(&self) -> bool {
        let regelwerk = self.regelwerk();
        let wo = regelwerk.to_string_lossy();
        match self.sichern(&regelwerk) {
            Ok((gesichert, neu)) => {
                if neu {
                    Self::log("regeln_gesichert", &[("wo", &wo), ("ergebnis", "aus der CLAUDE.md des Projekts übernommen"), ("projekt", &self.kennung)]);
                }
                gesichert
            }
            Err(grund) => {
                Self::log("regeln_nicht_gesichert", &[("wo", &wo), ("ergebnis", &grund.to_string()), ("projekt", &self.kennung)]);
                false
            }
        }
    }

    pub(crate) fn sichern(&self, regelwerk: &Path) -> io::Result<(bool, bool)> {
        if regelwerk.is_file() && Self::gefuellt(&Self::text(regelwerk)?) {
            return Ok((true, false));
        }
        let quelle = self.ordner.join(Self::REGELDATEI);
        if !quelle.is_file() || !Self::gefuellt(&Self::text(&quelle)?) {
            return Ok((false, false));
        }
        if let Some(eltern) = regelwerk.parent() {
            fs::create_dir_all(eltern)?;
        }
        let zwischen = regelwerk.with_extension("tmp");
        fs::copy(&quelle, &zwischen)?;
        fs::set_permissions(&zwischen, fs::Permissions::from_mode(Self::RECHT))?;
        fs::rename(&zwischen, regelwerk)?;
        Ok((true, true))
    }

    pub(crate) fn regeln_lesen(&self) -> String {
        [self.regelwerk(), self.ordner.join(Self::REGELDATEI)].iter().find_map(|pfad| Self::text(pfad).ok()).unwrap_or_default()
    }

    pub(crate) fn regeln_einspielen(&self) -> io::Result<()> {
        let Ok(text) = Self::text(&self.regelwerk()) else { return Ok(()) };
        let ziel = self.ordner.join(Self::REGELDATEI);
        if Self::text(&ziel).is_ok_and(|alt| alt == text) {
            return Ok(());
        }
        let zwischen = self.ordner.join(Self::REGELN_NEU);
        fs::write(&zwischen, text.as_bytes())?;
        fs::set_permissions(&zwischen, fs::Permissions::from_mode(Self::RECHT))?;
        fs::rename(&zwischen, &ziel)?;
        Self::log("regeln_eingespielt", &[("wo", &ziel.to_string_lossy()), ("ergebnis", "geschrieben"), ("projekt", &self.kennung)]);
        Ok(())
    }

    pub(crate) fn manifest(ordner: &Path, relativ: &Path) -> Result<JsonWert, String> {
        let datei = ordner.join(relativ);
        let text = fs::read_to_string(&datei).map_err(|grund| format!("{} nicht lesbar: {grund}", datei.display()))?;
        TomlLeser::lesen(&text).map_err(|grund| format!("{} ist kein gültiges TOML: {grund}", datei.display()))
    }

    pub(crate) fn pakete(ordner: &Path) -> Result<(Vec<String>, Vec<String>), String> {
        let wurzel = Self::manifest(ordner, Path::new(Self::MANIFEST))?;
        let mut manifeste: Vec<PathBuf> = if wurzel.feld("package").is_some() { vec![PathBuf::from(Self::MANIFEST)] } else { Vec::new() };
        let basis = fs::canonicalize(ordner).map_err(|grund| format!("{} nicht lesbar: {grund}", ordner.display()))?;
        let mitglieder: Vec<&str> = match wurzel.feld("workspace").and_then(|bereich| bereich.feld("members")) {
            Some(JsonWert::Liste(muster)) => muster.iter().filter_map(|wert| if let JsonWert::Text(text) = wert { Some(text.as_str()) } else { None }).collect(),
            _ => Vec::new(),
        };
        for muster in mitglieder {
            let treffer = if muster.contains(Self::PLATZHALTER) { Self::suchen(ordner, muster) } else { vec![ordner.join(muster)] };
            for pfad in treffer {
                let Ok(echt) = fs::canonicalize(pfad.join(Self::MANIFEST)) else { continue };
                let manifest = echt.strip_prefix(&basis).map_err(|_| format!("{} liegt außerhalb von {}", echt.display(), basis.display()))?.to_path_buf();
                if ordner.join(&manifest).is_file() && !manifeste.contains(&manifest) {
                    manifeste.push(manifest);
                }
            }
        }
        let mut pakete = Vec::new();
        for manifest in &manifeste {
            let daten = Self::manifest(ordner, manifest)?;
            let Some(paket) = daten.feld("package") else { continue };
            let Some(JsonWert::Text(name)) = paket.feld("name") else { continue };
            if !name.is_empty() && !matches!(paket.feld("publish"), Some(JsonWert::Wahrheit(false))) {
                pakete.push(name.clone());
            }
        }
        Ok((pakete, manifeste.iter().map(|manifest| manifest.to_string_lossy().into_owned()).collect()))
    }

    pub(crate) fn suchen(ordner: &Path, muster: &str) -> Vec<PathBuf> {
        let mut treffer = vec![ordner.to_path_buf()];
        for teil in muster.split('/').filter(|teil| !teil.is_empty() && *teil != ".") {
            treffer = treffer.iter().flat_map(|basis| Self::stufe(basis, teil)).collect();
        }
        treffer.sort();
        treffer.dedup();
        treffer
    }

    pub(crate) fn stufe(basis: &Path, teil: &str) -> Vec<PathBuf> {
        if teil == "**" {
            return Self::unterordner(basis);
        }
        if !teil.contains(Self::PLATZHALTER) {
            let pfad = basis.join(teil);
            return if fs::symlink_metadata(&pfad).is_ok() { vec![pfad] } else { Vec::new() };
        }
        let Ok(eintraege) = fs::read_dir(basis) else { return Vec::new() };
        eintraege.flatten().filter(|eintrag| Self::passt(&eintrag.file_name().to_string_lossy(), teil)).map(|eintrag| eintrag.path()).collect()
    }

    pub(crate) fn unterordner(basis: &Path) -> Vec<PathBuf> {
        let mut gefunden = vec![basis.to_path_buf()];
        let mut offen = vec![basis.to_path_buf()];
        while let Some(ordner) = offen.pop() {
            let Ok(eintraege) = fs::read_dir(&ordner) else { continue };
            for eintrag in eintraege.flatten() {
                if eintrag.file_type().is_ok_and(|art| art.is_dir()) {
                    gefunden.push(eintrag.path());
                    offen.push(eintrag.path());
                }
            }
        }
        gefunden
    }

    pub(crate) fn passt(name: &str, muster: &str) -> bool {
        let name: Vec<char> = name.chars().collect();
        let muster: Vec<char> = muster.chars().collect();
        let (mut stelle, mut zeiger) = (0, 0);
        let mut stern: Option<(usize, usize)> = None;
        while let Some(&zeichen) = name.get(stelle) {
            if muster.get(zeiger) == Some(&'*') {
                stern = Some((zeiger, stelle));
                zeiger += 1;
                continue;
            }
            if let Some(weiter) = Self::zeichen_passt(&muster, zeiger, zeichen) {
                zeiger = weiter;
                stelle += 1;
                continue;
            }
            let Some((stern_zeiger, stern_stelle)) = stern else { return false };
            zeiger = stern_zeiger + 1;
            stelle = stern_stelle + 1;
            stern = Some((stern_zeiger, stelle));
        }
        muster.get(zeiger..).unwrap_or_default().iter().all(|zeichen| *zeichen == '*')
    }

    pub(crate) fn zeichen_passt(muster: &[char], zeiger: usize, zeichen: char) -> Option<usize> {
        match *muster.get(zeiger)? {
            '?' => Some(zeiger + 1),
            '[' => match Self::menge(muster, zeiger, zeichen) {
                Some((weiter, true)) => Some(weiter),
                Some((_, false)) => None,
                None => (zeichen == '[').then_some(zeiger + 1),
            },
            erwartet => (erwartet == zeichen).then_some(zeiger + 1),
        }
    }

    pub(crate) fn menge(muster: &[char], zeiger: usize, zeichen: char) -> Option<(usize, bool)> {
        let mut stelle = zeiger + 1;
        let nicht = muster.get(stelle) == Some(&'!');
        if nicht {
            stelle += 1;
        }
        let anfang = stelle;
        let mut treffer = false;
        loop {
            let erstes = *muster.get(stelle)?;
            if erstes == ']' && stelle > anfang {
                return Some((stelle + 1, treffer != nicht));
            }
            match (muster.get(stelle + 1), muster.get(stelle + 2)) {
                (Some('-'), Some(&letztes)) if letztes != ']' => {
                    treffer |= (erstes..=letztes).contains(&zeichen);
                    stelle += 3;
                }
                _ => {
                    treffer |= erstes == zeichen;
                    stelle += 1;
                }
            }
        }
    }
}

pub(crate) struct Momentaufnahme {
    pub(crate) ordner: PathBuf,
}

impl Momentaufnahme {
    pub(crate) const VERBOTEN: &'static str = "Bash,Edit,Write,MultiEdit,NotebookEdit,WebFetch,WebSearch,Task";

    pub(crate) const MODELL: &'static str = "moment";
    pub(crate) const SPRACHEN: &'static [(&'static str, &'static str)] =
        &[(".rs", "Rust"), (".js", "JavaScript"), (".mjs", "JavaScript"), (".ts", "TypeScript"), (".py", "Python"), (".html", "HTML"), (".css", "CSS"), (".toml", "TOML"), (".md", "Markdown")];
    pub(crate) const AUSLASSEN: &'static [&'static str] = &["target", "node_modules", ".git", ".venv", "dist", "pkg", "__pycache__"];
    pub(crate) const NEBENSACHEN: &'static [&'static str] = &["Cargo.lock", "package-lock.json", "pnpm-lock.yaml", "uv.lock", "CHANGELOG.md"];
    pub(crate) const DIFF: usize = 40_000;
    pub(crate) const REGELDIFF: usize = 12_000;
    pub(crate) const LESEZIEL: i64 = 8;
    pub(crate) const RECHT: u32 = 0o644;
    pub(crate) const VERLAUFZEILEN: usize = 500;
    pub(crate) const FORMAT: &'static str = concat!(
        "Schreibe auf Deutsch in sehr einfachen, kurzen Sätzen, ohne Fachwörter, wo es geht. Antworte am Ende genau ",
        "mit diesem Block und sonst nichts danach:\n",
        "<moment>{{\"kurz\": \"ein Satz: was das Projekt ist\", \"kann\": [\"3 bis 6 kurze Punkte: was es heute ",
        "schon kann\"], \"teile\": [{{\"name\": \"Name eines Bausteins\", \"was\": \"ein kurzer Satz\"}}], ",
        "\"stand\": \"ein bis zwei Sätze: wo das Projekt gerade steht\", \"offen\": [\"bis zu 4 kurze Punkte: was ",
        "fehlt oder als Nächstes kommt\"]}}</moment>\nHöchstens 6 Teile. Nichts erfinden, was nicht im Code oder ",
        "in der CLAUDE.md steht. Prüfläufe, Zeitpläne und Veröffentlichung macht der Tower, nicht das Projekt: ",
        "nenne sie nicht als offen."
    );
    pub(crate) const VOLL: &'static str = concat!(
        "Mach eine Momentaufnahme dieses Projekts für einen Menschen ohne Programmierkenntnisse. Lies zuerst die ",
        "CLAUDE.md, dann README, Cargo.toml bzw. package.json und die wichtigsten Quelldateien. Ändere nichts. "
    );
    pub(crate) const NACHTRAG: &'static str = concat!(
        "Du pflegst die Momentaufnahme dieses Projekts. Das ganze Projekt wurde schon gelesen, das Ergebnis steht ",
        "unten. Lies es nicht noch einmal. Ändere nichts.\n\nBisherige Aufnahme:\n{bild}\n\n",
        "Seitdem geänderte Dateien ({anzahl}):\n{dateien}\n\nÄnderungen im Code:\n{diff}\n\n",
        "Änderungen an der CLAUDE.md:\n{regeln}\n\n",
        "Öffne höchstens die geänderten Dateien, und nur, wenn die Änderungen oben nicht reichen. Behalte alles, ",
        "was noch stimmt, und passe nur an, was die Änderungen betreffen. "
    );

    pub(crate) fn runden(modus: &str) -> &'static str {
        match modus {
            "voll" => "25",
            "nachtrag" => "8",
            _ => "2",
        }
    }

    pub(crate) fn lesen(ordner: &Path, kennung: &str) -> JsonWert {
        let gelesen = fs::read(ordner.join(format!("{kennung}.json"))).ok().and_then(|inhalt| JsonLeser::lesen(&inhalt).ok());
        gelesen.filter(|wert| matches!(wert, JsonWert::Tafel(_))).unwrap_or(JsonWert::Tafel(Vec::new()))
    }

    pub(crate) fn glatt(text: &str) -> &str {
        text.trim_matches(Projektliste::leer)
    }

    pub(crate) fn mit(basis: &JsonWert, paare: Vec<(&str, JsonWert)>) -> JsonWert {
        let mut aus = basis.clone();
        for (name, wert) in paare {
            aus.setzen(name, wert);
        }
        aus
    }

    pub(crate) fn ganz(wert: Option<&JsonWert>, sonst: i64) -> i64 {
        match wert {
            Some(JsonWert::Ganz(ziffern)) => ziffern.parse().unwrap_or(sonst),
            Some(JsonWert::Komma(zahl)) if zahl.is_finite() => *zahl as i64,
            Some(JsonWert::Wahrheit(wahr)) => i64::from(*wahr),
            _ => sonst,
        }
    }

    pub(crate) fn zahl(wert: i64) -> JsonWert {
        JsonWert::Ganz(wert.to_string())
    }

    pub(crate) fn textliste(texte: Vec<String>) -> JsonWert {
        JsonWert::Liste(texte.into_iter().map(JsonWert::Text).collect())
    }

    pub(crate) fn liste(wert: Option<&JsonWert>, anzahl: usize) -> JsonWert {
        match wert {
            Some(JsonWert::Liste(punkte)) => Self::textliste(punkte.iter().take(anzahl).map(|punkt| Vorlage::anfang(&Strom::wort(Some(punkt)), 240)).collect()),
            _ => JsonWert::Liste(Vec::new()),
        }
    }

    pub(crate) fn block<'a>(antwort: &'a str, marke: &str) -> Option<&'a str> {
        let anfang = antwort.find(&format!("<{marke}>"))? + marke.len() + 2;
        let ende = antwort[anfang..].find(&format!("</{marke}>"))?;
        Some(&antwort[anfang..anfang + ende])
    }

    pub(crate) fn json_block(antwort: &str, marke: &str) -> Option<JsonWert> {
        match JsonLeser::lesen(Self::block(antwort, marke)?.as_bytes()) {
            Ok(wert @ JsonWert::Tafel(_)) => Some(wert),
            _ => None,
        }
    }

    pub(crate) fn ablegen(ziel: &Path, inhalt: &str) -> io::Result<()> {
        let zwischen = ziel.with_extension("tmp");
        fs::write(&zwischen, inhalt)?;
        fs::set_permissions(&zwischen, fs::Permissions::from_mode(Self::RECHT))?;
        fs::rename(&zwischen, ziel)
    }

    pub(crate) fn merken(&self, kennung: &str, daten: &JsonWert) -> io::Result<()> {
        fs::create_dir_all(&self.ordner)?;
        Self::ablegen(&self.ordner.join(format!("{kennung}.json")), &JsonSchreiber::ZEILE.text(daten))
    }

    pub(crate) fn verlaufdatei(&self, kennung: &str) -> PathBuf {
        self.ordner.join(format!("{kennung}-verlauf.jsonl"))
    }

    pub(crate) fn regelkopie(&self, kennung: &str) -> PathBuf {
        self.ordner.join(format!("{kennung}-regeln.md"))
    }

    pub(crate) fn vormerken(&self, kennung: &str, phase: &str, modus: &str, jetzt: f64) -> io::Result<()> {
        let alt = Self::lesen(&self.ordner, kennung);
        let gemerkt = Self::mit(
            &alt,
            vec![
                ("status", Auswertung::wort("läuft")),
                ("phase", Auswertung::wort(phase)),
                ("modus", Auswertung::wort(modus)),
                ("beginn", JsonWert::Komma(jetzt)),
                ("gesamt", Self::zahl(1)),
                ("grund", JsonWert::Nichts),
            ],
        );
        self.merken(kennung, &gemerkt)
    }

    pub(crate) fn pakete(ordner: &Path) -> JsonWert {
        let leer = JsonWert::Liste(Vec::new());
        let (Ok(wurzel), Ok((_, manifeste))) = (Projekt::manifest(ordner, Path::new(Projekt::MANIFEST)), Projekt::pakete(ordner)) else { return leer };
        let gemeinsam = wurzel.feld("workspace").and_then(|bereich| bereich.feld("package")).and_then(|paket| paket.feld("version"));
        let mut liste = Vec::new();
        for manifest in manifeste {
            let Ok(inhalt) = Projekt::manifest(ordner, Path::new(&manifest)) else { continue };
            let Some(paket) = inhalt.feld("package") else { continue };
            let Some(name) = paket.feld("name").filter(|name| KiAntwort::wahr(Some(name))) else { continue };
            let version = match paket.feld("version") {
                Some(JsonWert::Tafel(_)) => gemeinsam,
                eigen => eigen,
            };
            let version = if KiAntwort::wahr(version) { Strom::wort(version) } else { String::new() };
            let privat = matches!(paket.feld("publish"), Some(JsonWert::Wahrheit(false)));
            liste.push(Auswertung::tafel(vec![("name", name.clone()), ("version", JsonWert::Text(version)), ("privat", JsonWert::Wahrheit(privat))]));
        }
        JsonWert::Liste(liste)
    }

    pub(crate) fn endung(name: &str) -> &str {
        match name.rfind('.') {
            Some(stelle) if stelle > 0 && stelle + 1 < name.len() => &name[stelle..],
            _ => "",
        }
    }

    pub(crate) fn wortzeichen(zeichen: char) -> bool {
        zeichen.is_alphanumeric() || zeichen == '_'
    }

    pub(crate) fn tests(text: &str) -> usize {
        let zeichen: Vec<char> = text.chars().collect();
        let (mut zahl, mut stelle) = (0, 0);
        while stelle < zeichen.len() {
            let ende = if zeichen[stelle] == '#' && zeichen.get(stelle + 1) == Some(&'[') { Self::attribut(&zeichen, stelle + 2) } else { None };
            let ende = ende.or_else(|| if stelle == 0 || zeichen[stelle - 1] == '\n' { Self::testaufruf(&zeichen, stelle) } else { None });
            match ende {
                Some(ende) => {
                    zahl += 1;
                    stelle = ende;
                }
                None => stelle += 1,
            }
        }
        zahl
    }

    pub(crate) fn attribut(zeichen: &[char], von: usize) -> Option<usize> {
        let mut stelle = von;
        loop {
            let ende = stelle + zeichen[stelle..].iter().take_while(|eins| Self::wortzeichen(**eins)).count();
            let wort: String = zeichen[stelle..ende].iter().collect();
            if zeichen.get(ende) == Some(&']') && wort == "test" {
                return Some(ende + 1);
            }
            if ende > stelle && zeichen.get(ende) == Some(&':') && zeichen.get(ende + 1) == Some(&':') {
                stelle = ende + 2;
                continue;
            }
            return None;
        }
    }

    pub(crate) fn testaufruf(zeichen: &[char], von: usize) -> Option<usize> {
        let stelle = von + zeichen[von..].iter().take_while(|eins| Projektliste::leer(**eins)).count();
        ["test(", "it("].iter().find(|wort| zeichen[stelle..].iter().zip(wort.chars()).filter(|(ist, soll)| *ist == soll).count() == wort.chars().count()).map(|wort| stelle + wort.chars().count())
    }

    pub(crate) fn unsicher(text: &str) -> usize {
        let zeichen: Vec<char> = text.chars().collect();
        let (mut zahl, mut stelle) = (0, 0);
        let wort: Vec<char> = "unsafe".chars().collect();
        while stelle + wort.len() <= zeichen.len() {
            if zeichen[stelle..stelle + wort.len()] != wort[..] || (stelle > 0 && Self::wortzeichen(zeichen[stelle - 1])) {
                stelle += 1;
                continue;
            }
            let leer = zeichen[stelle + wort.len()..].iter().take_while(|eins| Projektliste::leer(**eins)).count();
            let danach = stelle + wort.len() + leer;
            let passt = leer > 0
                && (zeichen.get(danach) == Some(&'{')
                    || ["fn", "impl", "trait", "extern"].iter().any(|schluessel| {
                        let laenge = schluessel.chars().count();
                        zeichen.len() >= danach + laenge
                            && zeichen[danach..danach + laenge].iter().copied().eq(schluessel.chars())
                            && !zeichen.get(danach + laenge).is_some_and(|eins| Self::wortzeichen(*eins))
                    }));
            if passt {
                zahl += 1;
                stelle = danach;
            } else {
                stelle += wort.len();
            }
        }
        zahl
    }

    pub(crate) fn zaehlen(ordner: &Path, sprachen: &mut Vec<(&'static str, i64)>, summen: &mut [i64; 3]) {
        let Ok(eintraege) = fs::read_dir(ordner) else { return };
        let mut eintraege: Vec<_> = eintraege.filter_map(Result::ok).collect();
        eintraege.sort_by_key(fs::DirEntry::file_name);
        for eintrag in eintraege {
            let name = eintrag.file_name().to_string_lossy().into_owned();
            let pfad = eintrag.path();
            let Ok(art) = eintrag.file_type() else { continue };
            let ordnerlink = art.is_symlink() && pfad.is_dir();
            if art.is_dir() || ordnerlink {
                if !ordnerlink && !Self::AUSLASSEN.contains(&name.as_str()) && !name.starts_with('.') {
                    Self::zaehlen(&pfad, sprachen, summen);
                }
                continue;
            }
            let Some(&(_, sprache)) = Self::SPRACHEN.iter().find(|(endung, _)| *endung == Self::endung(&name)) else { continue };
            let Ok(roh) = fs::read(&pfad) else { continue };
            let text = String::from_utf8_lossy(&roh).replace("\r\n", "\n").replace('\r', "\n");
            summen[0] += 1;
            let zeilen = Tagebuch::zeilen(&text).iter().filter(|zeile| !Self::glatt(zeile).is_empty()).count() as i64;
            match sprachen.iter_mut().find(|(bekannt, _)| *bekannt == sprache) {
                Some(paar) => paar.1 += zeilen,
                None => sprachen.push((sprache, zeilen)),
            }
            if matches!(sprache, "Rust" | "JavaScript" | "TypeScript" | "Python") {
                summen[1] += Self::tests(&text) as i64;
            }
            if sprache == "Rust" {
                summen[2] += Self::unsicher(&text) as i64;
            }
        }
    }

    pub(crate) fn code(ordner: &Path) -> JsonWert {
        let (mut sprachen, mut summen) = (Vec::new(), [0, 0, 0]);
        Self::zaehlen(ordner, &mut sprachen, &mut summen);
        sprachen.sort_by_key(|(_, zeilen)| -zeilen);
        let sprachen = sprachen.into_iter().map(|(name, zeilen)| JsonWert::Liste(vec![Auswertung::wort(name), Self::zahl(zeilen)])).collect();
        Auswertung::tafel(vec![("sprachen", JsonWert::Liste(sprachen)), ("dateien", Self::zahl(summen[0])), ("tests", Self::zahl(summen[1])), ("unsafe", Self::zahl(summen[2]))])
    }

    pub(crate) fn geschichte<K: Ki, P: Prozess + Clone>(ki: &KiHilfe<K, P>, ordner: &Path) -> JsonWert {
        let git = ki.git(ordner);
        let lesen = || -> Option<JsonWert> {
            let zeile = git.aufruf(&["log", "-1", "--format=%H%x1f%h%x1f%ct%x1f%s"], None).ok()?;
            let [voll, kurz, zeit, betreff] = zeile.splitn(4, '\x1f').collect::<Vec<_>>()[..] else { return None };
            let zeit: i64 = zeit.parse().ok()?;
            let commits = git.aufruf(&["rev-list", "--count", "HEAD"], None).ok()?;
            let commits: i64 = if commits.is_empty() { 0 } else { commits.parse().ok()? };
            Some(Auswertung::tafel(vec![
                ("voll", Auswertung::wort(voll)),
                ("sha", Auswertung::wort(kurz)),
                ("zeit", Self::zahl(zeit)),
                ("betreff", JsonWert::Text(Vorlage::anfang(betreff, 160))),
                ("commits", Self::zahl(commits)),
            ]))
        };
        lesen().unwrap_or(JsonWert::Tafel(Vec::new()))
    }

    pub(crate) fn ziffernende(zeichen: &[char], von: usize) -> usize {
        von + zeichen.get(von..).unwrap_or_default().iter().take_while(|eins| eins.is_ascii_digit()).count()
    }

    pub(crate) fn dreiteilig(zeichen: &[char], von: usize) -> Option<usize> {
        let mut stelle = von;
        for teil in 0..3 {
            let ende = Self::ziffernende(zeichen, stelle);
            if ende == stelle {
                return None;
            }
            stelle = ende;
            if teil < 2 {
                if zeichen.get(stelle) != Some(&'.') {
                    return None;
                }
                stelle += 1;
            }
        }
        Some(stelle)
    }

    pub(crate) fn versionswort(zeichen: &[char], von: usize) -> Option<usize> {
        let ende = Self::dreiteilig(zeichen, von)?;
        Some(ende + zeichen[ende..].iter().take_while(|eins| Self::wortzeichen(**eins) || matches!(**eins, '.' | '-')).count())
    }

    pub(crate) fn versionsanfang(zeichen: &[char], von: usize) -> Option<(usize, usize)> {
        let ohne = von + usize::from(zeichen.get(von) == Some(&'['));
        let kandidaten = if zeichen.get(ohne) == Some(&'v') { vec![ohne + 1, ohne] } else { vec![ohne] };
        kandidaten.into_iter().find_map(|start| Self::versionswort(zeichen, start).map(|ende| (start, ende)))
    }

    pub(crate) fn versionszeile(betreff: &str) -> Option<(String, String)> {
        let zeichen: Vec<char> = betreff.chars().collect();
        for stelle in 1..zeichen.len() {
            if !Projektliste::leer(zeichen[stelle]) {
                continue;
            }
            let weiter = stelle + zeichen[stelle..].iter().take_while(|eins| Projektliste::leer(**eins)).count();
            let kandidaten = if zeichen.get(weiter) == Some(&'v') { vec![weiter + 1, weiter] } else { vec![weiter] };
            for start in kandidaten {
                let Some(ende) = Self::versionswort(&zeichen, start).filter(|ende| zeichen.get(*ende) == Some(&':')) else { continue };
                let rest = &zeichen[ende + 1..];
                let leer = rest.iter().take_while(|eins| Projektliste::leer(**eins)).count();
                let anfang = match (rest.len(), leer) {
                    (0, _) => continue,
                    (laenge, leer) if leer == laenge => laenge - 1,
                    (_, leer) => leer,
                };
                return Some((zeichen[start..ende].iter().collect(), rest[anfang..].iter().collect()));
            }
        }
        None
    }

    pub(crate) fn ohne_nummer(text: &str) -> String {
        let zeichen: Vec<char> = text.chars().collect();
        let Some(ende) = zeichen.len().checked_sub(1).filter(|ende| zeichen[*ende] == ')') else { return text.to_owned() };
        let ziffern = zeichen[..ende].iter().rev().take_while(|eins| eins.is_ascii_digit()).count();
        let Some(klammer) = ende.checked_sub(ziffern + 2).filter(|_| ziffern > 0) else { return text.to_owned() };
        if zeichen[klammer] != '(' || zeichen[klammer + 1] != '#' {
            return text.to_owned();
        }
        let leer = zeichen[..klammer].iter().rev().take_while(|eins| Projektliste::leer(**eins)).count();
        zeichen[..klammer - leer].iter().collect()
    }

    pub(crate) fn abschnitt(zeile: &str) -> Option<Option<String>> {
        let zeichen: Vec<char> = zeile.chars().collect();
        if zeichen.len() < 3 || zeichen[..2] != ['#', '#'] || !Projektliste::leer(zeichen[2]) {
            return None;
        }
        let weiter = 2 + zeichen[2..].iter().take_while(|eins| Projektliste::leer(**eins)).count();
        Some(Self::versionsanfang(&zeichen, weiter).map(|(start, ende)| zeichen[start..ende].iter().collect()))
    }

    pub(crate) fn erste_version(zeile: &str) -> String {
        let zeichen: Vec<char> = zeile.chars().collect();
        (0..zeichen.len()).find_map(|stelle| Self::dreiteilig(&zeichen, stelle).map(|ende| zeichen[stelle..ende].iter().collect())).unwrap_or_default()
    }

    pub(crate) fn erstes_datum(zeile: &str) -> String {
        let zeichen: Vec<char> = zeile.chars().collect();
        let form = |fenster: &[char]| fenster.iter().enumerate().all(|(stelle, eins)| if matches!(stelle, 4 | 7) { *eins == '-' } else { eins.is_ascii_digit() });
        zeichen.windows(10).find(|fenster| form(fenster)).map(|fenster| fenster.iter().collect()).unwrap_or_default()
    }

    pub(crate) fn eintrag(version: String, datum: String, punkte: Vec<String>) -> JsonWert {
        Auswertung::tafel(vec![("version", JsonWert::Text(version)), ("datum", JsonWert::Text(datum)), ("punkte", Self::textliste(punkte))])
    }

    pub(crate) fn chronik<K: Ki, P: Prozess + Clone>(ki: &KiHilfe<K, P>, ordner: &Path) -> JsonWert {
        let git = ki.git(ordner);
        let datei = ordner.join("CHANGELOG.md");
        let im_repo = git.aufruf(&["ls-files", "CHANGELOG.md"], None).is_ok_and(|ausgabe| !ausgabe.is_empty());
        let mut eintraege: Vec<(String, String, Vec<String>)> = Vec::new();
        if im_repo && datei.is_file() {
            let text = String::from_utf8_lossy(&fs::read(&datei).unwrap_or_default()).replace("\r\n", "\n").replace('\r', "\n");
            for zeile in Tagebuch::zeilen(&text) {
                let glatt = Self::glatt(zeile);
                if let Some(version) = Self::abschnitt(glatt) {
                    eintraege.push((version.unwrap_or_else(|| Self::erste_version(zeile)), Self::erstes_datum(zeile), Vec::new()));
                } else if let Some(letzter) = eintraege.last_mut().filter(|letzter| letzter.2.len() < 6 && (glatt.starts_with("- ") || glatt.starts_with("* "))) {
                    letzter.2.push(Vorlage::anfang(Self::glatt(&glatt[2..]), 220));
                }
                if eintraege.len() > 12 {
                    eintraege.pop();
                    break;
                }
            }
        } else {
            let log = git.aufruf(&["log", "-200", "--format=%cs%x1f%s"], None).unwrap_or_default();
            for zeile in Tagebuch::zeilen(&log) {
                let (datum, betreff) = zeile.split_once('\x1f').unwrap_or((zeile, ""));
                if let Some((version, rest)) = Self::versionszeile(Self::glatt(betreff)).filter(|_| eintraege.len() < 12) {
                    eintraege.push((version, datum.to_owned(), vec![Vorlage::anfang(&Self::ohne_nummer(&rest), 220)]));
                }
            }
        }
        let eintraege = eintraege.into_iter().map(|(version, datum, punkte)| Self::eintrag(version, datum, punkte)).collect();
        Auswertung::tafel(vec![("im_repo", JsonWert::Wahrheit(im_repo)), ("eintraege", JsonWert::Liste(eintraege))])
    }

    pub(crate) fn fakten<K: Ki, P: Prozess + Clone>(ki: &KiHilfe<K, P>, projekt: &Projekt) -> JsonWert {
        Auswertung::tafel(vec![
            ("pakete", Self::pakete(&projekt.ordner)),
            ("code", Self::code(&projekt.ordner)),
            ("git", Self::geschichte(ki, &projekt.ordner)),
            ("chronik", Self::chronik(ki, &projekt.ordner)),
        ])
    }

    pub(crate) fn stand(fakten: &JsonWert, regeln: &str) -> String {
        let sha = Strom::wort(fakten.feld("git").and_then(|git| git.feld("sha")));
        Secret::hex(&Sha256::digest(format!("{sha}\n{regeln}").as_bytes()))[..16].to_owned()
    }

    pub(crate) fn saeubern(antwort: &str) -> Option<JsonWert> {
        let bild = Self::json_block(antwort, "moment")?;
        if Self::glatt(&Strom::wort(bild.feld("kurz"))).is_empty() {
            return None;
        }
        let teile: Vec<JsonWert> = match bild.feld("teile") {
            Some(JsonWert::Liste(teile)) => teile
                .iter()
                .filter(|teil| matches!(teil, JsonWert::Tafel(_)))
                .take(6)
                .map(|teil| {
                    Auswertung::tafel(vec![
                        ("name", JsonWert::Text(Vorlage::anfang(&Strom::wort(teil.feld("name")), 60))),
                        ("was", JsonWert::Text(Vorlage::anfang(&Strom::wort(teil.feld("was")), 200))),
                    ])
                })
                .collect(),
            _ => Vec::new(),
        };
        Some(Auswertung::tafel(vec![
            ("kurz", JsonWert::Text(Vorlage::anfang(&Strom::wort(bild.feld("kurz")), 300))),
            ("kann", Self::liste(bild.feld("kann"), 6)),
            ("teile", JsonWert::Liste(teile)),
            ("stand", JsonWert::Text(Vorlage::anfang(&Strom::wort(bild.feld("stand")), 400))),
            ("offen", Self::liste(bild.feld("offen"), 4)),
        ]))
    }

    pub(crate) fn unterschied<K: Ki, P: Prozess + Clone>(&self, ki: &KiHilfe<K, P>, projekt: &Projekt, basis: &str, regeln: &str) -> Result<(Vec<String>, String, String), Fehlschlag> {
        let git = ki.git(&projekt.ordner);
        let bereich = format!("{basis}..HEAD");
        let dateien = git.aufruf(&["diff", "--name-only", &bereich], None)?;
        let wichtig: Vec<String> = Tagebuch::zeilen(&dateien)
            .into_iter()
            .filter(|pfad| !Self::glatt(pfad).is_empty())
            .filter(|pfad| !Self::NEBENSACHEN.contains(&pfad.rsplit('/').next().unwrap_or(pfad)))
            .map(str::to_owned)
            .collect();
        let mut diff = if wichtig.is_empty() {
            String::new()
        } else {
            let mut argumente = vec!["diff", "--no-color", "--unified=2", bereich.as_str(), "--"];
            argumente.extend(wichtig.iter().map(String::as_str));
            git.aufruf(&argumente, None)?
        };
        if diff.chars().count() > Self::DIFF {
            diff = format!("{}\n… gekürzt, öffne bei Bedarf die Datei selbst", Vorlage::anfang(&diff, Self::DIFF));
        }
        let vorher = fs::read(self.regelkopie(&projekt.kennung)).map(|roh| String::from_utf8_lossy(&roh).into_owned()).unwrap_or_default();
        let regeldiff = Vorlage::anfang(&Zeilenvergleich::unterschied(&vorher, regeln, "vorher", "jetzt", 1), Self::REGELDIFF);
        Ok((wichtig, diff, regeldiff))
    }

    pub(crate) fn aufnehmen<K: Ki, P: Prozess + Clone>(&self, ki: &KiHilfe<K, P>, tagebuch: &Tagebuch, projekt: &Projekt, voll: bool, lage: &mut Kassenlage) -> Result<(), String> {
        let beginn = Instant::now();
        let ergebnis = self.aufnahme(ki, tagebuch, projekt, voll, lage);
        let (kurz, kosten) = match &ergebnis {
            Ok((kurz, kosten)) => (kurz.clone(), *kosten),
            Err(grund) => (format!("nicht gespeichert: {grund}"), 0.0),
        };
        Auswertung::protokollieren::<Self>("aufnehmen", &projekt.kennung, beginn, kosten, &kurz);
        ergebnis.map(|_| ()).map_err(|grund| format!("Momentaufnahme von {} nicht gespeichert: {grund}", projekt.kennung))
    }

    pub(crate) fn aufnahme<K: Ki, P: Prozess + Clone>(&self, ki: &KiHilfe<K, P>, tagebuch: &Tagebuch, projekt: &Projekt, voll: bool, lage: &mut Kassenlage) -> io::Result<(String, f64)> {
        let kennung = projekt.kennung.as_str();
        let jetzt = (ki.jetzt)();
        let alt = Self::lesen(&self.ordner, kennung);
        let regeln = projekt.regeln_lesen();
        let fakten = Self::fakten(ki, projekt);
        let stand = Self::stand(&fakten, &regeln);
        let sha = Strom::wort(fakten.feld("git").and_then(|git| git.feld("voll")));
        let hat_bild = KiAntwort::wahr(alt.feld("bild"));
        let mut ruhe = match &alt {
            JsonWert::Tafel(paare) => JsonWert::Tafel(paare.iter().filter(|(name, _)| !matches!(name.as_str(), "phase" | "beginn" | "gesamt")).cloned().collect()),
            _ => JsonWert::Tafel(Vec::new()),
        };
        ruhe.setzen("status", if hat_bild { Auswertung::wort("fertig") } else { alt.feld("status").cloned().unwrap_or_else(|| Auswertung::wort("leer")) });
        if !voll && hat_bild && matches!(alt.feld("stand"), Some(JsonWert::Text(gemerkt)) if *gemerkt == stand) {
            self.merken(kennung, &Self::mit(&ruhe, vec![("fakten", fakten), ("zeit", JsonWert::Komma(jetzt))]))?;
            return Ok(("unverändert".to_owned(), 0.0));
        }
        let (mut modus, mut wichtig, mut diff, mut regeldiff) = ("voll", Vec::new(), String::new(), String::new());
        let basis = alt.feld("basis").filter(|basis| KiAntwort::wahr(Some(basis)));
        if let (false, true, Some(basis)) = (voll, hat_bild, basis)
            && let Ok((dateien, aenderung, regelaenderung)) = self.unterschied(ki, projekt, &Strom::wort(Some(basis)), &regeln)
        {
            modus = if dateien.is_empty() { "regeln" } else { "nachtrag" };
            (wichtig, diff, regeldiff) = (dateien, aenderung, regelaenderung);
        }
        if modus == "regeln" && regeldiff.is_empty() {
            self.merken(kennung, &Self::mit(&ruhe, vec![("fakten", fakten), ("stand", Auswertung::wort(&stand)), ("basis", Auswertung::wort(&sha)), ("zeit", JsonWert::Komma(jetzt))]))?;
            fs::write(self.regelkopie(kennung), &regeln)?;
            return Ok(("Regeln unverändert".to_owned(), 0.0));
        }
        let schluessel = ki.schluessel(Some(kennung));
        let sperre = match &schluessel {
            Some(_) => lage.sperre(false),
            None => Some("auf dem Tower fehlt der API-Schlüssel".to_owned()),
        };
        if let Some(sperre) = sperre {
            self.merken(kennung, &Self::mit(&ruhe, vec![("status", Auswertung::wort("wartet")), ("grund", JsonWert::Text(sperre.clone())), ("fakten", fakten), ("zeit", JsonWert::Komma(jetzt))]))?;
            return Ok((format!("wartet: {sperre}"), 0.0));
        }
        let schluessel = schluessel.unwrap_or_default();
        let gesamt = if modus == "voll" { Self::ganz(fakten.feld("code").and_then(|code| code.feld("dateien")), 1).min(Self::LESEZIEL) } else { wichtig.len() as i64 };
        let beginn = alt.feld("beginn").filter(|beginn| KiAntwort::wahr(Some(beginn))).cloned().unwrap_or(JsonWert::Komma(jetzt));
        let laeuft = vec![
            ("status", Auswertung::wort("läuft")),
            ("phase", Auswertung::wort("lesen")),
            ("modus", Auswertung::wort(modus)),
            ("beginn", beginn),
            ("gesamt", Self::zahl(gesamt.max(1))),
            ("fakten", fakten.clone()),
            ("grund", JsonWert::Nichts),
        ];
        self.merken(kennung, &Self::mit(&ruhe, laeuft))?;
        let verlauf = self.verlaufdatei(kennung);
        let _ = fs::remove_file(&verlauf);
        let lesen = KiHilfe::<Claude>::LESEN;
        let (auftrag, werkzeuge, verboten) = if modus == "voll" {
            (format!("{}{}", Self::VOLL, Self::FORMAT), lesen, Self::VERBOTEN.to_owned())
        } else {
            let bild = JsonSchreiber::DATEI.text(alt.feld("bild").unwrap_or(&JsonWert::Nichts));
            let vorlage = format!("{}{}", Self::NACHTRAG, Self::FORMAT);
            let dateien = Vorlage::fuellen(
                &vorlage,
                &[
                    ("bild", &bild),
                    ("anzahl", &wichtig.len().to_string()),
                    ("dateien", &Self::oder(wichtig.iter().take(200).cloned().collect::<Vec<_>>().join("\n"), "keine")),
                    ("diff", &Self::oder(diff, "keine")),
                    ("regeln", &Self::oder(regeldiff, "keine")),
                ],
            );
            let verboten = if wichtig.is_empty() { format!("{},Read,Glob,Grep,TodoWrite", Self::VERBOTEN) } else { Self::VERBOTEN.to_owned() };
            (dateien, if wichtig.is_empty() { "" } else { lesen }, verboten)
        };
        let frage = KiFrage::neu(Self::MODELL, Self::runden(modus), auftrag, &projekt.ordner).map(|frage| frage.mit_werkzeugen(werkzeuge, &verboten).mit_verlauf(&verlauf));
        let antwort = ki.stellen(frage, &schluessel, lage, false);
        let Some(bild) = Self::saeubern(&antwort.text) else {
            let gescheitert = vec![("status", Auswertung::wort("gescheitert")), ("grund", Auswertung::wort("Die KI hat keine Aufnahme geliefert.")), ("fakten", fakten)];
            self.merken(kennung, &Self::mit(&ruhe, gescheitert))?;
            if let Err(grund) = tagebuch.schreiben("moment", "Momentaufnahme ist nicht gelungen", kennung) {
                Self::log("tagebuch", &[("projekt", kennung), ("ergebnis", &format!("Tagebuch nicht geschrieben: {grund}"))]);
            }
            return Ok(("keine Aufnahme geliefert".to_owned(), antwort.kosten));
        };
        fs::write(self.regelkopie(kennung), &regeln)?;
        let bisher = [alt.feld("gesamtkosten"), alt.feld("kosten")].into_iter().flatten().find(|wert| KiAntwort::wahr(Some(wert))).and_then(Projektliste::zahl).unwrap_or(0.0);
        let fertig = vec![
            ("status", Auswertung::wort("fertig")),
            ("bild", bild),
            ("bild_zeit", JsonWert::Komma(jetzt)),
            ("zeit", JsonWert::Komma(jetzt)),
            ("fakten", fakten),
            ("stand", Auswertung::wort(&stand)),
            ("basis", Auswertung::wort(&sha)),
            ("modus", Auswertung::wort(modus)),
            ("kosten", JsonWert::Komma(Projektliste::runden_auf(antwort.kosten, 2))),
            ("gesamtkosten", JsonWert::Komma(Projektliste::runden_auf(bisher + antwort.kosten, 2))),
            ("dateien", Self::zahl(wichtig.len() as i64)),
            ("grund", JsonWert::Nichts),
        ];
        self.merken(kennung, &Self::mit(&ruhe, fertig))?;
        let was = match modus {
            "voll" => "alles gelesen".to_owned(),
            "nachtrag" => format!("{} geänderte Dateien nachgelesen", wichtig.len()),
            _ => "neue Regeln eingearbeitet".to_owned(),
        };
        let text = format!("Momentaufnahme: {was} ({:.2} $)", antwort.kosten);
        if let Err(grund) = tagebuch.schreiben("moment", &text, kennung) {
            Self::log("tagebuch", &[("projekt", kennung), ("ergebnis", &format!("Tagebuch nicht geschrieben: {grund}"))]);
        }
        Ok((was, antwort.kosten))
    }

    pub(crate) fn entfernen_pfad(schritt: &str) -> String {
        let zeichen: Vec<char> = schritt.chars().collect();
        let (mut aus, mut stelle) = (String::new(), 0);
        while stelle < zeichen.len() {
            match Self::pfadende(&zeichen, stelle) {
                Some(ende) => stelle = ende,
                None => {
                    aus.push(zeichen[stelle]);
                    stelle += 1;
                }
            }
        }
        aus
    }

    pub(crate) fn pfadende(zeichen: &[char], von: usize) -> Option<usize> {
        if zeichen[von] != '/' {
            return None;
        }
        let mut mitte = von + 1;
        loop {
            if zeichen.get(mitte) == Some(&'/') {
                let rest: String = zeichen[mitte + 1..].iter().take(9).collect();
                let name = ["projekte/", "ki/"].into_iter().find(|name| rest.starts_with(name));
                if let Some(name) = name {
                    let anfang = mitte + 1 + name.len();
                    let laenge = zeichen[anfang..].iter().take_while(|eins| **eins != '/' && !Projektliste::leer(**eins)).count();
                    if laenge > 0 && zeichen.get(anfang + laenge) == Some(&'/') {
                        return Some(anfang + laenge + 1);
                    }
                }
            }
            if mitte >= zeichen.len() || Projektliste::leer(zeichen[mitte]) {
                return None;
            }
            mitte += 1;
        }
    }

    pub(crate) fn fortschritt(&self, kennung: &str, daten: &JsonWert, jetzt: f64) -> Option<JsonWert> {
        if !matches!(daten.feld("status"), Some(JsonWert::Text(status)) if status == "läuft") {
            return None;
        }
        let mut phase = daten.feld("phase").cloned().unwrap_or_else(|| Auswertung::wort("lesen"));
        let (mut gelesen, mut schritt): (Vec<String>, String) = (Vec::new(), String::new());
        let text = fs::read(self.verlaufdatei(kennung)).map(|roh| String::from_utf8_lossy(&roh).into_owned()).unwrap_or_default();
        let zeilen = Tagebuch::zeilen(&text);
        for zeile in &zeilen[zeilen.len().saturating_sub(Self::VERLAUFZEILEN)..] {
            let Ok(eintrag @ JsonWert::Tafel(_)) = JsonLeser::lesen(zeile.as_bytes()) else { continue };
            match eintrag.feld("art") {
                Some(JsonWert::Text(art)) if art == "tut" => {
                    schritt = Self::entfernen_pfad(&Strom::wort(eintrag.feld("text")));
                    if let Some(datei) = schritt.strip_prefix("liest ").filter(|datei| !gelesen.iter().any(|bekannt| bekannt == datei)) {
                        gelesen.push(datei.to_owned());
                    }
                }
                Some(JsonWert::Text(art)) if art == "ende" => phase = Auswertung::wort("schreiben"),
                _ => {}
            }
        }
        let gesamt = Self::ganz(daten.feld("gesamt").filter(|gesamt| KiAntwort::wahr(Some(gesamt))), 1).max(1);
        let prozent = match &phase {
            JsonWert::Text(phase) if phase == "holen" => 3,
            JsonWert::Text(phase) if phase == "zählen" => 8,
            JsonWert::Text(phase) if phase == "schreiben" => 97,
            _ => 10 + ((82.0 * gelesen.len() as f64 / gesamt as f64).round_ties_even() as i64).min(82),
        };
        let beginn = daten.feld("beginn").filter(|beginn| KiAntwort::wahr(Some(beginn))).and_then(Projektliste::zahl).unwrap_or(jetzt);
        Some(Auswertung::tafel(vec![
            ("phase", phase),
            ("prozent", Self::zahl(prozent)),
            ("gelesen", Self::zahl(gelesen.len() as i64)),
            ("gesamt", Self::zahl(gesamt)),
            ("schritt", JsonWert::Text(Vorlage::anfang(&schritt, 140))),
            ("sekunden", Self::zahl((jetzt - beginn).round_ties_even() as i64)),
        ]))
    }

    pub(crate) fn punkte(wert: Option<&JsonWert>, zeile: impl Fn(&JsonWert) -> String) -> String {
        match wert {
            Some(JsonWert::Liste(eintraege)) => eintraege.iter().map(|eintrag| format!("- {}", zeile(eintrag))).collect::<Vec<_>>().join("\n"),
            _ => String::new(),
        }
    }

    pub(crate) fn oder(text: String, sonst: &str) -> String {
        if text.is_empty() { sonst.to_owned() } else { text }
    }

    pub(crate) fn ueberblick(&self, kennung: &str) -> String {
        let daten = Self::lesen(&self.ordner, kennung);
        let Some(bild) = daten.feld("bild").filter(|bild| KiAntwort::wahr(Some(bild))) else { return String::new() };
        let teile = Self::punkte(bild.feld("teile"), |teil| format!("{}: {}", Strom::wort(teil.feld("name")), Strom::wort(teil.feld("was"))));
        let offen = Self::punkte(bild.feld("offen"), |punkt| Strom::wort(Some(punkt)));
        let sha = daten.feld("fakten").and_then(|fakten| fakten.feld("git")).and_then(|git| git.feld("sha"));
        format!(
            "\n\nÜberblick über das Projekt (Momentaufnahme, Code-Stand {}): {}\nBausteine:\n{}\nStand: {}\nOffen:\n{}\nNutze diesen Überblick, statt das ganze Projekt zu erkunden. Lies nur, was du für die Aufgabe brauchst.",
            Strom::wort(sha),
            Strom::wort(bild.feld("kurz")),
            Self::oder(teile, "- keine Angabe"),
            Strom::wort(bild.feld("stand")),
            Self::oder(offen, "- nichts")
        )
    }
}

pub(crate) struct Roadmap {
    pub(crate) ordner: PathBuf,
}

impl Roadmap {
    pub(crate) const MODELL: &'static str = "roadmap";
    pub(crate) const AUFTRAG: &'static str = concat!(
        "Du führst die Roadmap eines Softwareprojekts für einen Menschen ohne Programmierkenntnisse. Du hast keine ",
        "Werkzeuge, alles Nötige steht hier.\n\nMomentaufnahme:\n{bild}\n\nZahlen: {zahlen}\n\nVersionen:\n{chronik}",
        "\n\nAufträge bisher:\n{auftraege}\n\nRegeln (CLAUDE.md, gekürzt):\n{regeln}\n\nBisherige Roadmap:\n{alt}\n\n",
        "Behalte, was noch stimmt, und passe an, was sich geändert hat. Antworte auf Deutsch in einfachen, kurzen ",
        "Sätzen, am Ende genau mit diesem Block:\n",
        "<roadmap>{{\"einschaetzung\": \"zwei bis drei Sätze: wo das Projekt steht und wie gut es ist\", \"reife\": ",
        "Zahl von 0 bis 100, \"staerken\": [\"bis 4 Punkte\"], \"schwaechen\": [\"bis 4 Punkte\"], \"gabelungen\": ",
        "[{{\"titel\": \"Richtung in 2 bis 5 Wörtern\", \"weg\": \"ein Satz: wohin es geht\", \"dafuer\": \"ein ",
        "Satz\", \"dagegen\": \"ein Satz\", \"auftrag\": \"erster konkreter Auftrag in ein bis zwei Sätzen\"}}], ",
        "\"naechste\": [\"bis 5 nächste Schritte in sinnvoller Reihenfolge\"]}}</roadmap>\nZwei bis drei Gabelungen, ",
        "echte Alternativen, die zu den Regeln passen. Prüfläufe und Veröffentlichung macht der Tower. Nichts ",
        "erfinden."
    );
    pub(crate) const WEGE: &'static [&'static str] = &["titel", "weg", "dafuer", "dagegen", "auftrag"];

    pub(crate) fn merken(&self, kennung: &str, daten: &JsonWert) -> io::Result<()> {
        fs::create_dir_all(&self.ordner)?;
        Momentaufnahme::ablegen(&self.ordner.join(format!("{kennung}.json")), &JsonSchreiber::ZEILE.text(daten))?;
        Momentaufnahme::ablegen(&self.ordner.join(format!("{kennung}.md")), &Self::markdown(daten))
    }

    pub(crate) fn markdown(daten: &JsonWert) -> String {
        let Some(plan) = daten.feld("plan").filter(|plan| KiAntwort::wahr(Some(plan))) else { return "# Roadmap\n\nNoch keine Einschätzung.\n".to_owned() };
        let eintraege = |name: &str| match plan.feld(name) {
            Some(JsonWert::Liste(punkte)) => punkte.iter().map(|punkt| Strom::wort(Some(punkt))).collect(),
            _ => Vec::new(),
        };
        let wege: Vec<String> = match plan.feld("gabelungen") {
            Some(JsonWert::Liste(wege)) => wege
                .iter()
                .map(|weg| {
                    let feld = |name: &str| Strom::wort(weg.feld(name));
                    format!("### {}\n\n{}\n\n- Dafür: {}\n- Dagegen: {}\n- Erster Auftrag: {}\n", feld("titel"), feld("weg"), feld("dafuer"), feld("dagegen"), feld("auftrag"))
                })
                .collect(),
            _ => Vec::new(),
        };
        let teile = [
            format!("# Roadmap\n\n## Einschätzung\n\n{}\n\nReife: {} von 100\n", Strom::wort(plan.feld("einschaetzung")), Strom::wort(plan.feld("reife"))),
            format!("## Stärken\n\n{}", eintraege("staerken").iter().map(|punkt| format!("- {punkt}\n")).collect::<String>()),
            format!("## Schwächen\n\n{}", eintraege("schwaechen").iter().map(|punkt| format!("- {punkt}\n")).collect::<String>()),
            format!("## Gabelungen\n\n{}", wege.join("\n")),
            format!("## Nächste Schritte\n\n{}", eintraege("naechste").iter().enumerate().map(|(nummer, punkt)| format!("{}. {punkt}\n", nummer + 1)).collect::<String>()),
        ];
        teile.join("\n")
    }

    pub(crate) fn ganzzahl(wert: Option<&JsonWert>) -> i64 {
        let ziffern = |text: &str| {
            let (vorzeichen, rest) = match text.strip_prefix('-') {
                Some(rest) => (-1, rest),
                None => (1, text.strip_prefix('+').unwrap_or(text)),
            };
            let sauber = !rest.is_empty() && !rest.starts_with('_') && !rest.ends_with('_') && !rest.contains("__") && rest.chars().all(|zeichen| zeichen.is_ascii_digit() || zeichen == '_');
            sauber.then(|| rest.replace('_', "").parse::<i64>().map_or(vorzeichen * i64::MAX, |zahl| vorzeichen * zahl))
        };
        match wert {
            Some(JsonWert::Ganz(text)) => ziffern(text),
            Some(JsonWert::Text(text)) => ziffern(Momentaufnahme::glatt(text)),
            Some(JsonWert::Komma(zahl)) if zahl.is_finite() => Some(zahl.trunc() as i64),
            Some(JsonWert::Wahrheit(wahr)) => Some(i64::from(*wahr)),
            _ => None,
        }
        .unwrap_or(0)
    }

    pub(crate) fn saeubern(antwort: &str) -> Option<JsonWert> {
        let plan = Momentaufnahme::json_block(antwort, "roadmap")?;
        if Momentaufnahme::glatt(&Strom::wort(plan.feld("einschaetzung"))).is_empty() {
            return None;
        }
        let reife = Self::ganzzahl(plan.feld("reife")).clamp(0, 100);
        let gabelungen: Vec<JsonWert> = match plan.feld("gabelungen") {
            Some(JsonWert::Liste(wege)) => wege
                .iter()
                .filter(|weg| matches!(weg, JsonWert::Tafel(_)) && weg.feld("titel").is_some_and(|titel| KiAntwort::wahr(Some(titel))))
                .take(3)
                .map(|weg| JsonWert::Tafel(Self::WEGE.iter().map(|name| ((*name).to_owned(), JsonWert::Text(Vorlage::anfang(&Strom::wort(weg.feld(name)), 300)))).collect()))
                .collect(),
            _ => Vec::new(),
        };
        Some(Auswertung::tafel(vec![
            ("einschaetzung", JsonWert::Text(Vorlage::anfang(&Strom::wort(plan.feld("einschaetzung")), 600))),
            ("reife", Momentaufnahme::zahl(reife)),
            ("staerken", Momentaufnahme::liste(plan.feld("staerken"), 4)),
            ("schwaechen", Momentaufnahme::liste(plan.feld("schwaechen"), 4)),
            ("gabelungen", JsonWert::Liste(gabelungen)),
            ("naechste", Momentaufnahme::liste(plan.feld("naechste"), 5)),
        ]))
    }

    pub(crate) fn pflegen<K: Ki, P: Prozess + Clone>(
        &self,
        ki: &KiHilfe<K, P>,
        tagebuch: &Tagebuch,
        zustand: &Zustand,
        projekt: &Projekt,
        erzwingen: bool,
        lage: &mut Kassenlage,
    ) -> Result<(), String> {
        let beginn = Instant::now();
        let ergebnis = self.pflege(ki, tagebuch, zustand, projekt, erzwingen, lage);
        let (kurz, kosten) = match &ergebnis {
            Ok((kurz, kosten)) => (kurz.clone(), *kosten),
            Err(grund) => (format!("nicht gespeichert: {grund}"), 0.0),
        };
        Auswertung::protokollieren::<Self>("pflegen", &projekt.kennung, beginn, kosten, &kurz);
        ergebnis.map(|_| ()).map_err(|grund| format!("Roadmap von {} nicht gespeichert: {grund}", projekt.kennung))
    }

    pub(crate) fn pflege<K: Ki, P: Prozess + Clone>(
        &self,
        ki: &KiHilfe<K, P>,
        tagebuch: &Tagebuch,
        zustand: &Zustand,
        projekt: &Projekt,
        erzwingen: bool,
        lage: &mut Kassenlage,
    ) -> io::Result<(String, f64)> {
        let kennung = projekt.kennung.as_str();
        let moment = Momentaufnahme::lesen(&ki.orte.moment, kennung);
        let Some(bild) = moment.feld("bild").filter(|bild| KiAntwort::wahr(Some(bild))) else { return Ok(("keine Momentaufnahme".to_owned(), 0.0)) };
        let projekt_zustand = JsonWert::Tafel(zustand.projekt(kennung));
        let erledigt: Vec<&JsonWert> = match projekt_zustand.feld("erledigt") {
            Some(JsonWert::Liste(auftraege)) => {
                auftraege.iter().filter(|auftrag| matches!(auftrag, JsonWert::Tafel(_)) && !matches!(auftrag.feld("status"), Some(JsonWert::Text(status)) if status == "verworfen")).collect()
            }
            _ => Vec::new(),
        };
        let kennungen: Vec<String> = erledigt.iter().map(|auftrag| Auswertung::python_text(auftrag.feld("id"))).collect();
        let quelle = format!("{}|{}", Auswertung::python_text(moment.feld("stand")), kennungen.join(","));
        let basis = Secret::hex(&Sha256::digest(quelle.as_bytes()))[..16].to_owned();
        let alt = Momentaufnahme::lesen(&self.ordner, kennung);
        if !erzwingen && matches!(alt.feld("basis"), Some(JsonWert::Text(gemerkt)) if *gemerkt == basis) && KiAntwort::wahr(alt.feld("plan")) {
            return Ok(("unverändert".to_owned(), 0.0));
        }
        let schluessel = ki.schluessel(Some(kennung));
        let sperre = match &schluessel {
            Some(_) => lage.sperre(false),
            None => Some("auf dem Tower fehlt der API-Schlüssel".to_owned()),
        };
        let ruhe = match &alt {
            JsonWert::Tafel(paare) => JsonWert::Tafel(paare.iter().filter(|(name, _)| !matches!(name.as_str(), "status" | "grund")).cloned().collect()),
            _ => JsonWert::Tafel(Vec::new()),
        };
        if let Some(sperre) = sperre {
            self.merken(kennung, &Momentaufnahme::mit(&ruhe, vec![("status", Auswertung::wort("wartet")), ("grund", JsonWert::Text(sperre.clone()))]))?;
            return Ok((format!("wartet: {sperre}"), 0.0));
        }
        let schluessel = schluessel.unwrap_or_default();
        self.merken(kennung, &Momentaufnahme::mit(&ruhe, vec![("status", Auswertung::wort("läuft")), ("beginn", JsonWert::Komma((ki.jetzt)()))]))?;
        let fakten = moment.feld("fakten").cloned().unwrap_or(JsonWert::Tafel(Vec::new()));
        let versionen: Vec<String> = match fakten.feld("chronik").and_then(|chronik| chronik.feld("eintraege")) {
            Some(JsonWert::Liste(eintraege)) => eintraege
                .iter()
                .take(8)
                .map(|eintrag| {
                    let punkte = match eintrag.feld("punkte") {
                        Some(JsonWert::Liste(punkte)) => punkte.iter().map(|punkt| Strom::wort(Some(punkt))).collect::<Vec<_>>().join("; "),
                        _ => String::new(),
                    };
                    format!("- {} ({}): {punkte}", Strom::wort(eintrag.feld("version")), Strom::wort(eintrag.feld("datum")))
                })
                .collect(),
            _ => Vec::new(),
        };
        let auftraege: Vec<String> =
            erledigt.iter().take(8).map(|auftrag| format!("- {} ({})", Vorlage::anfang(&Strom::wort(auftrag.feld("text")), 300), Strom::wort(auftrag.feld("status")))).collect();
        let regeln = Vorlage::anfang(&projekt.regeln_lesen(), 15_000);
        let bisher = alt.feld("plan").filter(|plan| KiAntwort::wahr(Some(plan)));
        let auftrag = Vorlage::fuellen(
            Self::AUFTRAG,
            &[
                ("bild", &JsonSchreiber::ZEILE.text(bild)),
                ("zahlen", &JsonSchreiber::ZEILE.text(fakten.feld("code").unwrap_or(&JsonWert::Tafel(Vec::new())))),
                ("chronik", &Momentaufnahme::oder(versionen.join("\n"), "keine")),
                ("auftraege", &Momentaufnahme::oder(auftraege.join("\n"), "keine")),
                ("regeln", &Momentaufnahme::oder(regeln, "keine")),
                ("alt", &bisher.map_or_else(|| "noch keine".to_owned(), |plan| JsonSchreiber::ZEILE.text(plan))),
            ],
        );
        let frage = KiFrage::neu(Self::MODELL, "1", auftrag, &ki.orte.heim).map(|frage| frage.mit_werkzeugen("", Chronist::OHNE_WERKZEUGE));
        let antwort = ki.stellen(frage, &schluessel, lage, false);
        let Some(plan) = Self::saeubern(&antwort.text) else {
            self.merken(kennung, &Momentaufnahme::mit(&ruhe, vec![("status", Auswertung::wort("gescheitert")), ("grund", Auswertung::wort("Die KI hat keine Roadmap geliefert."))]))?;
            return Ok(("keine Roadmap geliefert".to_owned(), antwort.kosten));
        };
        let fertig = vec![
            ("status", Auswertung::wort("fertig")),
            ("plan", plan),
            ("basis", Auswertung::wort(&basis)),
            ("zeit", JsonWert::Komma((ki.jetzt)())),
            ("kosten", JsonWert::Komma(Projektliste::runden_auf(antwort.kosten, 3))),
        ];
        self.merken(kennung, &Momentaufnahme::mit(&ruhe, fertig))?;
        if let Err(grund) = tagebuch.schreiben("roadmap", &format!("Roadmap neu eingeschätzt ({:.2} $)", antwort.kosten), kennung) {
            Self::log("tagebuch", &[("projekt", kennung), ("ergebnis", &format!("Tagebuch nicht geschrieben: {grund}"))]);
        }
        Ok(("neu eingeschätzt".to_owned(), antwort.kosten))
    }

    pub(crate) fn kurz(&self, kennung: &str) -> String {
        let daten = Momentaufnahme::lesen(&self.ordner, kennung);
        let Some(plan) = daten.feld("plan").filter(|plan| KiAntwort::wahr(Some(plan))) else { return String::new() };
        let wege: Vec<String> = match plan.feld("gabelungen") {
            Some(JsonWert::Liste(wege)) => wege.iter().map(|weg| Strom::wort(weg.feld("titel"))).collect(),
            _ => Vec::new(),
        };
        let schritte = Momentaufnahme::punkte(plan.feld("naechste"), |punkt| Strom::wort(Some(punkt)));
        format!(
            "\n\nRoadmap: {}\nMögliche Richtungen: {}\nNächste Schritte:\n{}",
            Strom::wort(plan.feld("einschaetzung")),
            Momentaufnahme::oder(wege.join("; "), "keine"),
            Momentaufnahme::oder(schritte, "- keine")
        )
    }
}

pub(crate) struct Chronist;

impl Chronist {
    pub(crate) const EINTRAG: &'static str = concat!(
        "Schreibe für den CHANGELOG eines Softwareprojekts die Punkte zu einer neuen Version.\nTitel: {titel}\n\n",
        "Geänderte Dateien:\n{dateien}\n\nBericht der KI:\n{bericht}\n\nAntworte nur mit 1 bis 4 Zeilen, jede ",
        "beginnt mit \"- \". Jede Zeile ist ein kurzer, klarer Satz auf Deutsch für Nutzer des Projekts: was neu ",
        "ist, was repariert wurde, was sich ändert. Nichts über den Tower, die KI oder Tests der Prüfstrecke."
    );
    pub(crate) const ANFANG: &'static str = concat!(
        "Schreibe den CHANGELOG.md eines Softwareprojekts aus seiner Git-Geschichte. Commits, neueste zuerst, je ",
        "Zeile Datum und Betreff:\n{log}\n\nJede Version erkennst du an \"Name x.y.z:\" im Betreff. Schreibe je ",
        "Version einen Abschnitt \"## x.y.z (JJJJ-MM-TT)\" mit 1 bis 4 Zeilen, die mit \"- \" beginnen, neueste ",
        "Version oben. Commits ohne Version gehören zur nächsthöheren Version darüber; gibt es keine, kommen sie ",
        "unter \"## Unveröffentlicht\" ganz oben. Erste Zeile genau \"# Changelog\". Kurze, klare Sätze auf ",
        "Deutsch für Nutzer des Projekts. Antworte nur mit dem Markdown."
    );
    pub(crate) const OHNE_WERKZEUGE: &'static str = "Bash,Edit,Write,MultiEdit,NotebookEdit,WebFetch,WebSearch,Task,Read,Glob,Grep,TodoWrite";
    pub(crate) const LOG: usize = 30_000;
    pub(crate) const DATEIEN: usize = 60;
    pub(crate) const BERICHT: usize = 4000;
    pub(crate) const PUNKTE: usize = 4;
    pub(crate) const PUNKT: usize = 220;

    pub(crate) fn auftrag(titel: &str, unterschied: &str, bericht: &str) -> String {
        let dateien: Vec<&str> = unterschied
            .lines()
            .filter_map(|zeile| zeile.strip_prefix("diff --git a/"))
            .filter_map(|rest| rest.split(char::is_whitespace).next().filter(|datei| !datei.is_empty()))
            .take(Self::DATEIEN)
            .collect();
        let dateien = if dateien.is_empty() { "keine".to_owned() } else { dateien.join("\n") };
        Vorlage::fuellen(Self::EINTRAG, &[("titel", titel), ("dateien", &dateien), ("bericht", &Vorlage::ende(bericht, Self::BERICHT))])
    }

    pub(crate) fn punkte(antwort: &str) -> Vec<String> {
        antwort.lines().map(str::trim).filter(|zeile| zeile.starts_with("- ")).map(|zeile| Vorlage::anfang(zeile[2..].trim(), Self::PUNKT)).take(Self::PUNKTE).collect()
    }

    pub(crate) fn fragen<K: Ki, P: Prozess + Clone>(ki: &KiHilfe<K, P>, projekt: &Projekt, auftrag: String, lage: &mut Kassenlage) -> String {
        let Some(schluessel) = ki.schluessel(Some(&projekt.kennung)) else { return String::new() };
        if lage.sperre(false).is_some() {
            return String::new();
        }
        let frage = KiHilfe::<Claude>::frage("chronik", KiHilfe::<Claude>::RUNDEN_CHRONIK, auftrag, &ki.orte.heim).map(|frage| frage.mit_werkzeugen("", Self::OHNE_WERKZEUGE));
        ki.stellen(frage, &schluessel, lage, false).text
    }

    pub(crate) fn eintrag<K: Ki, P: Prozess + Clone>(ki: &KiHilfe<K, P>, projekt: &Projekt, titel: &str, unterschied: &str, bericht: &str, lage: &mut Kassenlage) -> Vec<String> {
        Self::punkte(&Self::fragen(ki, projekt, Self::auftrag(titel, unterschied, bericht), lage))
    }

    pub(crate) fn anfang<K: Ki, P: Prozess + Clone>(ki: &KiHilfe<K, P>, projekt: &Projekt, lage: &mut Kassenlage) -> Result<String, String> {
        let log = ki.git(&projekt.ordner).aufruf(&["log", "-300", "--format=%cs %s"], None).map_err(|grund| grund.to_string())?;
        let auftrag = Vorlage::fuellen(Self::ANFANG, &[("log", &Vorlage::anfang(&log, Self::LOG))]);
        let antwort = Self::fragen(ki, projekt, auftrag, lage);
        let antwort = antwort.trim_matches(Projektliste::leer);
        Ok(if antwort.starts_with("# Changelog") { format!("{antwort}\n") } else { String::new() })
    }
}

pub(crate) struct Kassenlage {
    pub(crate) kasse: KiKasse,
    pub(crate) liste: Projektliste,
    pub(crate) console: JsonWert,
}

impl Kassenlage {
    pub(crate) fn unter(wurzel: &Path, kennung: &str, zeit: i64) -> Self {
        let ort = |fest: &str| wurzel.join(fest.trim_start_matches('/'));
        let datei = ort(Ort::KASSE);
        let andere: Vec<PathBuf> = Ort::KASSEN.iter().map(|(_, kasse)| ort(kasse)).filter(|kasse| *kasse != datei).collect();
        let console = fs::read(ort(Ort::CONSOLE)).ok().and_then(|roh| JsonLeser::lesen(&roh).ok()).unwrap_or(JsonWert::Tafel(Vec::new()));
        Self { kasse: KiKasse::oeffnen(&datei, &andere, kennung, zeit), liste: Projektliste::oeffnen(&ort(Ort::PROJEKTLISTE)), console }
    }

    pub(crate) fn sperre(&self, reparatur: bool) -> Option<String> {
        self.kasse.sperre(&self.liste, &self.console, reparatur)
    }
}

pub(crate) struct Bauteil {
    pub(crate) auftrag: String,
    pub(crate) teil: String,
    pub(crate) versuche: u32,
    pub(crate) grund: String,
    pub(crate) vorher: String,
    pub(crate) modell: &'static str,
}

pub(crate) struct Kiarbeit {
    pub(crate) kopie: PathBuf,
    pub(crate) ziel: PathBuf,
    pub(crate) stempel: String,
    pub(crate) verlauf: Option<PathBuf>,
    pub(crate) stufen: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Sichtung {
    pub(crate) art: String,
    pub(crate) schwer: bool,
    pub(crate) grund: String,
    pub(crate) kosten: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Abschluss {
    pub(crate) name: String,
    pub(crate) gruen: bool,
    pub(crate) nachpruefung: String,
    pub(crate) patch: bool,
    pub(crate) titel: String,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Kiergebnis {
    OhneSchluessel,
    Aufgeschoben { grund: String },
    Wartet { grund: String },
    Umgebung { name: String, grund: String },
    Fertig { abschluss: Abschluss, grund: String },
    Plan { teile: Vec<String>, weggelassen: Vec<String>, antwort: String },
    Vorschlag { aenderungen: Vec<String>, text: String, kosten: f64 },
    Gescheitert { grund: String, kosten: f64 },
}

parts!(Domain = 3: Momentaufnahme, Roadmap, Chronist, Kassenlage, Bauteil, Kiarbeit, Sichtung, Abschluss, Kiergebnis);

pub(crate) struct KiHilfe<K: Ki = Claude, P: Prozess = Prozesse> {
    pub(crate) ki: K,
    pub(crate) schluessel: PathBuf,
    pub(crate) sperre: PathBuf,
    pub(crate) jetzt: fn() -> f64,
    pub(crate) prozess: P,
    pub(crate) orte: Kiorte,
}

impl<K: Ki, P: Prozess> Part for KiHilfe<K, P> {
    type Level = Tier<3>;
    const NAME: &'static str = "KiHilfe";
}

impl<K: Ki, P: Prozess> Domain for KiHilfe<K, P> {}

impl KiHilfe {
    pub(crate) fn neu(ort: &Ort) -> Self {
        Self::mit(Claude::neu(), ort.schluessel(), PathBuf::from(Ort::ANTHROPIC_SPERRE), Uhr::jetzt).mit_werkstatt(Prozesse, Kiorte::neu(ort.heim()))
    }
}

impl<K: Ki> KiHilfe<K> {
    pub(crate) fn mit(ki: K, schluessel: PathBuf, sperre: PathBuf, jetzt: fn() -> f64) -> Self {
        Self { ki, schluessel, sperre, jetzt, prozess: Prozesse, orte: Kiorte::neu(Path::new(Ort::STANDARDHEIM)) }
    }
}

impl<K: Ki, P: Prozess> KiHilfe<K, P> {
    pub(crate) const NEUER_TAG: f64 = 86_400.0;
    pub(crate) const WERKZEUGE: &'static str = "Read,Edit,Write,Glob,Grep,Bash(cargo:*),Bash(uv:*),Bash(python3:*),Bash(node:*),Bash(pnpm:*)";
    pub(crate) const SCHLUESSELDATEI: &'static str = "anthropic-key";
    pub(crate) const PROJEKTE: &'static str = "projekte";
    pub(crate) const MELDUNG: usize = 500;
    pub(crate) const KURZ: usize = 300;
    pub(crate) const RECHT: u32 = 0o644;

    pub(crate) fn mit_werkstatt<Q: Prozess>(self, prozess: Q, orte: Kiorte) -> KiHilfe<K, Q> {
        KiHilfe { ki: self.ki, schluessel: self.schluessel, sperre: self.sperre, jetzt: self.jetzt, prozess, orte }
    }

    pub(crate) fn schluessel(&self, kennung: Option<&str>) -> Option<String> {
        let eigen = kennung.and_then(|kennung| self.schluessel.parent().map(|ordner| ordner.join(Self::PROJEKTE).join(kennung).join(Self::SCHLUESSELDATEI)));
        eigen.into_iter().chain([self.schluessel.clone()]).find_map(|pfad| fs::read_to_string(pfad).ok()).map(|text| text.trim().to_owned())
    }

    pub(crate) fn fragen(&self, frage: &KiFrage, schluessel: &str, kasse: &mut KiKasse, reparatur: bool) -> KiAntwort {
        let beginn = Instant::now();
        Log::verbergen(schluessel);
        let antwort = self.ki.fragen(frage, schluessel);
        if let Some(meldung) = &antwort.limit {
            self.anthropic_sperren(meldung);
        }
        let buchung = match kasse.buchen(antwort.kosten, reparatur) {
            Ok(()) => "gebucht".to_owned(),
            Err(grund) => format!("nicht gebucht: {grund}"),
        };
        Self::log(
            "fragen",
            &[
                ("modell", frage.modell),
                ("runden", &frage.runden),
                ("wo", &frage.ordner.to_string_lossy()),
                ("dauer", &format!("{:.1} s", beginn.elapsed().as_secs_f64())),
                ("kosten", &format!("{:.4} $", antwort.kosten)),
                ("kasse", &buchung),
                ("reparatur", if reparatur { "ja" } else { "nein" }),
                ("ergebnis", if antwort.gescheitert { "gescheitert" } else { "fertig" }),
            ],
        );
        antwort
    }

    pub(crate) fn anfang(text: &str, zeichen: usize) -> String {
        text.chars().take(zeichen).collect()
    }

    pub(crate) fn anthropic_sperren(&self, meldung: &str) -> String {
        let bis = (self.jetzt)() + Self::NEUER_TAG;
        let inhalt = JsonWert::Tafel(vec![("bis".to_owned(), JsonWert::Komma(bis)), ("meldung".to_owned(), JsonWert::Text(Self::anfang(meldung, Self::MELDUNG)))]);
        let zwischen = self.sperre.with_extension("tmp");
        let abgelegt = fs::write(&zwischen, JsonSchreiber::ZEILE.text(&inhalt))
            .and_then(|()| fs::set_permissions(&zwischen, fs::Permissions::from_mode(Self::RECHT)))
            .and_then(|()| fs::rename(&zwischen, &self.sperre));
        if let Err(grund) = abgelegt {
            Self::log("anthropic_sperre", &[("wo", &self.sperre.to_string_lossy()), ("ergebnis", &format!("Anthropic-Sperre nicht gespeichert: {grund}"))]);
        }
        let text = format!(
            "Anthropic lehnt ab, das Limit in der Claude Console ist erreicht: {} Die Werft pausiert und versucht es jeden Tag einmal neu, nächster Versuch {}.",
            Self::anfang(meldung, Self::KURZ),
            Uhr::text(bis)
        );
        Self::log("anthropic_gesperrt", &[("wo", &self.sperre.to_string_lossy()), ("ergebnis", &text)]);
        text
    }

    pub(crate) fn bis(wert: Option<&JsonWert>) -> f64 {
        match wert {
            Some(JsonWert::Komma(zahl)) => *zahl,
            Some(JsonWert::Ganz(ziffern) | JsonWert::Text(ziffern)) => ziffern.trim().parse().unwrap_or(0.0),
            Some(JsonWert::Wahrheit(true)) => 1.0,
            _ => 0.0,
        }
    }

    pub(crate) fn anthropic_gesperrt(&self) -> Option<String> {
        let sperre = JsonLeser::lesen(&fs::read(&self.sperre).ok()?).ok()?;
        let bis = Self::bis(sperre.feld("bis"));
        if bis <= (self.jetzt)() {
            return None;
        }
        Some(format!("Das Limit in der Claude Console ist erreicht. Die Werft versucht es jeden Tag einmal neu, nächster Versuch {}.", Uhr::text(bis)))
    }

    pub(crate) fn hindernis(&self, projekt: &Projekt, kasse: &KiKasse, liste: &Projektliste, console: &JsonWert) -> Option<String> {
        if !projekt.regeln_sichern() {
            return Some(format!(
                "Für {} gibt es kein Regelwerk (CLAUDE.md auf dem Tower). Ohne Regeln arbeitet die KI nicht. Lege es in der Karte Regeln an, danach geht es von selbst weiter.",
                projekt.titel()
            ));
        }
        self.anthropic_gesperrt().or_else(|| kasse.sperre(liste, console, true))
    }
}

impl<K: Ki, P: Prozess + Clone> KiHilfe<K, P> {
    pub(crate) const SICHTEN: &'static str = concat!(
        "Du sortierst einen roten Bericht einer automatischen Prüfung. Benutze keine Werkzeuge. Antworte nur mit ",
        "einer Zeile JSON: {{\"art\": \"code\" oder \"umgebung\", \"schwer\": true oder false, \"grund\": \"ein kurzer ",
        "deutscher Satz\"}}. \"umgebung\" heißt: Im Projekt gibt es nichts zu reparieren, nur der Tower selbst hat ",
        "ein Problem (Werkzeug fehlt, Netz, Platte voll). Alles andere ist \"code\", auch Fehler in der ",
        "Teststeuerung des Projekts. \"schwer\" heißt: Miri meldet wirklich Undefined Behavior, ein Fehler in ",
        "unsafe-Code, Nebenläufigkeit oder eine völlig unklare Ursache. Ein Abbruch vor dem ersten Test (Aufbau, ",
        "fehlende Datei, Steuerung) ist nie schwer.\n\nBericht:\n{bericht}"
    );
    pub(crate) const REPARIEREN: &'static str = concat!(
        "Die automatische Prüfung dieses Projekts auf dem Tower ist rot. Bericht der Teststeuerung:\n\n{bericht}\n\n",
        "Finde die Ursache und behebe sie mit dem kleinsten Eingriff. Schreibe einen Regressionstest, der ohne ",
        "die Korrektur scheitert, und führe die betroffenen Tests aus. Du hast höchstens 45 Minuten. Ein voller ",
        "Miri- oder Fuzz-Lauf dauert über eine Stunde, starte ihn nie komplett: prüfe nur den betroffenen Teil ",
        "(einzelne Tests, ein kurzer Miri-Lauf mit Testfilter, ein Fuzz-Ziel mit wenigen Sekunden). Den vollen ",
        "Lauf macht danach der Tower selbst. Halte dich an CLAUDE.md und TESTPLAN.md des ",
        "Projekts. Ändere nie die Versionsnummern und nichts unter .github. Keine Commits, nichts ",
        "veröffentlichen. Antworte am Ende auf Deutsch in einfachen, kurzen ",
        "Sätzen: Ursache, Korrektur, Test, offene Punkte. Die letzte Zeile lautet genau \"ERGEBNIS: GRÜN\", wenn ",
        "deine Tests laufen und grün sind, sonst \"ERGEBNIS: ROT\".{anweisungen}{vorher}"
    );
    pub(crate) const VORHER: &'static str =
        concat!("\n\nEin Vorgänger hat es schon versucht und ist nicht fertig geworden. Seine Änderungen liegen ", "bereits im Ordner. Seine Antwort:\n\n{antwort}");
    pub(crate) const NACHARBEIT: &'static str = concat!(
        "Im Ordner liegt dein Vorschlag für Version {version} dieses Projekts. Der Nutzer hat ihn abgelehnt. ",
        "Seine Gründe:\n{gruende}\n\nDein bisheriger Bericht:\n{vorher}\n\nSchau dir den Vorschlag kritisch an ",
        "und mach ihn besser, so dass er die Gründe des Nutzers erfüllt. Kleinster sinnvoller Eingriff, ",
        "Regressionstests behalten oder verbessern, betroffene Tests ausführen. Du hast höchstens 45 Minuten, ",
        "starte nie einen vollen Miri- oder Fuzz-Lauf, nur gezielte kurze Proben. Halte dich an CLAUDE.md und ",
        "TESTPLAN.md. Ändere nie die Versionsnummern und nichts unter .github. Keine Commits, nichts ",
        "veröffentlichen. Antworte am Ende auf Deutsch in einfachen, kurzen Sätzen: was du geändert hast und ",
        "warum. Die letzte Zeile lautet genau \"ERGEBNIS: GRÜN\", wenn deine Tests laufen und grün sind, sonst ",
        "\"ERGEBNIS: ROT\".{anweisungen}"
    );
    pub(crate) const PLANEN: &'static str = concat!(
        "Der Nutzer will dieses Projekt weiterentwickeln. Sein Auftrag:\n\n{auftrag}\n\n",
        "Lies CLAUDE.md, PROJEKT.md, TESTPLAN.md, README.md und so viel Code, wie du zum Planen brauchst. Ändere ",
        "nichts. Zerlege den Auftrag in Teile, die einzeln in 45 Minuten baubar, testbar und als eigene Version ",
        "veröffentlichbar sind, in sinnvoller Reihenfolge. Entscheide offene Fragen selbst im Sinne der Regeln des ",
        "Projekts. Lass Teile weg, die den Regeln des Projekts widersprechen oder etwas außerhalb des GitHub-Repos ",
        "und crates.io veröffentlichen müssten (zum Beispiel npm oder GitHub Pages), und nenne kurz den Grund. ",
        "Jeder Teil ist ein klarer Bauauftrag in zwei bis vier deutschen Sätzen. Höchstens {grenze} Teile. ",
        "Wichtig: Wer einen Teil baut, darf nichts unter .github ändern, keine Versionsnummer ändern, nichts ",
        "veröffentlichen und keine Werkzeuge installieren. Versionen, CHANGELOG-Eintrag und Veröffentlichen auf ",
        "GitHub und crates.io macht der Tower nach jedem grünen Teil selbst. Plane also keine Teile dafür und ",
        "nenne es nicht in den Teilen. Jeder Teil muss eine echte Änderung an Dateien sein, die auf GitHub liegen; ",
        "eine reine Messung ohne Änderung ist kein Teil, sondern gehört in den Teil, der die Änderung macht. ",
        "Eine Änderung an .github lässt du weg und nennst sie unter weggelassen. ",
        "Antworte am Ende mit genau einer Zeile JSON: ",
        "{{\"teile\": [\"...\"], \"weggelassen\": [\"... – Grund\"]}}"
    );
    pub(crate) const BAUEN: &'static str = concat!(
        "Du entwickelst dieses Projekt weiter. Gesamtauftrag des Nutzers zur Einordnung:\n\n{auftrag}\n\n",
        "Bau jetzt nur diesen Teil:\n\n{teil}\n\n",
        "Lies zuerst CLAUDE.md, PROJEKT.md, TESTPLAN.md und README.md, soweit vorhanden, und halte dich an ihre ",
        "Regeln. Entscheide offene Fragen selbst im Sinne dieser Regeln. Setze den Teil vollständig und sauber um, ",
        "mit dem kleinsten sinnvollen Eingriff in bestehenden Code. Schreibe Tests, die das neue Verhalten belegen; ",
        "bestehende Tests dürfen nicht schwächer werden. Führe cargo fmt, Clippy und die betroffenen Tests aus. ",
        "Berührst du unsafe-Code, prüfe ihn gezielt mit einem kurzen Miri-Lauf mit Testfilter. Starte nie einen ",
        "vollen Miri- oder Fuzz-Lauf, das macht danach der Tower. Du hast höchstens 45 Minuten. Passe die README ",
        "an, wenn sich die öffentliche Schnittstelle ändert. Ändere nie Versionsnummern und nichts unter .github. ",
        "Keine Commits, nichts veröffentlichen. Antworte am Ende auf Deutsch in einfachen, kurzen Sätzen: was du ",
        "gebaut hast, welche Tests, offene Punkte. Die vorletzte Zeile lautet \"TITEL: \" und dann ein kurzer ",
        "deutscher Titel für die Version. Die letzte Zeile lautet genau \"ERGEBNIS: GRÜN\", wenn alles gebaut ist ",
        "und deine Prüfungen grün sind, sonst \"ERGEBNIS: ROT\".{anweisungen}{vorher}"
    );
    pub(crate) const NOCHMAL: &'static str = concat!("\n\nDieser Teil wurde schon {versuche}-mal versucht und ist nicht grün geworden. Letzter Stand ", "und Grund:\n\n{grund}\n\n{weiter}");
    pub(crate) const NEU_ANFANGEN: &'static str = "Fang neu an und mach es diesmal so, dass alles grün wird.";
    pub(crate) const WEITERMACHEN: &'static str = concat!(
        "Die Änderungen des letzten Versuchs sind in dieser Arbeitskopie schon eingespielt. Fang nicht neu ",
        "an: Prüf kurz den Stand (git diff, Tests) und mach dort weiter, bis alles grün ist. Arbeite in ",
        "kleinen Schritten und prüf zwischendurch, damit du nicht wieder an das Rundenlimit kommst."
    );
    pub(crate) const REGELN: &'static str = concat!(
        "Das ist die CLAUDE.md dieses Projekts, das Regelwerk für jeden KI-Agenten, der hier Aufträge baut:\n\n",
        "<alt>\n{alt}\n</alt>\n\nHinweis des Nutzers: {hinweis}\n\n",
        "Prüfe zuerst den Hinweis: Passt er zum echten Code und zu den bestehenden Regeln? Widerspricht er einer ",
        "früheren Entscheidung, gilt der Hinweis als neue Entscheidung des Nutzers vom {heute}, die alte Regel ",
        "fällt weg oder wird angepasst; schreib das als Punkt 'Widerspruch gelöst: …' in die Liste. Siehst du eine ",
        "Lücke oder ein Risiko im Hinweis, schreib einen Punkt 'Achtung: …'. ",
        "Lies sie und so viel vom Code, README und Cargo.toml, wie du brauchst. Verbessere sie: klar, kurz, ohne ",
        "Widersprüche, passend zum echten Code, so dass ein Agent einen Auftrag sicher und ohne Rückfrage umsetzen ",
        "kann. Behalte jede Entscheidung des Nutzers mit Datum, außer der Hinweis ändert sie ausdrücklich; dann ",
        "schreib die neue Entscheidung mit dem heutigen Datum {heute} hinein. Ordne in Abschnitte mit ## und kurze ",
        "Regeln als Spiegelstriche. Ändere keine Datei. Antworte in genau zwei Blöcken: zuerst eine kurze deutsche ",
        "Liste der Änderungen, ein Punkt je Zeile, zwischen <aenderungen> und </aenderungen>, dann die komplette ",
        "neue CLAUDE.md zwischen <claude> und </claude>."
    );
    pub(crate) const BAURUNDEN: &'static str = "100";
    pub(crate) const LESEN: &'static str = "Read,Glob,Grep";
    pub(crate) const TEILE: usize = 8;
    pub(crate) const GROESSE: usize = 60_000;
    pub(crate) const PRUEFZEIT: Duration = Duration::from_secs(90 * 60);
    pub(crate) const RUNDEN_SICHTEN: &'static str = "2";
    pub(crate) const RUNDEN_REPARATUR: &'static str = "40";
    pub(crate) const RUNDEN_PLANEN: &'static str = "30";
    pub(crate) const RUNDEN_REGELN: &'static str = "30";
    pub(crate) const RUNDEN_CHRONIK: &'static str = "1";
    pub(crate) const GRUEN: &'static str = "ERGEBNIS: GRÜN";
    pub(crate) const TITEL: &'static str = "TITEL:";
    pub(crate) const PFEIL: &'static str = "→ ";
    pub(crate) const LOGENDE: &'static str = ".log";
    pub(crate) const LOGZEILEN: usize = 30;
    pub(crate) const TEIL: usize = 1500;
    pub(crate) const WEG: usize = 300;
    pub(crate) const PLANANTWORT: usize = 3000;
    pub(crate) const GRUND: usize = 3000;
    pub(crate) const BAUGRUND: usize = 1500;
    pub(crate) const NACHPRUEFUNG: usize = 4000;
    pub(crate) const VORHER_BERICHT: usize = 8000;
    pub(crate) const TITELLAENGE: usize = 80;
    pub(crate) const AENDERUNGEN: usize = 30;
    pub(crate) const MINDESTFASSUNG: usize = 50;
    pub(crate) const AUSGELASSEN: &'static [&'static str] = &["target", "node_modules"];

    pub(crate) fn frage(aufgabe: &str, runden: &str, auftrag: String, ordner: &Path) -> Result<KiFrage, String> {
        KiFrage::neu(aufgabe, runden, auftrag, ordner)
    }

    pub(crate) fn stellen(&self, frage: Result<KiFrage, String>, schluessel: &str, lage: &mut Kassenlage, reparatur: bool) -> KiAntwort {
        match frage {
            Ok(frage) => self.fragen(&frage, schluessel, &mut lage.kasse, reparatur),
            Err(grund) => KiAntwort::gescheitert(format!("Auftrag an die KI abgelehnt: {grund}")),
        }
    }

    pub(crate) fn stempel(&self) -> String {
        Uhr::stempel((self.jetzt)() as i64)
    }

    pub(crate) fn mitgeben(&self, kennung: &str) -> String {
        let anweisungen = Anweisungen::oeffnen(&self.orte.anweisungen).als_text();
        let mut text = if anweisungen.is_empty() { String::new() } else { format!("\n\n{anweisungen}") };
        text.push_str(&Momentaufnahme { ordner: self.orte.moment.clone() }.ueberblick(kennung));
        text.push_str(&Roadmap { ordner: self.orte.roadmap.clone() }.kurz(kennung));
        text
    }

    pub(crate) fn auftrag(&self, bericht: &str, vorher: &str, kennung: &str) -> String {
        Vorlage::fuellen(Self::REPARIEREN, &[("bericht", bericht), ("anweisungen", &self.mitgeben(kennung)), ("vorher", vorher)])
    }

    pub(crate) fn protokollpfade(&self, bericht: &str) -> Vec<String> {
        let anfang = format!("{}{}/", Self::PFEIL, self.orte.pruef.to_string_lossy().trim_end_matches('/'));
        let mut pfade: Vec<String> = Vec::new();
        for (stelle, _) in bericht.match_indices(&anfang) {
            let pfad = &bericht[stelle + Self::PFEIL.len()..];
            let wort = &pfad[..pfad.find(char::is_whitespace).unwrap_or(pfad.len())];
            let mindest = anfang.len() - Self::PFEIL.len() + 1;
            let Some(ende) = wort.rfind(Self::LOGENDE).filter(|ende| *ende >= mindest) else { continue };
            let pfad = wort[..ende + Self::LOGENDE.len()].to_owned();
            if !pfade.contains(&pfad) {
                pfade.push(pfad);
            }
        }
        pfade
    }

    pub(crate) fn protokolle(&self, bericht: &str) -> String {
        let teile: Vec<String> = self
            .protokollpfade(bericht)
            .into_iter()
            .filter_map(|pfad| {
                let inhalt = fs::read(&pfad).ok()?;
                let text = String::from_utf8_lossy(&inhalt);
                let zeilen: Vec<&str> = text.lines().collect();
                let name = Path::new(&pfad).file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
                Some(format!("--- {name}\n{}", zeilen[zeilen.len().saturating_sub(Self::LOGZEILEN)..].join("\n")))
            })
            .collect();
        teile.join("\n\n")
    }

    pub(crate) fn urteil(antwort: &str) -> JsonWert {
        let leer = JsonWert::Tafel(Vec::new());
        let (Some(anfang), Some(ende)) = (antwort.find('{'), antwort.rfind('}')) else { return leer };
        if ende < anfang {
            return leer;
        }
        match JsonLeser::lesen(&antwort.as_bytes()[anfang..=ende]) {
            Ok(urteil @ JsonWert::Tafel(_)) => urteil,
            _ => leer,
        }
    }

    pub(crate) fn sichtung(antwort: &str, protokolle: &str, kosten: f64) -> Sichtung {
        let urteil = Self::urteil(antwort);
        let text = |name: &str, sonst: &str| urteil.feld(name).map_or_else(|| sonst.to_owned(), |wert| Strom::wort(Some(wert)));
        Sichtung {
            art: text("art", "code"),
            schwer: KiAntwort::wahr(urteil.feld("schwer")) || protokolle.contains("Undefined Behavior"),
            grund: text("grund", "Sichtung unklar, wird als Codefehler behandelt."),
            kosten,
        }
    }

    pub(crate) fn sichten(&self, bericht: &str, schluessel: &str, lage: &mut Kassenlage) -> Sichtung {
        let protokolle = self.protokolle(bericht);
        let mut auftrag = Vorlage::fuellen(Self::SICHTEN, &[("bericht", bericht)]);
        if !protokolle.is_empty() {
            auftrag.push_str(&format!("\n\nLetzte Zeilen der roten Protokolle:\n{protokolle}"));
        }
        let antwort = self.stellen(Self::frage("sichten", Self::RUNDEN_SICHTEN, auftrag, &self.orte.strecke), schluessel, lage, false);
        let sichtung = Self::sichtung(&antwort.text, &protokolle, antwort.kosten);
        Self::log("sichten", &[("art", &sichtung.art), ("schwer", if sichtung.schwer { "ja" } else { "nein" }), ("kosten", &format!("{:.4} $", sichtung.kosten)), ("ergebnis", &sichtung.grund)]);
        sichtung
    }

    pub(crate) fn ordner(pfad: &Path) -> Result<(), String> {
        fs::create_dir_all(pfad).map_err(|grund| format!("{} ließ sich nicht anlegen: {grund}", pfad.to_string_lossy()))
    }

    pub(crate) fn name(ziel: &Path) -> String {
        ziel.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default()
    }

    pub(crate) fn verlauf(&self, projekt: &Projekt, art: &str) -> Result<PathBuf, String> {
        let ziel = self.orte.berichte.join(format!("{}-{}-{art}", projekt.kennung, self.stempel()));
        Self::ordner(&ziel)?;
        Ok(ziel.join("verlauf.jsonl"))
    }

    pub(crate) fn vorbereiten(&self, projekt: &Projekt, lage: &Kassenlage) -> Result<String, Kiergebnis> {
        let Some(schluessel) = self.schluessel(Some(&projekt.kennung)) else {
            Self::log("schluessel", &[("projekt", &projekt.kennung), ("ergebnis", "kein API-Schlüssel, KI-Hilfe übersprungen")]);
            return Err(Kiergebnis::OhneSchluessel);
        };
        match self.hindernis(projekt, &lage.kasse, &lage.liste, &lage.console) {
            Some(grund) => Err(Kiergebnis::Aufgeschoben { grund }),
            None => Ok(schluessel),
        }
    }

    pub(crate) fn protokolliert(was: &str, projekt: &Projekt, lauf: impl FnOnce() -> Result<Kiergebnis, String>) -> Result<Kiergebnis, String> {
        let beginn = Instant::now();
        let ergebnis = lauf();
        let bericht = match &ergebnis {
            Ok(ergebnis) => ergebnis.kurz(),
            Err(grund) => format!("Fehler: {grund}"),
        };
        Self::log(was, &[("projekt", &projekt.kennung), ("dauer", &format!("{:.1} s", beginn.elapsed().as_secs_f64())), ("ergebnis", &bericht)]);
        ergebnis
    }

    pub(crate) fn helfen(&self, projekt: &Projekt, bericht: &str, lage: &mut Kassenlage) -> Result<Kiergebnis, String> {
        Self::protokolliert("helfen", projekt, || {
            let schluessel = match self.vorbereiten(projekt, lage) {
                Ok(schluessel) => schluessel,
                Err(ergebnis) => return Ok(ergebnis),
            };
            let stempel = self.stempel();
            let ziel = self.orte.berichte.join(format!("{}-{stempel}", projekt.kennung));
            Self::ordner(&ziel)?;
            let verlauf = ziel.join("verlauf.jsonl");
            let urteil = self.sichten(bericht, &schluessel, lage);
            let schwer = if urteil.schwer { "schwer" } else { "normal" };
            Strom::eintragen(&verlauf, "haiku", "denkt", &format!("Sichtung: {}, {schwer}. {}", urteil.art, urteil.grund));
            let mut stufen = vec![format!("### Haiku sichtet ({:.3} $)\n\n{}, {schwer}: {}", urteil.kosten, urteil.art, urteil.grund)];
            if urteil.art == "umgebung" {
                Self::schreiben(&ziel, projekt, &stempel, bericht, &stufen)?;
                return Ok(Kiergebnis::Umgebung { name: Self::name(&ziel), grund: urteil.grund });
            }
            let kopie = self.kopieren(projekt, &stempel, None)?;
            let aufgabe = if urteil.schwer { "reparatur_schwer" } else { "reparatur" };
            let modell = Modelltafel::fuer(aufgabe)?;
            let frage = Self::frage(aufgabe, Self::RUNDEN_REPARATUR, self.auftrag(bericht, "", &projekt.kennung), &kopie).map(|frage| frage.mit_werkzeugen(Self::WERKZEUGE, "").mit_verlauf(&verlauf));
            let mut antwort = self.stellen(frage, &schluessel, lage, true);
            stufen.push(format!("### {} repariert ({:.2} $)\n\n{}", Claude::<Prozesse>::gross(modell), antwort.kosten, antwort.text));
            let stark = Modelltafel::fuer("reparatur_schwer")?;
            if modell != stark && !antwort.text.contains(Self::GRUEN) && lage.sperre(true).is_none() {
                let vorher = Vorlage::fuellen(Self::VORHER, &[("antwort", &antwort.text)]);
                let frage = Self::frage("reparatur_schwer", Self::RUNDEN_REPARATUR, self.auftrag(bericht, &vorher, &projekt.kennung), &kopie)
                    .map(|frage| frage.mit_werkzeugen(Self::WERKZEUGE, "").mit_verlauf(&verlauf));
                antwort = self.stellen(frage, &schluessel, lage, true);
                stufen.push(format!("### {} übernimmt ({:.2} $)\n\n{}", Claude::<Prozesse>::gross(stark), antwort.kosten, antwort.text));
            }
            let arbeit = Kiarbeit { kopie, ziel, stempel, verlauf: None, stufen };
            let abschluss = self.abschliessen(projekt, arbeit, bericht, &antwort.text, &urteil.grund, lage)?;
            Ok(Kiergebnis::Fertig { abschluss, grund: String::new() })
        })
    }

    pub(crate) fn plan(antwort: &str) -> (Vec<String>, Vec<String>) {
        let plan = antwort.trim().lines().rev().find_map(|zeile| JsonLeser::lesen(zeile.trim().trim_matches('`').as_bytes()).ok()).unwrap_or(JsonWert::Nichts);
        let liste = |name: &str, laenge: usize| -> Vec<String> {
            match plan.feld(name) {
                Some(JsonWert::Liste(eintraege)) => {
                    eintraege.iter().map(|eintrag| Strom::wort(Some(eintrag)).trim().to_owned()).filter(|eintrag| !eintrag.is_empty()).map(|eintrag| Vorlage::anfang(&eintrag, laenge)).collect()
                }
                _ => Vec::new(),
            }
        };
        (liste("teile", Self::TEIL).into_iter().take(Self::TEILE).collect(), liste("weggelassen", Self::WEG))
    }

    pub(crate) fn planen(&self, projekt: &Projekt, auftrag: &str, lage: &mut Kassenlage) -> Result<Kiergebnis, String> {
        Self::protokolliert("planen", projekt, || {
            let schluessel = match self.vorbereiten(projekt, lage) {
                Ok(schluessel) => schluessel,
                Err(ergebnis) => return Ok(ergebnis),
            };
            let text = Vorlage::fuellen(Self::PLANEN, &[("auftrag", &format!("{auftrag}{}", self.mitgeben(&projekt.kennung))), ("grenze", &Self::TEILE.to_string())]);
            let verlauf = self.verlauf(projekt, "plan")?;
            let frage = Self::frage("planen", Self::RUNDEN_PLANEN, text, &projekt.ordner).map(|frage| frage.mit_werkzeugen(Self::LESEN, "").mit_verlauf(&verlauf));
            let antwort = self.stellen(frage, &schluessel, lage, false);
            let (teile, weggelassen) = Self::plan(&antwort.text);
            Ok(Kiergebnis::Plan { teile, weggelassen, antwort: Vorlage::ende(&antwort.text, Self::PLANANTWORT) })
        })
    }

    pub(crate) fn block<'a>(antwort: &'a str, name: &str) -> Option<&'a str> {
        let (auf, zu) = (format!("<{name}>"), format!("</{name}>"));
        let anfang = antwort.find(&auf)? + auf.len();
        let ende = antwort[anfang..].find(&zu)?;
        Some(&antwort[anfang..anfang + ende])
    }

    pub(crate) fn regelvorschlag(antwort: &str, kosten: f64) -> Kiergebnis {
        let neu = Self::block(antwort, "claude").map(str::trim).filter(|neu| neu.chars().count() >= Self::MINDESTFASSUNG);
        let Some(neu) = neu else { return Kiergebnis::Gescheitert { grund: "Die KI hat keine neue Fassung geliefert.".into(), kosten } };
        let aenderungen = Self::block(antwort, "aenderungen")
            .unwrap_or_default()
            .lines()
            .map(|zeile| zeile.trim().trim_start_matches(['-', '*', '•', ' ']).trim().to_owned())
            .filter(|punkt| !punkt.is_empty())
            .take(Self::AENDERUNGEN)
            .collect();
        Kiergebnis::Vorschlag { aenderungen, text: format!("{}\n", Vorlage::anfang(neu, Self::GROESSE)), kosten: format!("{kosten:.2}").parse().unwrap_or(0.0) }
    }

    pub(crate) fn regeln(&self, projekt: &Projekt, hinweis: &str, lage: &mut Kassenlage) -> Result<Kiergebnis, String> {
        Self::protokolliert("regeln", projekt, || {
            let Some(schluessel) = self.schluessel(Some(&projekt.kennung)) else { return Ok(Kiergebnis::OhneSchluessel) };
            if let Some(grund) = lage.sperre(true) {
                return Ok(Kiergebnis::Wartet { grund });
            }
            let vorhanden = [projekt.regelwerk(), projekt.ordner.join(Projekt::REGELDATEI)].iter().any(|pfad| fs::read(pfad).is_ok());
            let alt = if vorhanden { Vorlage::anfang(&projekt.regeln_lesen(), Self::GROESSE) } else { "(es gibt noch keine CLAUDE.md)".to_owned() };
            let hinweis = format!("{}{}", if hinweis.is_empty() { "kein besonderer Hinweis" } else { hinweis }, Momentaufnahme { ordner: self.orte.moment.clone() }.ueberblick(&projekt.kennung));
            let heute = Uhr::tagtext(Uhr::ortstag((self.jetzt)() as i64));
            let text = Vorlage::fuellen(Self::REGELN, &[("alt", &alt), ("hinweis", &hinweis), ("heute", &heute)]);
            let verlauf = self.verlauf(projekt, "regeln")?;
            let frage = Self::frage("regeln", Self::RUNDEN_REGELN, text, &projekt.ordner).map(|frage| frage.mit_werkzeugen(Self::LESEN, "").mit_verlauf(&verlauf));
            let antwort = self.stellen(frage, &schluessel, lage, false);
            Ok(Self::regelvorschlag(&antwort.text, antwort.kosten))
        })
    }

    pub(crate) fn git(&self, ordner: &Path) -> Git<P> {
        Git::mit(ordner, None, Git::<P>::QUELLE, self.prozess.clone())
    }

    pub(crate) fn fortsetzen(&self, kopie: &Path, vorher: &str) -> bool {
        if vorher.is_empty() {
            return false;
        }
        let flicken = self.orte.berichte.join(vorher).join("reparatur.patch");
        if !flicken.is_file() {
            return false;
        }
        let ergebnis = match self.git(kopie).aufruf(&["apply", "--whitespace=nowarn", &flicken.to_string_lossy()], None) {
            Ok(_) => format!("vorigen Versuch {vorher} eingespielt, es geht dort weiter"),
            Err(fehler) => {
                Self::log("fortsetzen", &[("wo", &kopie.to_string_lossy()), ("ergebnis", &format!("vorigen Versuch {vorher} nicht eingespielt, neuer Anfang: {fehler}"))]);
                return false;
            }
        };
        Self::log("fortsetzen", &[("wo", &kopie.to_string_lossy()), ("ergebnis", &ergebnis)]);
        true
    }

    pub(crate) fn titel(antwort: &str, teil: &str) -> String {
        let anfaenge = std::iter::once(0).chain(antwort.match_indices('\n').map(|(stelle, _)| stelle + 1));
        for anfang in anfaenge {
            let Some(rest) = antwort[anfang..].strip_prefix(Self::TITEL) else { continue };
            let nach = rest.trim_start();
            let zeile = &nach[..nach.find('\n').unwrap_or(nach.len())];
            if !zeile.is_empty() {
                return zeile.trim().to_owned();
            }
            if rest[..rest.len() - nach.len()].chars().any(|zeichen| zeichen != '\n') {
                return String::new();
            }
        }
        Vorlage::anfang(teil.trim().lines().next().unwrap_or_default(), Self::TITELLAENGE)
    }

    pub(crate) fn bauen(&self, projekt: &Projekt, bauteil: &Bauteil, lage: &mut Kassenlage) -> Result<Kiergebnis, String> {
        Self::protokolliert("bauen", projekt, || {
            let schluessel = match self.vorbereiten(projekt, lage) {
                Ok(schluessel) => schluessel,
                Err(ergebnis) => return Ok(ergebnis),
            };
            let stempel = self.stempel();
            let ziel = self.orte.berichte.join(format!("{}-{stempel}", projekt.kennung));
            Self::ordner(&ziel)?;
            let verlauf = ziel.join("verlauf.jsonl");
            let kopie = self.kopieren(projekt, &stempel, None)?;
            let weiter = bauteil.versuche > 0 && self.fortsetzen(&kopie, &bauteil.vorher);
            if weiter {
                Strom::eintragen(&verlauf, "tower", "tut", &format!("spielt den vorigen Versuch {} ein und macht dort weiter", bauteil.vorher));
            }
            let vorher = if bauteil.versuche > 0 {
                Vorlage::fuellen(
                    Self::NOCHMAL,
                    &[("versuche", &bauteil.versuche.to_string()), ("grund", &Vorlage::ende(&bauteil.grund, Self::GRUND)), ("weiter", if weiter { Self::WEITERMACHEN } else { Self::NEU_ANFANGEN })],
                )
            } else {
                String::new()
            };
            let text = Vorlage::fuellen(Self::BAUEN, &[("auftrag", &bauteil.auftrag), ("teil", &bauteil.teil), ("anweisungen", &self.mitgeben(&projekt.kennung)), ("vorher", &vorher)]);
            let frage = Self::frage("bauen", Self::BAURUNDEN, text, &kopie).map(|frage| frage.mit_modell(bauteil.modell).mit_werkzeugen(Self::WERKZEUGE, "").mit_verlauf(&verlauf));
            let antwort = self.stellen(frage, &schluessel, lage, true);
            if let Err(fehler) = lage.kasse.bau_zaehlen(bauteil.modell) {
                Self::log("bau_zaehlen", &[("projekt", &projekt.kennung), ("modell", bauteil.modell), ("ergebnis", &format!("Bau nicht gezählt: {fehler}"))]);
            }
            let stufen = vec![format!("### {} baut ({:.2} $)\n\n{}", Claude::<Prozesse>::gross(bauteil.modell), antwort.kosten, antwort.text)];
            let titel = Self::titel(&antwort.text, &bauteil.teil);
            let arbeit = Kiarbeit { kopie, ziel, stempel, verlauf: Some(verlauf), stufen };
            let abschluss = self.abschliessen(projekt, arbeit, &format!("Teil des Auftrags:\n\n{}", bauteil.teil), &antwort.text, &titel, lage)?;
            let grund = if abschluss.nachpruefung.is_empty() { Vorlage::ende(&antwort.text, Self::BAUGRUND) } else { abschluss.nachpruefung.clone() };
            Ok(Kiergebnis::Fertig { abschluss, grund })
        })
    }

    pub(crate) fn abschreiben(quelle: &Path, ziel: &Path) -> io::Result<()> {
        fs::copy(quelle, ziel)?;
        let geaendert = fs::metadata(quelle)?.modified()?;
        fs::File::options().write(true).open(ziel)?.set_modified(geaendert)
    }

    pub(crate) fn nachpruefen(&self, projekt: &Projekt, kopie: &Path) -> (i32, String) {
        let status = projekt.statusdatei();
        if let Ok(relativ) = status.strip_prefix(&projekt.ordner) {
            let ziel = kopie.join(relativ);
            let _ = ziel.parent().map(fs::create_dir_all).transpose().and_then(|_| Self::abschreiben(&status, &ziel));
        }
        match Befehl::neu(projekt.befehl()).im(kopie).mit_zeit(Self::PRUEFZEIT).roh(&self.prozess) {
            Ok(ausgabe) => (ausgabe.code, Vorlage::ende(format!("{}{}", ausgabe.aus, ausgabe.fehler).trim(), Self::NACHPRUEFUNG)),
            Err(Fehlschlag::Zeit { .. }) => (-1, format!("Zeitlimit der Nachprüfung von {} Minuten überschritten.", Self::PRUEFZEIT.as_secs() / 60)),
            Err(Fehlschlag::Start { grund, .. }) => (-2, format!("Teststeuerung ließ sich nicht starten: {grund}")),
            Err(anders) => (-2, format!("Teststeuerung ließ sich nicht starten: {anders}")),
        }
    }

    pub(crate) fn baum(quelle: &Path, ziel: &Path) -> io::Result<()> {
        fs::create_dir(ziel)?;
        for eintrag in fs::read_dir(quelle)? {
            let eintrag = eintrag?;
            let name = eintrag.file_name();
            if Self::AUSGELASSEN.iter().any(|ausgelassen| name == *ausgelassen) {
                continue;
            }
            let (von, nach) = (eintrag.path(), ziel.join(&name));
            let art = eintrag.file_type()?;
            if art.is_symlink() {
                std::os::unix::fs::symlink(fs::read_link(&von)?, &nach)?;
            } else if art.is_dir() {
                Self::baum(&von, &nach)?;
            } else {
                Self::abschreiben(&von, &nach)?;
            }
        }
        fs::set_permissions(ziel, fs::metadata(quelle)?.permissions())
    }

    pub(crate) fn kopieren(&self, projekt: &Projekt, stempel: &str, zweig: Option<&str>) -> Result<PathBuf, String> {
        let kopie = self.orte.kopien.join(format!("{}-{stempel}", projekt.kennung));
        if let Some(eltern) = kopie.parent() {
            Self::ordner(eltern)?;
        }
        Self::baum(&projekt.ordner, &kopie).map_err(|grund| format!("Arbeitskopie {} ließ sich nicht anlegen: {grund}", kopie.to_string_lossy()))?;
        if let Some(zweig) = zweig.filter(|zweig| !zweig.is_empty()) {
            let git = self.git(&kopie);
            git.aufruf(&["fetch", "--quiet", "origin", zweig], None)
                .and_then(|_| git.aufruf(&["reset", "--quiet", "--hard", "FETCH_HEAD"], None))
                .and_then(|_| git.aufruf(&["clean", "-fdq"], None))
                .map_err(|fehler| fehler.to_string())?;
        }
        Self::log("kopieren", &[("projekt", &projekt.kennung), ("wo", &kopie.to_string_lossy()), ("ergebnis", "Arbeitskopie angelegt")]);
        Ok(kopie)
    }

    pub(crate) fn chronik(&self, projekt: &Projekt, titel: &str, unterschied: &str, bericht: &str, lage: &mut Kassenlage) -> Vec<String> {
        Chronist::eintrag(self, projekt, titel, unterschied, bericht, lage)
    }

    pub(crate) fn abschliessen(&self, projekt: &Projekt, arbeit: Kiarbeit, bericht: &str, antwort: &str, titel: &str, lage: &mut Kassenlage) -> Result<Abschluss, String> {
        let Kiarbeit { kopie, ziel, stempel, verlauf, mut stufen } = arbeit;
        let (mut gruen, mut nachpruefung) = (antwort.contains(Self::GRUEN), String::new());
        if gruen {
            if let Some(verlauf) = &verlauf {
                Strom::eintragen(verlauf, "tower", "tut", "prüft selbst nach: Format, Clippy, Tests, Miri, Fuzz");
            }
            let (code, text) = self.nachpruefen(projekt, &kopie);
            (gruen, nachpruefung) = (code == 0, text);
            stufen.push(format!("### Tower prüft nach (Miri und Fuzz inklusive): {} (Code {code})\n\n{nachpruefung}", if gruen { "grün" } else { "rot" }));
            if let Some(verlauf) = &verlauf {
                Strom::eintragen(verlauf, "tower", "ende", if gruen { "Nachprüfung grün" } else { "Nachprüfung rot" });
            }
        }
        let git = self.git(&kopie);
        let unterschied = match git.aufruf(&["add", "-A"], None).and_then(|_| git.aufruf(&["diff", "--cached", "--binary", "HEAD"], None)) {
            Ok(unterschied) => unterschied,
            Err(fehler) => {
                stufen.push(format!("### Änderung nicht lesbar\n\n{fehler}"));
                String::new()
            }
        };
        if !unterschied.is_empty() {
            fs::write(ziel.join("reparatur.patch"), format!("{unterschied}\n")).map_err(|grund| format!("reparatur.patch nicht geschrieben: {grund}"))?;
        }
        if !unterschied.is_empty() && gruen {
            let punkte = self.chronik(projekt, titel, &unterschied, antwort, lage);
            if !punkte.is_empty() {
                let inhalt: String = punkte.iter().map(|punkt| format!("- {punkt}\n")).collect();
                if let Err(fehler) = fs::write(ziel.join("chronik.md"), inhalt) {
                    stufen.push(format!("### Changelog nicht geschrieben\n\n{fehler}"));
                }
            }
        } else if unterschied.is_empty() {
            stufen.push(
                "### Keine Änderung für GitHub\n\nDie KI hat nichts an Dateien geändert, die auf GitHub liegen. Änderungen an Dateien, die Git ausschließt (zum Beispiel tools/ oder CHANGELOG.md), kommen in keinen Pull Request.".into(),
            );
        }
        let _ = fs::remove_dir_all(&kopie);
        Self::schreiben(&ziel, projekt, &stempel, bericht, &stufen)?;
        Self::log(
            "abschliessen",
            &[("projekt", &projekt.kennung), ("wo", &ziel.to_string_lossy()), ("patch", if unterschied.is_empty() { "nein" } else { "ja" }), ("ergebnis", if gruen { "grün" } else { "rot" })],
        );
        Ok(Abschluss { name: Self::name(&ziel), gruen, nachpruefung, patch: !unterschied.is_empty(), titel: titel.to_owned() })
    }

    pub(crate) fn nacharbeiten(&self, projekt: &Projekt, stand: &JsonWert, lage: &mut Kassenlage) -> Result<Kiergebnis, String> {
        Self::protokolliert("nacharbeiten", projekt, || {
            let schluessel = match self.vorbereiten(projekt, lage) {
                Ok(schluessel) => schluessel,
                Err(ergebnis) => return Ok(ergebnis),
            };
            let pflicht = |name: &str| stand.feld(name).ok_or_else(|| format!("Stand der Nacharbeit ohne {name}"));
            let JsonWert::Liste(ablehnungen) = pflicht("ablehnungen")? else { return Err("Stand der Nacharbeit ohne Liste der Ablehnungen".into()) };
            let (zweig, version) = (Strom::wort(Some(pflicht("zweig")?)), Strom::wort(Some(pflicht("version")?)));
            let stempel = self.stempel();
            let ziel = self.orte.berichte.join(format!("{}-{stempel}", projekt.kennung));
            Self::ordner(&ziel)?;
            let gruende = ablehnungen
                .iter()
                .map(|eintrag| format!("- {}", eintrag.feld("grund").filter(|grund| KiAntwort::wahr(Some(grund))).map_or_else(|| "kein Grund genannt".to_owned(), |grund| Strom::wort(Some(grund)))))
                .collect::<Vec<_>>()
                .join("\n");
            let vorher = stand
                .feld("bericht")
                .and_then(|bericht| fs::read(self.orte.berichte.join(Strom::wort(Some(bericht))).join("bericht.md")).ok())
                .map_or_else(|| "nicht mehr vorhanden".to_owned(), |inhalt| Vorlage::ende(&String::from_utf8_lossy(&inhalt), Self::VORHER_BERICHT));
            let kopie = self.kopieren(projekt, &stempel, Some(&zweig))?;
            let text = Vorlage::fuellen(Self::NACHARBEIT, &[("version", &version), ("gruende", &gruende), ("vorher", &vorher), ("anweisungen", &self.mitgeben(&projekt.kennung))]);
            let frage = Self::frage("nacharbeit", Self::RUNDEN_REPARATUR, text, &kopie).map(|frage| frage.mit_werkzeugen(Self::WERKZEUGE, "").mit_verlauf(ziel.join("verlauf.jsonl")));
            let antwort = self.stellen(frage, &schluessel, lage, true);
            let stufen = vec![format!("### Opus arbeitet nach Ablehnung weiter ({:.2} $)\n\nGründe des Nutzers:\n{gruende}\n\n{}", antwort.kosten, antwort.text)];
            let titel = Strom::wort(stand.feld("titel"));
            let arbeit = Kiarbeit { kopie, ziel, stempel, verlauf: None, stufen };
            let abschluss = self.abschliessen(projekt, arbeit, &format!("Nacharbeit an Version {version}"), &antwort.text, &titel, lage)?;
            Ok(Kiergebnis::Fertig { abschluss, grund: String::new() })
        })
    }

    pub(crate) fn schreiben(ziel: &Path, projekt: &Projekt, stempel: &str, bericht: &str, stufen: &[String]) -> Result<(), String> {
        let inhalt = format!("# {} {stempel}\n\n## Prüfung\n\n{bericht}\n\n## KI\n\n{}\n", projekt.titel(), stufen.join("\n\n"));
        fs::write(ziel.join("bericht.md"), inhalt).map_err(|grund| format!("bericht.md nicht geschrieben: {grund}"))
    }
}

impl Kiergebnis {
    pub(crate) fn kurz(&self) -> String {
        match self {
            Self::OhneSchluessel => "kein API-Schlüssel, übersprungen".into(),
            Self::Aufgeschoben { grund } => format!("aufgeschoben: {grund}"),
            Self::Wartet { grund } => format!("wartet: {grund}"),
            Self::Umgebung { name, grund } => format!("umgebung {name}: {grund}"),
            Self::Fertig { abschluss, .. } => format!("fertig {}: {}, Patch {}", abschluss.name, if abschluss.gruen { "grün" } else { "rot" }, if abschluss.patch { "ja" } else { "nein" }),
            Self::Plan { teile, weggelassen, .. } => format!("Plan mit {} Teilen, {} weggelassen", teile.len(), weggelassen.len()),
            Self::Vorschlag { aenderungen, kosten, .. } => format!("Vorschlag mit {} Änderungen ({kosten:.2} $)", aenderungen.len()),
            Self::Gescheitert { grund, kosten } => format!("gescheitert ({kosten:.2} $): {grund}"),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Art {
    Anfang,
    Ende,
    Text(&'static str),
    Zeichen(fn(char) -> bool),
}

pub(crate) struct Teil {
    pub(crate) art: Art,
    pub(crate) min: usize,
    pub(crate) gierig: bool,
    pub(crate) gruppe: Option<usize>,
}

pub(crate) struct Treffer {
    pub(crate) von: usize,
    pub(crate) bis: usize,
    pub(crate) gruppen: Vec<(usize, usize)>,
}

pub(crate) struct Muster {
    pub(crate) teile: Vec<Teil>,
    pub(crate) gruppen: usize,
}

impl Teil {
    pub(crate) fn einmal(art: Art) -> Self {
        Self { art, min: 1, gierig: true, gruppe: None }
    }

    pub(crate) fn mehr(ist: fn(char) -> bool, min: usize, gierig: bool, gruppe: Option<usize>) -> Self {
        Self { art: Art::Zeichen(ist), min, gierig, gruppe }
    }
}

impl Muster {
    pub(crate) fn leer(zeichen: char) -> bool {
        Projektliste::leer(zeichen)
    }

    pub(crate) fn zeilenrest(zeichen: char) -> bool {
        zeichen != '\n'
    }

    pub(crate) fn klein(zeichen: char) -> bool {
        zeichen.is_ascii_lowercase()
    }

    pub(crate) fn kennung(zeichen: char) -> bool {
        zeichen.is_ascii_lowercase() || zeichen.is_ascii_digit() || zeichen == '-'
    }

    pub(crate) fn ohne_strich(zeichen: char) -> bool {
        zeichen != '|'
    }

    pub(crate) fn zeilenanfang(marke: &'static str) -> Vec<Teil> {
        vec![Teil::einmal(Art::Anfang), Teil::mehr(Self::leer, 0, true, None), Teil::einmal(Art::Text(marke))]
    }

    pub(crate) fn anweisung() -> Self {
        let mut teile = Self::zeilenanfang("ANWEISUNG:");
        teile.extend([Teil::mehr(Self::leer, 0, true, None), Teil::mehr(Self::zeilenrest, 1, false, Some(0)), Teil::mehr(Self::leer, 0, true, None), Teil::einmal(Art::Ende)]);
        Self { teile, gruppen: 1 }
    }

    pub(crate) fn aktion() -> Self {
        let mut teile = Self::zeilenanfang("AKTION:");
        teile.extend([
            Teil::mehr(Self::leer, 0, true, None),
            Teil::mehr(Self::klein, 1, true, Some(0)),
            Teil::mehr(Self::leer, 1, true, None),
            Teil::mehr(Self::kennung, 1, true, Some(1)),
            Teil::mehr(Self::leer, 0, true, None),
            Teil::einmal(Art::Ende),
        ]);
        Self { teile, gruppen: 2 }
    }

    pub(crate) fn baustein() -> Self {
        let mut teile = Self::zeilenanfang("BAUSTEIN:");
        teile.extend([
            Teil::mehr(Self::leer, 0, true, None),
            Teil::mehr(Self::ohne_strich, 1, false, Some(0)),
            Teil::mehr(Self::leer, 0, true, None),
            Teil::einmal(Art::Text("|")),
            Teil::mehr(Self::leer, 0, true, None),
            Teil::mehr(Self::zeilenrest, 1, false, Some(1)),
            Teil::mehr(Self::leer, 0, true, None),
            Teil::einmal(Art::Ende),
        ]);
        Self { teile, gruppen: 2 }
    }

    pub(crate) fn weiter(&self, zeichen: &[char], nummer: usize, stelle: usize, gruppen: &mut [(usize, usize)]) -> Option<usize> {
        let Some(teil) = self.teile.get(nummer) else { return Some(stelle) };
        match teil.art {
            Art::Anfang => (stelle == 0 || zeichen[stelle - 1] == '\n').then(|| self.weiter(zeichen, nummer + 1, stelle, gruppen)).flatten(),
            Art::Ende => (stelle == zeichen.len() || zeichen[stelle] == '\n').then(|| self.weiter(zeichen, nummer + 1, stelle, gruppen)).flatten(),
            Art::Text(text) => {
                let laenge = text.chars().count();
                let passt = zeichen.len() - stelle >= laenge && text.chars().zip(&zeichen[stelle..]).all(|(soll, ist)| soll == *ist);
                passt.then(|| self.weiter(zeichen, nummer + 1, stelle + laenge, gruppen)).flatten()
            }
            Art::Zeichen(ist) => {
                let moeglich = zeichen[stelle..].iter().take_while(|eins| ist(**eins)).count();
                if moeglich < teil.min {
                    return None;
                }
                for schritt in 0..=moeglich - teil.min {
                    let laenge = if teil.gierig { moeglich - schritt } else { teil.min + schritt };
                    if let Some(gruppe) = teil.gruppe {
                        gruppen[gruppe] = (stelle, stelle + laenge);
                    }
                    if let Some(ende) = self.weiter(zeichen, nummer + 1, stelle + laenge, gruppen) {
                        return Some(ende);
                    }
                }
                None
            }
        }
    }

    pub(crate) fn suchen(&self, zeichen: &[char], ab: usize) -> Option<Treffer> {
        (ab..=zeichen.len()).find_map(|von| {
            let mut gruppen = vec![(0, 0); self.gruppen];
            self.weiter(zeichen, 0, von, &mut gruppen).map(|bis| Treffer { von, bis, gruppen })
        })
    }

    pub(crate) fn alle(&self, zeichen: &[char]) -> Vec<Treffer> {
        let mut treffer = Vec::new();
        let mut ab = 0;
        while let Some(gefunden) = self.suchen(zeichen, ab) {
            ab = gefunden.bis.max(gefunden.von + 1);
            treffer.push(gefunden);
        }
        treffer
    }

    pub(crate) fn gruppe(zeichen: &[char], treffer: &Treffer, nummer: usize) -> String {
        let (von, bis) = treffer.gruppen[nummer];
        zeichen[von..bis].iter().collect()
    }

    pub(crate) fn entfernen(&self, text: &str) -> String {
        let zeichen: Vec<char> = text.chars().collect();
        let mut aus = String::with_capacity(text.len());
        let mut stelle = 0;
        for treffer in self.alle(&zeichen) {
            aus.extend(&zeichen[stelle..treffer.von]);
            stelle = treffer.bis;
        }
        aus.extend(&zeichen[stelle..]);
        aus
    }
}

pub(crate) struct Auswertung;

impl Auswertung {
    pub(crate) const KI_TEIL: &'static str = "## KI";

    pub(crate) fn tafel(paare: Vec<(&str, JsonWert)>) -> JsonWert {
        JsonWert::Tafel(paare.into_iter().map(|(name, wert)| (name.to_owned(), wert)).collect())
    }

    pub(crate) fn wort(text: &str) -> JsonWert {
        JsonWert::Text(text.to_owned())
    }

    pub(crate) fn python_text(wert: Option<&JsonWert>) -> String {
        match wert {
            None => "None".to_owned(),
            wert => Strom::wort(wert),
        }
    }

    pub(crate) fn gerundet(kosten: f64, stellen: usize) -> f64 {
        format!("{kosten:.stellen$}").parse().unwrap_or(0.0)
    }

    pub(crate) fn ki_teil(bericht: &str, grenze: usize) -> String {
        Vorlage::ende(bericht.find(Self::KI_TEIL).map_or(bericht, |stelle| &bericht[stelle..]), grenze)
    }

    pub(crate) fn gestrichen(text: &str) -> String {
        text.trim_matches(Projektliste::leer).to_owned()
    }

    pub(crate) fn protokollieren<T: Part>(was: &str, projekt: &str, beginn: Instant, kosten: f64, ergebnis: &str) {
        T::log(was, &[("projekt", projekt), ("dauer", &format!("{:.1} s", beginn.elapsed().as_secs_f64())), ("kosten", &format!("{kosten:.4} $")), ("ergebnis", ergebnis)]);
    }
}

pub(crate) struct Gespraechsfrage {
    pub(crate) text: String,
}

impl Part for Gespraechsfrage {
    type Level = Tier<3>;
    const NAME: &'static str = "Gespraechsfrage";
    const RULES: &'static [Rule<Self>] = &[Rule { text: "Die Frage ist 1 bis 2000 Zeichen lang", holds: |frage| (1..=2000).contains(&Auswertung::gestrichen(&frage.text).chars().count()) }];
}

impl Domain for Gespraechsfrage {}

pub(crate) struct Regelfrage {
    pub(crate) text: String,
}

impl Part for Regelfrage {
    type Level = Tier<3>;
    const NAME: &'static str = "Regelfrage";
    const RULES: &'static [Rule<Self>] = &[Rule { text: "Die Nachricht ist 1 bis 1000 Zeichen lang", holds: |frage| (1..=1000).contains(&Auswertung::gestrichen(&frage.text).chars().count()) }];
}

impl Domain for Regelfrage {}

pub(crate) struct Gespraech {
    pub(crate) tagebuch: Tagebuch,
    pub(crate) jetzt: fn() -> f64,
}

pub(crate) struct RegelHelfer;

pub(crate) struct Einschaetzung;

pub(crate) struct Meldung {
    pub(crate) tagebuch: Tagebuch,
}

parts!(Domain = 3: Art, Teil, Treffer, Muster, Auswertung, Gespraech, RegelHelfer, Einschaetzung, Meldung);

impl Gespraech {
    pub(crate) const MODELL: &'static str = "gespraech";
    pub(crate) const RUNDEN: &'static str = "8";
    pub(crate) const LESEN: &'static str = "Read,Glob,Grep";
    pub(crate) const AUFTRAG: &'static str = concat!(
        "Du bist die KI der Prüfstrecke auf dem Tower des Nutzers und sprichst mit ihm über die Statusseite.\n\n",
        "So arbeitet der Tower: Alle 2 Stunden holt er jedes Projekt frisch von GitHub und prüft es mit seiner ",
        "eigenen Teststeuerung (Format, Clippy, Tests, Miri, Fuzzing). Bei neuem Rot sichtet Haiku, Sonnet ",
        "repariert in einer Kopie unter /srv/pruef/ki, Opus übernimmt schwere oder unfertige Fälle. Ist eine ",
        "Reparatur grün, legt ein festes Programm (der Briefträger) einen Pull Request mit neuer Version an. ",
        "Sind die GitHub-Checks grün, veröffentlicht er vollautomatisch, nie eine KI. Grenzen setzt nur das ",
        "Budget, das auf der Seite steht, es gibt keine Tagesgrenze für Reparaturen. Kosten werden erst ",
        "gebucht, wenn ein KI-Schritt fertig ist, laufende Arbeit kostet also schon, steht aber noch nicht in ",
        "der Kasse.\n\n",
        "Regeln für deine Antwort:\n",
        "- Antworte direkt auf die Frage. Sprich nicht über dich selbst und nicht darüber, was du darfst.\n",
        "- Nutze nur Fakten aus den Daten unten oder aus Dateien, die du liest. Weißt du etwas nicht sicher, ",
        "sag das ehrlich und rate nicht.\n",
        "- \"Läuft gerade\" ist die Wahrheit über laufende Arbeit. Ist dort etwas, arbeitet der Tower gerade.\n",
        "- Für Details lies Dateien: Berichte unter /srv/pruef/berichte/<name>/bericht.md und reparatur.patch, ",
        "Protokolle unter /srv/pruef/projekte/<projekt>/target/pruefung/logs/, laufende Arbeit unter ",
        "/srv/pruef/ki/<kopie>. Lies nur, was du für die Antwort brauchst.\n",
        "- Deutsch, sehr einfache kurze Sätze, wie für ein Kind erklärt. Höchstens 8 Sätze, außer der Nutzer ",
        "will ausdrücklich mehr. Uhrzeiten wie in den Daten (Berliner Zeit).\n",
        "- Wenn der Nutzer eine dauerhafte Regel für die KI wünscht, schreibe als eigene Zeile genau ",
        "\"ANWEISUNG: <die Regel in einem klaren Satz>\". Sonst schreibe diese Zeile nie.\n",
        "- Du kannst zwei Aktionen vorschlagen. Sie laufen erst, wenn der Nutzer auf den Knopf darunter klickt. ",
        "Schreibe dafür eine eigene Zeile genau \"AKTION: pruefen <projekt>\" (Prüfung sofort starten statt ",
        "bis zur nächsten geraden Stunde zu warten) oder \"AKTION: reparieren <projekt>\" (die KI repariert beim ",
        "nächsten Rot sofort, auch wenn sie den Fehler schon kennt; startet dafür auch die Prüfung). <projekt> ",
        "ist die Kennung aus der Lage, zum Beispiel meinprojekt. Schlage eine Aktion nur vor, wenn sie dem Nutzer ",
        "wirklich hilft oder er danach fragt, und sag in einem Satz, was sie kostet oder wie lange sie dauert. ",
        "Veröffentlichen kannst du nie vorschlagen, das geht nur über die Freigabe-Kachel.\n\n",
        "{anweisungen}\n\nJetzt ist es {jetzt}.\n\nLäuft gerade:\n{arbeit}\n\nLage:\n{lage}\n\n",
        "Letzter KI-Bericht ({bericht_name}):\n{bericht}\n\nTagebuch (alt nach neu):\n{tagebuch}\n\n",
        "Bisheriges Gespräch:\n{gespraech}\n\nNeue Nachricht des Nutzers:\n{frage}"
    );
    pub(crate) const AKTIONEN: &'static [(&'static str, &'static str)] = &[("pruefen", "Prüfung jetzt starten"), ("reparieren", "KI jetzt reparieren lassen")];
    pub(crate) const TAGEBUCHARTEN: &'static [&'static str] = &["lauf", "ki", "anweisung", "system", "freigabe", "entscheidung", "tresor", "projekt", "kasse", "auftrag"];
    pub(crate) const VERLAUFSARTEN: &'static [&'static str] = &["du", "antwort", "neu"];
    pub(crate) const TAGEBUCHZEILEN: usize = 40;
    pub(crate) const VERLAUFSZEILEN: usize = 12;
    pub(crate) const ZEILE: usize = 600;
    pub(crate) const BERICHT: usize = 4000;
    pub(crate) const VORSCHLAG: usize = 500;

    pub(crate) fn neu(tagebuch: Tagebuch, jetzt: fn() -> f64) -> Self {
        Self { tagebuch, jetzt }
    }

    pub(crate) fn pruefen(&self, frage: &str) -> Vec<&'static str> {
        Gespraechsfrage { text: frage.to_owned() }.broken()
    }

    pub(crate) fn zeile(&self, eintrag: &JsonWert) -> String {
        let projekt = Tagebuch::feld(eintrag, "projekt").filter(|projekt| KiAntwort::wahr(Some(projekt))).map(|projekt| format!(" [{}]", Strom::wort(Some(projekt)))).unwrap_or_default();
        format!("{} {}{projekt}: {}", Uhr::text(Tagebuch::zeit(eintrag)), Strom::wort(Tagebuch::feld(eintrag, "art")), Vorlage::anfang(&Strom::wort(Tagebuch::feld(eintrag, "text")), Self::ZEILE))
    }

    pub(crate) fn verlauf(&self, anzahl: usize) -> Vec<JsonWert> {
        let mut eintraege = self.tagebuch.lesen(anzahl + 1, Some(Self::VERLAUFSARTEN));
        let neu = eintraege.iter().rposition(|eintrag| matches!(Tagebuch::feld(eintrag, "art"), Some(JsonWert::Text(art)) if art == "neu"));
        let von = match neu {
            Some(stelle) => stelle + 1,
            None if anzahl == 0 => 0,
            None => eintraege.len().saturating_sub(anzahl),
        };
        eintraege.drain(..von);
        eintraege
    }

    pub(crate) fn neu_beginnen(&self) -> Result<(), String> {
        self.tagebuch.eintragen((self.jetzt)(), "neu", "neues Gespräch", "").map_err(|grund| format!("Tagebuch nicht geschrieben: {grund}"))
    }

    pub(crate) fn letzter_bericht(berichte: &Path) -> (String, String) {
        let ordner = fs::read_dir(berichte).ok().and_then(|eintraege| {
            eintraege.filter_map(Result::ok).map(|eintrag| eintrag.path()).filter(|pfad| pfad.is_dir()).max_by_key(|pfad| pfad.file_name().map(|name| name.to_string_lossy().into_owned()))
        });
        let gelesen = ordner.as_ref().and_then(|ordner| fs::read(ordner.join("bericht.md")).ok().map(|roh| (ordner, String::from_utf8_lossy(&roh).into_owned())));
        match gelesen {
            Some((ordner, text)) => (ordner.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default(), Auswertung::ki_teil(&text, Self::BERICHT)),
            None => ("keiner".to_owned(), "Noch kein KI-Bericht.".to_owned()),
        }
    }

    pub(crate) fn auftrag<K: Ki, P: Prozess>(&self, ki: &KiHilfe<K, P>, frage: &str, lage: &str, arbeit: &[(String, String)]) -> String {
        let verlauf = self.tagebuch.lesen(Self::TAGEBUCHZEILEN, Some(Self::TAGEBUCHARTEN));
        let (name, bericht) = Self::letzter_bericht(&ki.orte.berichte);
        let anweisungen = Anweisungen::oeffnen(&ki.orte.anweisungen).als_text();
        let zeilen = |eintraege: &[JsonWert], sonst: &str| if eintraege.is_empty() { sonst.to_owned() } else { eintraege.iter().map(|eintrag| self.zeile(eintrag)).collect::<Vec<_>>().join("\n") };
        let laeuft = if arbeit.is_empty() { "nichts".to_owned() } else { arbeit.iter().map(|(was, seit)| format!("- {was} (seit {seit})")).collect::<Vec<_>>().join("\n") };
        Vorlage::fuellen(
            Self::AUFTRAG,
            &[
                ("anweisungen", if anweisungen.is_empty() { "Es gibt noch keine festen Anweisungen." } else { &anweisungen }),
                ("jetzt", &Uhr::text((self.jetzt)())),
                ("arbeit", &laeuft),
                ("lage", lage),
                ("bericht_name", &name),
                ("bericht", &bericht),
                ("tagebuch", &zeilen(&verlauf, "leer")),
                ("gespraech", &zeilen(&self.verlauf(Self::VERLAUFSZEILEN), "noch keins")),
                ("frage", &Auswertung::gestrichen(frage)),
            ],
        )
    }

    pub(crate) fn aktionen(ki_orte: &Kiorte, liste: &Projektliste, antwort: &str) -> Vec<JsonWert> {
        let zeichen: Vec<char> = antwort.chars().collect();
        let muster = Muster::aktion();
        let mut gesehen: Vec<(String, String)> = Vec::new();
        let mut aktionen = Vec::new();
        for treffer in muster.alle(&zeichen) {
            let paar = (Muster::gruppe(&zeichen, &treffer, 0), Muster::gruppe(&zeichen, &treffer, 1));
            if gesehen.contains(&paar) {
                continue;
            }
            gesehen.push(paar.clone());
            let (art, kennung) = paar;
            let Some((_, was)) = Self::AKTIONEN.iter().find(|(name, _)| *name == art) else { continue };
            let projekt = Projekt::aus(liste, &kennung, &ki_orte.pruef.join(KiHilfe::<Claude>::PROJEKTE), &ki_orte.strecke.join("regeln"), PathBuf::new());
            if projekt.bekannt {
                aktionen.push(Auswertung::tafel(vec![("art", Auswertung::wort(&art)), ("projekt", Auswertung::wort(&kennung)), ("text", JsonWert::Text(format!("{was}: {}", projekt.titel())))]));
            }
        }
        aktionen
    }

    pub(crate) fn fragen<K: Ki, P: Prozess + Clone>(&self, ki: &KiHilfe<K, P>, frage: &str, lage: &str, arbeit: &[(String, String)], kassen: &mut Kassenlage) -> Result<JsonWert, String> {
        let beginn = Instant::now();
        let ergebnis = self.antworten(ki, frage, lage, arbeit, kassen);
        let kosten = ergebnis.as_ref().ok().and_then(|antwort| antwort.feld("kosten")).and_then(Projektliste::zahl).unwrap_or(0.0);
        let kurz = match &ergebnis {
            Ok(antwort) => format!("Antwort mit {} Aktionen", if let Some(JsonWert::Liste(aktionen)) = antwort.feld("aktionen") { aktionen.len() } else { 0 }),
            Err(grund) => format!("nicht beantwortet: {grund}"),
        };
        Auswertung::protokollieren::<Self>("fragen", "chat", beginn, kosten, &kurz);
        ergebnis
    }

    pub(crate) fn antworten<K: Ki, P: Prozess + Clone>(&self, ki: &KiHilfe<K, P>, frage: &str, lage: &str, arbeit: &[(String, String)], kassen: &mut Kassenlage) -> Result<JsonWert, String> {
        let Some(schluessel) = ki.schluessel(None) else { return Err("Auf dem Tower fehlt der API-Schlüssel.".to_owned()) };
        if let Some(sperre) = kassen.sperre(false) {
            return Err(format!("Die KI pausiert: {sperre}."));
        }
        let auftrag = self.auftrag(ki, frage, lage, arbeit);
        let gestrichen = Auswertung::gestrichen(frage);
        self.tagebuch.eintragen((self.jetzt)(), "du", &gestrichen, "").map_err(|grund| format!("Tagebuch nicht geschrieben: {grund}"))?;
        let anfrage = KiFrage::neu(Self::MODELL, Self::RUNDEN, auftrag, &ki.orte.heim).map(|anfrage| anfrage.mit_werkzeugen(Self::LESEN, Momentaufnahme::VERBOTEN));
        let antwort = ki.stellen(anfrage, &schluessel, kassen, false);
        let zeichen: Vec<char> = antwort.text.chars().collect();
        let vorschlag = Muster::anweisung().suchen(&zeichen, 0).map(|treffer| Vorlage::anfang(&Muster::gruppe(&zeichen, &treffer, 0), Self::VORSCHLAG));
        let aktionen = Self::aktionen(&ki.orte, &kassen.liste, &antwort.text);
        let bereinigt = Auswertung::gestrichen(&Muster::aktion().entfernen(&Muster::anweisung().entfernen(&antwort.text)));
        let text = if bereinigt.is_empty() { "Keine Antwort.".to_owned() } else { bereinigt };
        self.tagebuch.eintragen((self.jetzt)(), "antwort", &text, "").map_err(|grund| format!("Tagebuch nicht geschrieben: {grund}"))?;
        Ok(Auswertung::tafel(vec![
            ("antwort", JsonWert::Text(text)),
            ("vorschlag", vorschlag.map_or(JsonWert::Nichts, JsonWert::Text)),
            ("aktionen", JsonWert::Liste(aktionen)),
            ("kosten", JsonWert::Komma(Auswertung::gerundet(antwort.kosten, 4))),
        ]))
    }
}

impl RegelHelfer {
    pub(crate) const MODELL: &'static str = "regelhelfer";
    pub(crate) const RUNDEN: &'static str = "1";
    pub(crate) const KAESTEN: &'static [(&'static str, &'static str, &'static str)] = &[
        ("Projekt", "info", "Was das Projekt ist und wofür es da ist"),
        ("Muss", "pflicht", "Was jede KI immer tun muss"),
        ("Verboten", "verbot", "Was nie passieren darf"),
        ("Befehle", "befehl", "Wie man baut, testet und prüft"),
        ("Wächter", "waechter", "Welcher Test welche Regel prüft"),
    ];
    pub(crate) const AUFTRAG: &'static str = concat!(
        "Du hilfst einem Menschen ohne Programmierkenntnisse, die CLAUDE.md seines Projekts {titel} zu pflegen. ",
        "Die CLAUDE.md ist das Regelwerk für jede KI, die an diesem Projekt arbeitet. Sie besteht aus genau diesen ",
        "Kästen:\n{kaesten}\n\n",
        "Jede Regel ist eine kurze, klare Anweisung in einem Satz, auf Deutsch, ohne Füllwörter. Muss-Regeln ",
        "beginnen mit einem Verb oder mit \"Immer\", Verbote mit \"Nie\" oder \"Kein\".\n\n",
        "So antwortest du:\n",
        "- Höchstens 4 sehr einfache, kurze Sätze, wie für ein Kind erklärt. Nichts über dich selbst.\n",
        "- Will der Mensch eine Regel hinzufügen oder ändern, schreibe für jede fertige Regel eine eigene Zeile ",
        "genau so: BAUSTEIN: <Kasten> | <Regel>. <Kasten> ist einer der Kästen oben.\n",
        "- Widerspricht der Wunsch einer bestehenden Regel, sag das in einem Satz und nenne die Regel.\n",
        "- Fragt er nur etwas, erkläre es und schreibe keinen BAUSTEIN.\n\n",
        "Aktuelle CLAUDE.md:\n{regeln}\n\nBisheriges Gespräch:\n{verlauf}\n\nNachricht des Menschen:\n{frage}"
    );
    pub(crate) const BAUSTEINE: usize = 8;
    pub(crate) const BAUSTEIN: usize = 400;

    pub(crate) fn pruefen(&self, frage: &str) -> Vec<&'static str> {
        Regelfrage { text: frage.to_owned() }.broken()
    }

    pub(crate) fn bausteine(antwort: &str) -> Vec<JsonWert> {
        let zeichen: Vec<char> = antwort.chars().collect();
        Muster::baustein()
            .alle(&zeichen)
            .iter()
            .filter_map(|treffer| {
                let kasten = Auswertung::gestrichen(&Muster::gruppe(&zeichen, treffer, 0)).to_lowercase();
                let (titel, _, _) = Self::KAESTEN.iter().find(|(titel, _, _)| titel.to_lowercase() == kasten)?;
                let text = Vorlage::anfang(&Auswertung::gestrichen(&Muster::gruppe(&zeichen, treffer, 1)), Self::BAUSTEIN);
                Some(Auswertung::tafel(vec![("kasten", Auswertung::wort(titel)), ("text", JsonWert::Text(text))]))
            })
            .take(Self::BAUSTEINE)
            .collect()
    }

    pub(crate) fn auftrag<K: Ki, P: Prozess>(ki: &KiHilfe<K, P>, projekt: &Projekt, frage: &str, verlauf: &str) -> String {
        let kaesten = Self::KAESTEN.iter().map(|(titel, _, hilfe)| format!("- {titel}: {hilfe}")).collect::<Vec<_>>().join("\n");
        let regeln = Vorlage::anfang(&projekt.regeln_lesen(), KiHilfe::<Claude>::GROESSE);
        let regeln = format!("{}{}", if regeln.is_empty() { "(noch leer)" } else { &regeln }, Momentaufnahme { ordner: ki.orte.moment.clone() }.ueberblick(&projekt.kennung));
        let titel = projekt.titel();
        Vorlage::fuellen(
            Self::AUFTRAG,
            &[("titel", &titel), ("kaesten", &kaesten), ("regeln", &regeln), ("verlauf", if verlauf.is_empty() { "noch keins" } else { verlauf }), ("frage", &Auswertung::gestrichen(frage))],
        )
    }

    pub(crate) fn helfen<K: Ki, P: Prozess + Clone>(&self, ki: &KiHilfe<K, P>, projekt: &Projekt, frage: &str, verlauf: &str, kassen: &mut Kassenlage) -> Result<JsonWert, String> {
        let beginn = Instant::now();
        let ergebnis = self.antworten(ki, projekt, frage, verlauf, kassen);
        let kosten = ergebnis.as_ref().ok().and_then(|antwort| antwort.feld("kosten")).and_then(Projektliste::zahl).unwrap_or(0.0);
        let kurz = match &ergebnis {
            Ok(antwort) => format!("Antwort mit {} Bausteinen", if let Some(JsonWert::Liste(bausteine)) = antwort.feld("bausteine") { bausteine.len() } else { 0 }),
            Err(grund) => format!("nicht beantwortet: {grund}"),
        };
        Auswertung::protokollieren::<Self>("helfen", &projekt.kennung, beginn, kosten, &kurz);
        ergebnis
    }

    pub(crate) fn antworten<K: Ki, P: Prozess + Clone>(&self, ki: &KiHilfe<K, P>, projekt: &Projekt, frage: &str, verlauf: &str, kassen: &mut Kassenlage) -> Result<JsonWert, String> {
        let Some(schluessel) = ki.schluessel(None) else { return Err("Auf dem Tower fehlt der API-Schlüssel.".to_owned()) };
        if let Some(sperre) = kassen.sperre(false) {
            return Err(format!("Die KI pausiert: {sperre}."));
        }
        let auftrag = Self::auftrag(ki, projekt, frage, verlauf);
        let anfrage = KiFrage::neu(Self::MODELL, Self::RUNDEN, auftrag, &ki.orte.heim).map(|anfrage| anfrage.mit_werkzeugen("", Chronist::OHNE_WERKZEUGE));
        let antwort = ki.stellen(anfrage, &schluessel, kassen, false);
        let bereinigt = Auswertung::gestrichen(&Muster::baustein().entfernen(&antwort.text));
        Ok(Auswertung::tafel(vec![
            ("antwort", JsonWert::Text(if bereinigt.is_empty() { "Hier ist mein Vorschlag.".to_owned() } else { bereinigt })),
            ("bausteine", JsonWert::Liste(Self::bausteine(&antwort.text))),
            ("kosten", JsonWert::Komma(Auswertung::gerundet(antwort.kosten, 4))),
        ]))
    }
}

impl Einschaetzung {
    pub(crate) const MODELL: &'static str = "einschaetzung";
    pub(crate) const RUNDEN: &'static str = "10";
    pub(crate) const REGELN: usize = 30_000;
    pub(crate) const AUFTRAG: &'static str = concat!(
        "Der Nutzer möchte dieses Projekt weiterentwickeln. Sein Auftrag:\n\n{auftrag}\n\n",
        "Schätze den Auftrag ein, bevor teuer gebaut wird. Ändere nichts. Nutze den Überblick unten und öffne ",
        "höchstens wenige Dateien, um zu prüfen, ob es das schon gibt.\n\nRegeln des Projekts (CLAUDE.md):\n",
        "{regeln}{ueberblick}\n\nEin Regelverstoß liegt nur vor, wenn der Auftrag ohne Änderung einer Regel nicht ",
        "umsetzbar ist. Antworte auf Deutsch in sehr einfachen, kurzen Sätzen, am Ende genau mit diesem Block:\n",
        "<einschaetzung>{{\"titel\": \"kurzer Titel, höchstens 6 Wörter\", \"vorhanden\": \"nein\" oder ",
        "\"teilweise\" oder \"ja\", \"wo\": \"wo es schon steckt, sonst leer\", \"nutzen\": \"ein bis zwei Sätze: ",
        "was es bringt\", \"aufwand\": \"klein\" oder \"mittel\" oder \"groß\", \"risiko\": \"ein Satz\", ",
        "\"empfehlung\": \"bauen\" oder \"anpassen\" oder \"lassen\", \"grund\": \"ein Satz zur Empfehlung\", ",
        "\"besser\": \"bessere Fassung des Auftrags, wenn anpassen, sonst leer\", \"konflikte\": [{{\"regel\": ",
        "\"die Regel wörtlich wie in der CLAUDE.md\", \"warum\": \"ein Satz\", \"neu\": \"neue Fassung der Regel, ",
        "leer heißt streichen\"}}]}}</einschaetzung>"
    );
    pub(crate) const WAHL: &'static [(&'static str, [&'static str; 3])] =
        &[("vorhanden", ["nein", "teilweise", "ja"]), ("aufwand", ["klein", "mittel", "groß"]), ("empfehlung", ["bauen", "anpassen", "lassen"])];
    pub(crate) const FELDER: &'static [(&'static str, usize)] = &[("titel", 80), ("wo", 300), ("nutzen", 400), ("risiko", 300), ("grund", 300), ("besser", 2000)];
    pub(crate) const KONFLIKTE: usize = 4;
    pub(crate) const REGEL: usize = 500;
    pub(crate) const WARUM: usize = 300;
    pub(crate) const NEU: usize = 500;

    pub(crate) fn gleich(text: &str) -> String {
        let ohne: String = text.chars().filter(|zeichen| !matches!(zeichen, '*' | '`' | '_')).collect();
        ohne.to_lowercase().split(Projektliste::leer).filter(|wort| !wort.is_empty()).collect::<Vec<_>>().join(" ")
    }

    pub(crate) fn feld(wert: Option<&JsonWert>, grenze: usize) -> String {
        let text = wert.filter(|wert| KiAntwort::wahr(Some(wert))).map(|wert| Strom::wort(Some(wert))).unwrap_or_default();
        Vorlage::anfang(&text, grenze)
    }

    pub(crate) fn konflikte(daten: &JsonWert, regeln: &str) -> Vec<JsonWert> {
        let zeilen: Vec<String> = Tagebuch::zeilen(regeln).into_iter().map(Self::gleich).collect();
        let Some(JsonWert::Liste(eintraege)) = daten.feld("konflikte") else { return Vec::new() };
        eintraege
            .iter()
            .filter(|eintrag| matches!(eintrag, JsonWert::Tafel(_)))
            .filter(|eintrag| {
                let regel = Self::gleich(&Auswertung::python_text(eintrag.feld("regel")));
                !regel.is_empty() && zeilen.iter().any(|zeile| zeile.contains(&regel))
            })
            .map(|eintrag| {
                Auswertung::tafel(vec![
                    ("regel", JsonWert::Text(Vorlage::anfang(&Auswertung::python_text(eintrag.feld("regel")), Self::REGEL))),
                    ("warum", JsonWert::Text(Vorlage::anfang(&Strom::wort(eintrag.feld("warum")), Self::WARUM))),
                    ("neu", JsonWert::Text(Self::feld(eintrag.feld("neu"), Self::NEU))),
                ])
            })
            .take(Self::KONFLIKTE)
            .collect()
    }

    pub(crate) fn auswerten(antwort: &str, regeln: &str, kosten: f64) -> JsonWert {
        let daten = KiHilfe::<Claude>::block(antwort, "einschaetzung").and_then(|inhalt| JsonLeser::lesen(inhalt.as_bytes()).ok()).filter(|daten| matches!(daten, JsonWert::Tafel(_)));
        let Some(daten) = daten else {
            return Auswertung::tafel(vec![
                ("status", Auswertung::wort("gescheitert")),
                ("grund", Auswertung::wort("Die KI hat keine Einschätzung geliefert.")),
                ("kosten", JsonWert::Komma(Auswertung::gerundet(kosten, 3))),
            ]);
        };
        let mut paare: Vec<(&str, JsonWert)> = Self::WAHL
            .iter()
            .map(|(name, werte)| {
                let wahl = Auswertung::python_text(daten.feld(name));
                (*name, Auswertung::wort(werte.iter().find(|wert| **wert == wahl).unwrap_or(&werte[0])))
            })
            .collect();
        paare.extend(Self::FELDER.iter().map(|(name, grenze)| (*name, JsonWert::Text(Self::feld(daten.feld(name), *grenze)))));
        paare.push(("konflikte", JsonWert::Liste(Self::konflikte(&daten, regeln))));
        paare.push(("status", Auswertung::wort("fertig")));
        paare.push(("kosten", JsonWert::Komma(Auswertung::gerundet(kosten, 3))));
        Auswertung::tafel(paare)
    }

    pub(crate) fn pruefen<K: Ki, P: Prozess + Clone>(&self, ki: &KiHilfe<K, P>, projekt: &Projekt, text: &str, kassen: &mut Kassenlage) -> JsonWert {
        let beginn = Instant::now();
        let (ergebnis, kosten) = self.einschaetzen(ki, projekt, text, kassen);
        let status = Strom::wort(ergebnis.feld("status"));
        let grund = Strom::wort(ergebnis.feld("grund"));
        Auswertung::protokollieren::<Self>("pruefen", &projekt.kennung, beginn, kosten, &if grund.is_empty() { status } else { format!("{status}: {grund}") });
        ergebnis
    }

    pub(crate) fn einschaetzen<K: Ki, P: Prozess + Clone>(&self, ki: &KiHilfe<K, P>, projekt: &Projekt, text: &str, kassen: &mut Kassenlage) -> (JsonWert, f64) {
        let schluessel = ki.schluessel(Some(&projekt.kennung));
        let sperre = match &schluessel {
            Some(_) => kassen.sperre(false),
            None => Some("auf dem Tower fehlt der API-Schlüssel".to_owned()),
        };
        let (Some(schluessel), None) = (schluessel, &sperre) else {
            return (Auswertung::tafel(vec![("status", Auswertung::wort("wartet")), ("grund", JsonWert::Text(sperre.unwrap_or_default()))]), 0.0);
        };
        let regeln = projekt.regeln_lesen();
        let beschreibung = Momentaufnahme { ordner: ki.orte.moment.clone() }.ueberblick(&projekt.kennung) + &Roadmap { ordner: ki.orte.roadmap.clone() }.kurz(&projekt.kennung);
        let kurz = Vorlage::anfang(&regeln, Self::REGELN);
        let auftrag = Vorlage::fuellen(Self::AUFTRAG, &[("auftrag", text), ("regeln", if kurz.is_empty() { "(keine)" } else { &kurz }), ("ueberblick", &beschreibung)]);
        let anfrage = KiFrage::neu(Self::MODELL, Self::RUNDEN, auftrag, &projekt.ordner).map(|anfrage| anfrage.mit_werkzeugen(KiHilfe::<Claude>::LESEN, Momentaufnahme::VERBOTEN));
        let antwort = ki.stellen(anfrage, &schluessel, kassen, false);
        (Self::auswerten(&antwort.text, &regeln, antwort.kosten), antwort.kosten)
    }
}

impl Meldung {
    pub(crate) const MODELL: &'static str = "meldung";
    pub(crate) const RUNDEN: &'static str = "1";
    pub(crate) const BERICHT: usize = 3000;
    pub(crate) const KI: usize = 5000;
    pub(crate) const STAND: usize = 1500;
    pub(crate) const AUFTRAG: &'static str = concat!(
        "Du bist die KI der Prüfstrecke auf dem Tower des Nutzers. Gerade ist etwas fertig geworden. Schreib ihm ",
        "dazu eine kurze Nachricht in den Chat: was passiert ist, was das bedeutet, und was als Nächstes passiert ",
        "oder was er tun kann. Deutsch, sehr einfache kurze Sätze, wie für ein Kind erklärt, höchstens 6 Sätze, ",
        "keine Überschrift, nichts über dich selbst. Nutze nur die Fakten unten.\n\nProjekt: {titel}\n",
        "Ereignis: {ereignis}\n\nBericht der Prüfung:\n{bericht}\n\nKI-Bericht:\n{ki}\n\nFreigabe-Stand:\n{stand}\n\n",
        "{anweisungen}"
    );

    pub(crate) fn neu(tagebuch: Tagebuch) -> Self {
        Self { tagebuch }
    }

    pub(crate) fn melden<K: Ki, P: Prozess + Clone>(&self, ki: &KiHilfe<K, P>, projekt: &Projekt, ereignis: &str, bericht: &str, ki_name: Option<&str>, kassen: &mut Kassenlage) {
        let beginn = Instant::now();
        let ergebnis = self.schreiben(ki, projekt, ereignis, bericht, ki_name, kassen);
        let (kosten, kurz) = match ergebnis {
            Ok(Some(kosten)) => (kosten, "gemeldet".to_owned()),
            Ok(None) => (0.0, "übersprungen: kein Schlüssel oder Kasse gesperrt".to_owned()),
            Err(grund) => (0.0, format!("Meldung gescheitert: {grund}")),
        };
        Auswertung::protokollieren::<Self>("melden", &projekt.kennung, beginn, kosten, &kurz);
    }

    pub(crate) fn schreiben<K: Ki, P: Prozess + Clone>(
        &self,
        ki: &KiHilfe<K, P>,
        projekt: &Projekt,
        ereignis: &str,
        bericht: &str,
        ki_name: Option<&str>,
        kassen: &mut Kassenlage,
    ) -> Result<Option<f64>, String> {
        let Some(schluessel) = ki.schluessel(Some(&projekt.kennung)) else { return Ok(None) };
        if kassen.sperre(false).is_some() {
            return Ok(None);
        }
        let ki_text = ki_name
            .and_then(|name| fs::read(ki.orte.berichte.join(name).join("bericht.md")).ok())
            .map_or_else(|| "keiner".to_owned(), |roh| Auswertung::ki_teil(&String::from_utf8_lossy(&roh), Self::KI));
        let stand = Vorlage::anfang(&JsonSchreiber::ZEILE.text(&Stand::oeffnen(&ki.orte.stand).projekt(&projekt.kennung)), Self::STAND);
        let kurz = Vorlage::ende(bericht, Self::BERICHT);
        let titel = projekt.titel();
        let auftrag = Vorlage::fuellen(
            Self::AUFTRAG,
            &[
                ("titel", &titel),
                ("ereignis", ereignis),
                ("bericht", if kurz.is_empty() { "keiner" } else { &kurz }),
                ("ki", &ki_text),
                ("stand", if stand.is_empty() { "keiner" } else { &stand }),
                ("anweisungen", &Anweisungen::oeffnen(&ki.orte.anweisungen).als_text()),
            ],
        );
        let anfrage = KiFrage::neu(Self::MODELL, Self::RUNDEN, auftrag, &ki.orte.strecke).map(|anfrage| anfrage.mit_werkzeugen("", Chronist::OHNE_WERKZEUGE));
        let antwort = ki.stellen(anfrage, &schluessel, kassen, false);
        let text = Auswertung::gestrichen(&antwort.text);
        if !text.is_empty() {
            self.tagebuch.eintragen((ki.jetzt)(), "antwort", &text, &projekt.kennung).map_err(|grund| format!("Tagebuch nicht geschrieben: {grund}"))?;
        }
        Ok(Some(antwort.kosten))
    }
}

pub(crate) struct Lauf<K: Ki = Claude, P: Prozess + Clone = Prozesse, A: Anfrage = Https> {
    pub(crate) wurzel: PathBuf,
    pub(crate) programm: PathBuf,
    pub(crate) ki: KiHilfe<K, P>,
    pub(crate) melder: Melder<A>,
    pub(crate) tagebuch: Tagebuch,
    pub(crate) meldung: Meldung,
    pub(crate) zustand: Zustand,
    pub(crate) neustart: Neustart,
    pub(crate) aktiv: Arc<Mutex<Option<String>>>,
}

impl<K: Ki, P: Prozess + Clone, A: Anfrage> Part for Lauf<K, P, A> {
    type Level = Tier<3>;
    const NAME: &'static str = "Lauf";
}

impl<K: Ki, P: Prozess + Clone, A: Anfrage> Domain for Lauf<K, P, A> {}

impl Lauf {
    pub(crate) fn neu(ort: &Ort) -> Self {
        let programm = env::current_exe().unwrap_or_else(|_| Path::new(Ort::PROGRAMM).join("werft"));
        Self::mit(PathBuf::from("/"), programm, KiHilfe::neu(ort), Melder::neu(ort), Tagebuch::fuer(ort))
    }
}

impl<K: Ki, P: Prozess + Clone, A: Anfrage> Lauf<K, P, A> {
    pub(crate) const AKTIV: &'static [&'static str] = &["neu", "baut", "veröffentlicht gerade", "pausiert"];
    pub(crate) const BELEGT: &'static [&'static str] = &["neu", "baut", "veröffentlicht gerade", "pausiert", "prüft", "eingeschätzt"];
    pub(crate) const ARTEN: &'static [&'static str] = &[
        "bauen",
        "abbrechen",
        "ergebnis",
        "regeln",
        "regeln-uebernehmen",
        "regeln-verwerfen",
        "regeln-speichern",
        "regeln-auslagern",
        "moment",
        "auftrag-bauen",
        "auftrag-verwerfen",
        "roadmap",
        "chronik",
        "entfernen",
    ];
    pub(crate) const VON_SELBST: &'static [&'static str] = &["morgen geht es weiter", "Montag geht es weiter"];
    pub(crate) const BAUBAR: &'static [&'static str] = &["neu", "baut", "pausiert"];
    pub(crate) const BEHALTEN: &'static [&'static str] = &["rot_spur", "ki_bericht", "ki_zeit", "ki_offen", "nacharbeit_runde", "auftrag", "erledigt"];
    pub(crate) const ALARM_VERSUCHE: i64 = 10;
    pub(crate) const TAKT: f64 = 6_600.0;
    pub(crate) const ZEIT: Duration = Duration::from_secs(6 * 3_600);
    pub(crate) const BERICHT: usize = 6_000;
    pub(crate) const SPUR: usize = 500;
    pub(crate) const WEGGELASSEN: usize = 600;
    pub(crate) const ERLEDIGT: usize = 10;
    pub(crate) const HEILEN: f64 = 3_600.0;
    pub(crate) const TEXT: usize = 2_000;
    pub(crate) const TEXT_MIN: usize = 10;
    pub(crate) const NAME: usize = 120;
    pub(crate) const ABSCHNITTE: i64 = 50;
    pub(crate) const GRUND: usize = 1_500;
    pub(crate) const FEHLER: usize = 300;
    pub(crate) const RECHT: u32 = 0o644;
    pub(crate) const REGELN_MIN: usize = 20;
    pub(crate) const UNTERBROCHEN: &'static str = "Der Server hat die Werft beendet (Neustart oder Update). Nach dem Start geht es von selbst weiter.";

    pub(crate) fn mit(wurzel: PathBuf, programm: PathBuf, ki: KiHilfe<K, P>, melder: Melder<A>, tagebuch: Tagebuch) -> Self {
        let zustand = Zustand::oeffnen(&wurzel.join(Ort::ZUSTAND.trim_start_matches('/')));
        let meldung = Meldung::neu(tagebuch.clone());
        let neustart = Neustart::neu(&wurzel);
        Self { wurzel, programm, ki, melder, tagebuch, meldung, zustand, neustart, aktiv: Arc::new(Mutex::new(None)) }
    }

    pub(crate) fn mit_aktiv(mut self, aktiv: Arc<Mutex<Option<String>>>) -> Self {
        self.aktiv = aktiv;
        self
    }

    pub(crate) fn aktiv_setzen(&self, kennung: Option<String>) {
        *self.aktiv.lock().unwrap_or_else(PoisonError::into_inner) = kennung;
    }

    pub(crate) fn ort(&self, fest: &str) -> PathBuf {
        self.wurzel.join(fest.trim_start_matches('/'))
    }

    pub(crate) fn zeit(&self) -> f64 {
        (self.ki.jetzt)()
    }

    pub(crate) fn wort(wert: Option<&JsonWert>) -> String {
        Projektliste::wort(wert)
    }

    pub(crate) fn text(wert: &str) -> JsonWert {
        JsonWert::Text(wert.to_owned())
    }

    pub(crate) fn wahr(wert: Option<&JsonWert>) -> bool {
        wert.is_some_and(KiKasse::wahr)
    }

    pub(crate) fn gestutzt(wert: Option<&JsonWert>, grenze: usize) -> String {
        let text = wert.filter(|wert| KiKasse::wahr(wert)).map(|wert| Self::wort(Some(wert))).unwrap_or_default();
        Vorlage::anfang(text.trim_matches(Projektliste::leer), grenze)
    }

    pub(crate) fn fehler(wo: &str, kennung: &str, grund: &str) {
        Self::log(wo, &[("projekt", kennung), ("ergebnis", &format!("gescheitert: {grund}"))]);
    }

    pub(crate) fn eintragen(&self, art: &str, text: &str, kennung: &str) {
        if let Err(fehler) = self.tagebuch.eintragen(self.zeit(), art, text, kennung) {
            Self::fehler("tagebuch", kennung, &fehler.to_string());
        }
    }

    pub(crate) fn liste(&self) -> Projektliste {
        Projektliste::oeffnen(&self.ort(Ort::PROJEKTLISTE))
    }

    pub(crate) fn bekannt(&self, kennung: &str) -> bool {
        self.liste().eintrag(kennung).is_some()
    }

    pub(crate) fn projekt(&self, kennung: &str) -> Projekt {
        Projekt::aus(&self.liste(), kennung, &self.ort(Ort::PROJEKTE), &self.ort(Ort::REGELN), self.programm.clone())
    }

    pub(crate) fn alle(&self) -> Vec<Projekt> {
        let liste = self.liste();
        let (projekte, regeln) = (self.ort(Ort::PROJEKTE), self.ort(Ort::REGELN));
        liste.projekte().iter().map(|(kennung, _)| Projekt::aus(&liste, kennung, &projekte, &regeln, self.programm.clone())).collect()
    }

    pub(crate) fn lage(&self, kennung: &str) -> Kassenlage {
        Kassenlage::unter(&self.wurzel, kennung, self.zeit() as i64)
    }

    pub(crate) fn eintrag(&self, kennung: &str) -> JsonWert {
        JsonWert::Tafel(self.zustand.projekt(kennung))
    }

    pub(crate) fn auftrag(&self, kennung: &str) -> (JsonWert, Option<JsonWert>) {
        let eintrag = self.eintrag(kennung);
        let laufend = eintrag.feld("auftrag").filter(|auftrag| matches!(auftrag, JsonWert::Tafel(paare) if !paare.is_empty())).cloned();
        (eintrag, laufend)
    }

    pub(crate) fn speichern(&mut self, kennung: &str, eintrag: JsonWert) {
        if let Err(fehler) = self.zustand.setzen(kennung, eintrag) {
            Self::fehler("zustand", kennung, &fehler.to_string());
        }
    }

    pub(crate) fn sichern(&mut self, kennung: &str, auftrag: &JsonWert) {
        let mut eintrag = self.eintrag(kennung);
        eintrag.setzen("auftrag", auftrag.clone());
        self.speichern(kennung, eintrag);
    }

    pub(crate) fn stelle(laufend: &JsonWert) -> Option<usize> {
        usize::try_from(Momentaufnahme::ganz(laufend.feld("aktuell"), -1)).ok()
    }

    pub(crate) fn teil(laufend: &JsonWert) -> Option<&JsonWert> {
        let stelle = Self::stelle(laufend)?;
        match laufend.feld("teile") {
            Some(JsonWert::Liste(teile)) => teile.get(stelle).filter(|teil| matches!(teil, JsonWert::Tafel(_))),
            _ => None,
        }
    }

    pub(crate) fn teil_mut(laufend: &mut JsonWert) -> Option<&mut JsonWert> {
        let stelle = Self::stelle(laufend)?;
        match laufend.feld_mut("teile") {
            Some(JsonWert::Liste(teile)) => teile.get_mut(stelle).filter(|teil| matches!(teil, JsonWert::Tafel(_))),
            _ => None,
        }
    }

    pub(crate) fn status(laufend: &JsonWert) -> String {
        Self::wort(laufend.feld("status"))
    }

    pub(crate) fn einwerfen(&self, ordner: &str, felder: Vec<(&str, JsonWert)>) {
        let kasten = self.ort(ordner);
        match Briefkasten::neu(&kasten).einwerfen(&Auswertung::tafel(felder)) {
            Ok(pfad) => Self::log("brief", &[("wo", &pfad.to_string_lossy()), ("ergebnis", "eingeworfen")]),
            Err(fehler) => Self::log("brief", &[("wo", &kasten.to_string_lossy()), ("ergebnis", &format!("nicht eingeworfen: {fehler}"))]),
        }
    }

    pub(crate) fn vorschlagen(&self, felder: Vec<(&str, JsonWert)>) {
        self.einwerfen(Ort::VORSCHLAEGE, felder);
    }

    pub(crate) fn wuensche(&mut self, nur_schnell: bool) -> (Vec<String>, bool) {
        let kasten = self.ort(Ort::WUENSCHE);
        let briefe = Briefkasten::neu(&kasten).briefe().unwrap_or_else(|fehler| {
            Self::log("briefkasten", &[("wo", &kasten.to_string_lossy()), ("ergebnis", &format!("nicht lesbar: {fehler}"))]);
            Vec::new()
        });
        let (mut erzwingen, mut pruefen, mut zahl) = (Vec::new(), false, 0_usize);
        for brief in &briefe {
            let inhalt = brief.inhalt.as_ref().ok().filter(|paare| !paare.is_empty()).map(|paare| JsonWert::Tafel(paare.clone()));
            let art = inhalt.as_ref().and_then(|inhalt| match inhalt.feld("art") {
                Some(JsonWert::Text(art)) => Some(art.clone()),
                _ => None,
            });
            let bekannt = art.as_deref().is_some_and(|art| Self::ARTEN.contains(&art));
            if nur_schnell && inhalt.is_some() && !bekannt {
                continue;
            }
            match fs::remove_file(&brief.pfad) {
                Err(fehler) if fehler.kind() != io::ErrorKind::NotFound => {
                    Self::log("wunsch", &[("wo", &brief.pfad.to_string_lossy()), ("ergebnis", &format!("nicht entfernt, nicht bearbeitet: {fehler}"))]);
                    continue;
                }
                _ => {}
            }
            zahl += 1;
            let Some(inhalt) = inhalt else {
                Self::log("wunsch", &[("wo", &brief.pfad.to_string_lossy()), ("ergebnis", "Brief leer oder kaputt, es ändert sich nichts")]);
                pruefen = true;
                continue;
            };
            if let Some(art) = art.as_deref().filter(|_| bekannt) {
                self.bearbeiten(art, &inhalt);
                continue;
            }
            pruefen = true;
            if let (Some("reparieren"), Some(JsonWert::Text(projekt))) = (art.as_deref(), inhalt.feld("projekt")) {
                erzwingen.push(projekt.clone());
            }
            let wunsch = inhalt.feld("art").map_or_else(|| "None".to_owned(), |art| Self::wort(Some(art)));
            self.eintragen("lauf", &format!("Prüfung startet auf deinen Wunsch ({wunsch})"), &Self::wort(inhalt.feld("projekt")));
        }
        (erzwingen, pruefen || zahl == 0)
    }

    pub(crate) fn bearbeiten(&mut self, art: &str, brief: &JsonWert) {
        let beginn = Instant::now();
        match art {
            "bauen" => self.annehmen(brief),
            "abbrechen" => self.abbrechen(brief),
            "ergebnis" => self.melden(brief),
            "regeln" => self.regeln(brief),
            "regeln-uebernehmen" => self.regeln_uebernehmen(brief),
            "regeln-verwerfen" => self.regeln_verwerfen(brief),
            "regeln-speichern" => self.regeln_speichern(brief),
            "regeln-auslagern" => self.regeln_auslagern(brief),
            "moment" => self.moment(brief),
            "auftrag-bauen" => self.auftrag_freigeben(brief),
            "auftrag-verwerfen" => self.auftrag_verwerfen(brief),
            "roadmap" => self.roadmap(brief),
            "chronik" => self.chronik_einrichten(brief),
            "entfernen" => self.entfernen(brief),
            _ => {}
        }
        Self::log("wunsch", &[("art", art), ("projekt", &Self::wort(brief.feld("projekt"))), ("dauer", &format!("{:.1} s", beginn.elapsed().as_secs_f64())), ("ergebnis", "bearbeitet")]);
    }

    pub(crate) fn entfernen(&mut self, brief: &JsonWert) {
        let kennung = Self::wort(brief.feld("projekt"));
        let raeumer = Raeumer { kennung: kennung.clone(), bekannt: self.bekannt(&kennung) };
        let fehlt = raeumer.broken();
        if !fehlt.is_empty() {
            Self::log("entfernen", &[("projekt", &kennung), ("ergebnis", &format!("abgelehnt: {}", fehlt.join(", ")))]);
            return;
        }
        let orte = &self.ki.orte;
        let geraeumt = (|| -> io::Result<usize> {
            Ok(raeumer.ordner(&self.ort(Ort::PROJEKTE))? + raeumer.laeufe(&orte.kopien)? + raeumer.laeufe(&orte.berichte)? + raeumer.dateien(&self.ort(Ort::REGELN), &["json", "md", "tmp"])?)
        })();
        let zahl = match geraeumt {
            Ok(zahl) => zahl,
            Err(fehler) => return Self::fehler("entfernen", &kennung, &fehler.to_string()),
        };
        if let Err(fehler) = self.zustand.streichen(&kennung) {
            return Self::fehler("entfernen", &kennung, &fehler.to_string());
        }
        if let Err(fehler) = self.lage(&kennung).kasse.streichen() {
            return Self::fehler("entfernen", &kennung, &fehler.to_string());
        }
        self.eintragen("projekt", &format!("vom Tower entfernt: Prüfordner, KI-Kopien, Berichte, Regeln ({zahl} Teile)"), &kennung);
        self.melder.senden("Tower: Projekt entfernt", &format!("{kennung} ist vom Tower geräumt ({zahl} Teile)"), "default", "wastebasket");
    }

    pub(crate) fn stillstand(&self, projekt: &Projekt, vorher: &str, grund: &str) {
        if grund == vorher || Self::VON_SELBST.iter().any(|teil| grund.contains(teil)) {
            return;
        }
        self.melder.senden(&format!("Werft steht: {}", projekt.titel()), &format!("{grund} Die Werft macht von selbst weiter, sobald das behoben ist."), "high", "rotating_light");
    }

    pub(crate) fn unterbrochen(&mut self) {
        let Some(aktiv) = self.aktiv.lock().unwrap_or_else(PoisonError::into_inner).clone() else { return };
        let (_, laufend) = self.auftrag(&aktiv);
        let Some(mut laufend) = laufend.filter(|laufend| Self::status(laufend) == "baut") else { return };
        if let Some(teil) = Self::teil_mut(&mut laufend).filter(|teil| Self::wort(teil.feld("status")) == "in Arbeit") {
            teil.setzen("status", Self::text("wartet"));
        }
        laufend.setzen("status", Self::text("pausiert"));
        laufend.setzen("grund", Self::text(Self::UNTERBROCHEN));
        self.sichern(&aktiv, &laufend);
        self.eintragen("auftrag", &format!("pausiert: {}", Self::UNTERBROCHEN), &aktiv);
    }

    pub(crate) fn heilen(&mut self) {
        let kasten = self.ort(Ort::VORSCHLAEGE);
        let briefe = match Briefkasten::neu(&kasten).briefe() {
            Ok(briefe) => briefe,
            Err(fehler) => return Self::log("heilen", &[("wo", &kasten.to_string_lossy()), ("ergebnis", &format!("Vorschläge nicht lesbar, nichts geheilt: {fehler}"))]),
        };
        let offen: Vec<String> = briefe
            .iter()
            .map(|brief| brief.inhalt.as_ref().ok().and_then(|paare| paare.iter().find(|(name, _)| name == "projekt")).map_or_else(|| "None".to_owned(), |(_, wert)| Self::wort(Some(wert))))
            .collect();
        let stand = Stand::oeffnen(&self.ki.orte.stand);
        for projekt in self.alle() {
            let kennung = projekt.kennung.clone();
            let (_, laufend) = self.auftrag(&kennung);
            let Some(mut laufend) = laufend.filter(|laufend| Self::status(laufend) == "veröffentlicht gerade") else { continue };
            if offen.contains(&kennung) {
                continue;
            }
            let Some(teil) = Self::teil(&laufend).cloned() else {
                Self::log("heilen", &[("projekt", &kennung), ("ergebnis", "Auftrag ohne gültigen Teil, nichts geheilt")]);
                continue;
            };
            let zahl = |wert: Option<&JsonWert>| wert.filter(|wert| KiKasse::wahr(wert)).and_then(Projektliste::zahl).unwrap_or(0.0);
            let mut gesendet = zahl(teil.feld("gesendet"));
            if gesendet == 0.0 {
                gesendet = zahl(laufend.feld("zeit"));
            }
            let eintrag = stand.projekt(&kennung);
            let eigen = Entscheidung::gleich(eintrag.feld("auftrag"), laufend.feld("id"));
            if self.zeit() - gesendet < Self::HEILEN || (eigen && Stand::status(&eintrag).is_some_and(|status| Stand::OFFEN.contains(&status))) {
                continue;
            }
            if eigen && zahl(eintrag.feld("zeit")) > gesendet {
                self.eintragen("auftrag", "Rückmeldung der Freigabe fehlte, aus ihrem Stand nachgeholt", &kennung);
                let brief = Auswertung::tafel(vec![
                    ("projekt", Self::text(&kennung)),
                    ("auftrag", laufend.feld("id").cloned().unwrap_or(JsonWert::Nichts)),
                    ("ok", JsonWert::Wahrheit(Stand::status(&eintrag) == Some("veröffentlicht"))),
                    ("version", Self::text(&Self::wort(eintrag.feld("version")))),
                    ("grund", Self::text(&Self::wort(eintrag.feld("meldung")))),
                ]);
                self.melden(&brief);
            } else if teil.feld("bericht").is_some_and(KiKasse::wahr) {
                if let Some(teil) = Self::teil_mut(&mut laufend) {
                    teil.setzen("gesendet", JsonWert::Komma(self.zeit()));
                }
                self.sichern(&kennung, &laufend);
                self.vorschlagen(vec![
                    ("art", Self::text("neu")),
                    ("projekt", Self::text(&kennung)),
                    ("bericht", teil.feld("bericht").cloned().unwrap_or(JsonWert::Nichts)),
                    ("titel", teil.feld("titel").cloned().unwrap_or_else(|| Self::text(""))),
                    ("auftrag", laufend.feld("id").cloned().unwrap_or(JsonWert::Nichts)),
                ]);
                self.eintragen("auftrag", "Veröffentlichen hing, Vorschlag neu an die Freigabe geschickt", &kennung);
            } else {
                if let Some(teil) = Self::teil_mut(&mut laufend) {
                    teil.setzen("status", Self::text("wartet"));
                }
                laufend.setzen("status", Self::text("baut"));
                self.sichern(&kennung, &laufend);
                self.eintragen("auftrag", "Veröffentlichen hing ohne Bericht, der Teil wird neu gebaut", &kennung);
            }
        }
    }

    pub(crate) fn regeldatei(&self, kennung: &str) -> io::Result<PathBuf> {
        let ordner = self.ort(Ort::REGELN);
        fs::create_dir_all(&ordner)?;
        Ok(ordner.join(format!("{kennung}.json")))
    }

    pub(crate) fn regeln_merken(&self, kennung: &str, mut daten: JsonWert) -> io::Result<()> {
        daten.setzen("zeit", JsonWert::Komma(self.zeit()));
        JsonSchreiber::DATEI.ablegen_mit(&self.regeldatei(kennung)?, &daten, Some(Self::RECHT))
    }

    pub(crate) fn regelstand(ergebnis: Result<Kiergebnis, String>) -> JsonWert {
        let gescheitert = |grund: &str| vec![("status", Auswertung::wort("gescheitert")), ("grund", Auswertung::wort(grund))];
        Auswertung::tafel(match ergebnis {
            Ok(Kiergebnis::Vorschlag { aenderungen, text, kosten }) => {
                vec![("status", Auswertung::wort("vorschlag")), ("aenderungen", Momentaufnahme::textliste(aenderungen)), ("text", JsonWert::Text(text)), ("kosten", JsonWert::Komma(kosten))]
            }
            Ok(Kiergebnis::Gescheitert { grund, kosten }) => vec![("status", Auswertung::wort("gescheitert")), ("grund", JsonWert::Text(grund)), ("kosten", JsonWert::Komma(kosten))],
            Ok(Kiergebnis::Wartet { grund }) => vec![("status", Auswertung::wort("wartet")), ("grund", JsonWert::Text(grund))],
            Ok(Kiergebnis::OhneSchluessel) => gescheitert("kein API-Schlüssel"),
            Ok(_) => gescheitert("unerwartetes Ergebnis"),
            Err(grund) => gescheitert(&Vorlage::anfang(&grund, Self::FEHLER)),
        })
    }

    pub(crate) fn regeln(&mut self, brief: &JsonWert) {
        let kennung = Self::wort(brief.feld("projekt"));
        let hinweis = Vorlage::anfang(Self::wort(brief.feld("hinweis")).trim_matches(Projektliste::leer), Self::TEXT);
        if !self.bekannt(&kennung) {
            return;
        }
        let projekt = self.projekt(&kennung);
        let merken = |lauf: &Self, daten: JsonWert| {
            if let Err(fehler) = lauf.regeln_merken(&kennung, daten) {
                Self::fehler("regeln", &kennung, &fehler.to_string());
            }
        };
        merken(self, Auswertung::tafel(vec![("status", Auswertung::wort("läuft")), ("hinweis", Self::text(&hinweis))]));
        self.eintragen("regeln", "Die KI sortiert die CLAUDE.md ins Tower-System", &kennung);
        let mut lage = self.lage(&kennung);
        let mut ergebnis = Self::regelstand(self.ki.regeln(&projekt, &hinweis, &mut lage));
        ergebnis.setzen("hinweis", Self::text(&hinweis));
        merken(self, ergebnis.clone());
        let text = if Self::wort(ergebnis.feld("status")) == "vorschlag" {
            "Vorschlag für eine bessere CLAUDE.md liegt bereit".to_owned()
        } else {
            format!("CLAUDE.md nicht überarbeitet: {}", Self::wort(ergebnis.feld("grund")))
        };
        self.eintragen("regeln", &text, &kennung);
        self.melder.senden(&format!("Tower: Regeln {}", projekt.titel()), &text, "default", "memo");
    }

    pub(crate) fn regeln_schreiben(&self, kennung: &str, text: &str, meldung: &str) {
        let text = text.trim_matches(Projektliste::leer);
        if !(Self::REGELN_MIN..=KiHilfe::<K, P>::GROESSE).contains(&text.chars().count()) {
            self.eintragen("regeln", "CLAUDE.md nicht gespeichert: Text zu kurz oder zu lang", kennung);
            return;
        }
        let ergebnis = (|| -> io::Result<()> {
            let projekt = self.projekt(kennung);
            self.regeldatei(kennung)?;
            let alt = projekt.regeln_lesen();
            if !alt.is_empty() {
                let sicherung = self.ort(Ort::REGELN).join(format!("{kennung}-{}.md", Uhr::stempel(self.zeit() as i64)));
                fs::write(&sicherung, alt.as_bytes())?;
                fs::set_permissions(&sicherung, fs::Permissions::from_mode(Self::RECHT))?;
            }
            let regelwerk = projekt.regelwerk();
            let zwischen = regelwerk.with_extension("tmp");
            fs::write(&zwischen, format!("{text}\n"))?;
            fs::set_permissions(&zwischen, fs::Permissions::from_mode(Self::RECHT))?;
            fs::rename(&zwischen, &regelwerk)?;
            projekt.regeln_einspielen()
        })();
        match ergebnis {
            Ok(()) => self.eintragen("regeln", meldung, kennung),
            Err(fehler) => Self::fehler("regeln_schreiben", kennung, &fehler.to_string()),
        }
    }

    pub(crate) fn regeln_uebernehmen(&mut self, brief: &JsonWert) {
        let kennung = Self::wort(brief.feld("projekt"));
        if !self.bekannt(&kennung) {
            return;
        }
        let Ok(datei) = self.regeldatei(&kennung) else { return };
        let Some(vorschlag) = fs::read(&datei).ok().and_then(|roh| JsonLeser::lesen(&roh).ok()) else { return };
        if Self::wort(vorschlag.feld("status")) != "vorschlag" || !Self::wahr(vorschlag.feld("text")) {
            return;
        }
        let eigen = brief.feld("text").filter(|text| KiKasse::wahr(text)).map(|text| Self::wort(Some(text))).unwrap_or_default();
        if eigen.is_empty() {
            self.regeln_schreiben(&kennung, &Self::wort(vorschlag.feld("text")), "neue CLAUDE.md übernommen, die alte liegt als Sicherung bereit");
        } else {
            self.regeln_schreiben(&kennung, &eigen, "angepasster Vorschlag übernommen, die alte CLAUDE.md liegt als Sicherung bereit");
        }
        match fs::remove_file(&datei) {
            Err(fehler) if fehler.kind() != io::ErrorKind::NotFound => Self::fehler("regeln_uebernehmen", &kennung, &fehler.to_string()),
            _ => {}
        }
    }

    pub(crate) fn regeln_speichern(&mut self, brief: &JsonWert) {
        let kennung = Self::wort(brief.feld("projekt"));
        if self.bekannt(&kennung) {
            let text = brief.feld("text").filter(|text| KiKasse::wahr(text)).map(|text| Self::wort(Some(text))).unwrap_or_default();
            self.regeln_schreiben(&kennung, &text, "CLAUDE.md von dir bearbeitet, die alte liegt als Sicherung bereit");
        }
    }

    pub(crate) fn regeln_verwerfen(&mut self, brief: &JsonWert) {
        let kennung = Self::wort(brief.feld("projekt"));
        if !self.bekannt(&kennung) {
            return;
        }
        match self.regeldatei(&kennung).and_then(fs::remove_file) {
            Err(fehler) if fehler.kind() != io::ErrorKind::NotFound => return Self::fehler("regeln_verwerfen", &kennung, &fehler.to_string()),
            _ => {}
        }
        self.eintragen("regeln", "Vorschlag für die CLAUDE.md verworfen", &kennung);
    }

    pub(crate) fn aufzaehlung(zeile: &str) -> Option<usize> {
        let rest = zeile.trim_start_matches(Projektliste::leer);
        let nach = rest.strip_prefix(['-', '*', '•']).or_else(|| {
            let ohne = rest.trim_start_matches(|zeichen: char| zeichen.is_ascii_digit());
            if ohne.len() < rest.len() { ohne.strip_prefix('.') } else { None }
        })?;
        let ende = nach.trim_start_matches(Projektliste::leer);
        (ende.len() < nach.len()).then(|| zeile.len() - ende.len())
    }

    pub(crate) fn regeln_anpassen(&mut self, kennung: &str, konflikte: &[JsonWert]) {
        let alt = self.projekt(kennung).regeln_lesen();
        let mut zeilen: Vec<String> = Tagebuch::zeilen(&alt).into_iter().map(str::to_owned).collect();
        let mut geaendert = 0;
        for konflikt in konflikte.iter().filter(|konflikt| matches!(konflikt, JsonWert::Tafel(_))) {
            let ziel = Einschaetzung::gleich(&Auswertung::python_text(konflikt.feld("regel")));
            let Some(nummer) = zeilen.iter().position(|zeile| !ziel.is_empty() && Einschaetzung::gleich(zeile).contains(&ziel)) else { continue };
            match konflikt.feld("neu").filter(|neu| KiKasse::wahr(neu)) {
                Some(neu) => {
                    let mut neu = Self::wort(Some(neu)).trim().to_owned();
                    if let Some((_, waechter)) = zeilen[nummer].split_once(" Wächter: ").filter(|_| !neu.contains("Wächter:")) {
                        neu = format!("{neu} Wächter: {}", waechter.trim());
                    }
                    let anfang = Self::aufzaehlung(&zeilen[nummer]).map_or("- ", |ende| &zeilen[nummer][..ende]);
                    zeilen[nummer] = format!("{anfang}{neu}");
                }
                None => {
                    zeilen.remove(nummer);
                }
            }
            geaendert += 1;
        }
        if geaendert > 0 {
            self.regeln_schreiben(kennung, &zeilen.join("\n"), &format!("{geaendert} {} für den Auftrag angepasst", if geaendert == 1 { "Regel" } else { "Regeln" }));
        }
    }

    pub(crate) fn momentaufnahme(&mut self, projekt: &Projekt, voll: bool) {
        let mut lage = self.lage(&projekt.kennung);
        let aufnahme = Momentaufnahme { ordner: self.ki.orte.moment.clone() };
        if let Err(grund) = aufnahme.aufnehmen(&self.ki, &self.tagebuch, projekt, voll, &mut lage) {
            Self::fehler("momentaufnahme", &projekt.kennung, &grund);
        }
        self.roadmap_pflegen(projekt, false);
    }

    pub(crate) fn roadmap_pflegen(&mut self, projekt: &Projekt, erzwingen: bool) {
        let mut lage = self.lage(&projekt.kennung);
        let roadmap = Roadmap { ordner: self.ki.orte.roadmap.clone() };
        if let Err(grund) = roadmap.pflegen(&self.ki, &self.tagebuch, &self.zustand, projekt, erzwingen, &mut lage) {
            Self::fehler("roadmap", &projekt.kennung, &grund);
        }
    }

    pub(crate) fn roadmap(&mut self, brief: &JsonWert) {
        let kennung = Self::wort(brief.feld("projekt"));
        if self.bekannt(&kennung) {
            let projekt = self.projekt(&kennung);
            self.roadmap_pflegen(&projekt, true);
        }
    }

    pub(crate) fn bericht_ablegen(&self, kennung: &str, art: &str, aenderung: &str, text: &str) -> io::Result<String> {
        let name = format!("{kennung}-{}-{art}", Uhr::stempel(self.zeit() as i64));
        let ordner = self.ki.orte.berichte.join(&name);
        fs::create_dir_all(&ordner)?;
        for (datei, inhalt) in [("reparatur.patch", format!("{aenderung}\n")), ("bericht.md", text.to_owned())] {
            let ziel = ordner.join(datei);
            fs::write(&ziel, inhalt)?;
            fs::set_permissions(&ziel, fs::Permissions::from_mode(Self::RECHT))?;
        }
        Ok(name)
    }

    pub(crate) fn sperrliste_text(ordner: &Path) -> io::Result<String> {
        match fs::read(ordner.join(".gitignore")) {
            Ok(roh) => Ok(String::from_utf8_lossy(&roh).into_owned()),
            Err(fehler) if fehler.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            Err(fehler) => Err(fehler),
        }
    }

    pub(crate) fn sperrliste(ordner: &Path, aendern: impl FnOnce(&str) -> Option<String>) -> io::Result<bool> {
        let Some(neu) = aendern(&Self::sperrliste_text(ordner)?) else { return Ok(false) };
        fs::write(ordner.join(".gitignore"), neu)?;
        Ok(true)
    }

    pub(crate) fn chronik_vorbereiten(&self, projekt: &Projekt) -> Result<Option<String>, String> {
        let git = self.ki.git(&projekt.ordner);
        let fehler = |grund: io::Error| grund.to_string();
        let git_fehler = |grund: Fehlschlag| grund.to_string();
        projekt.holen_mit(&git).map_err(git_fehler)?;
        if !git.aufruf(&["ls-files", "CHANGELOG.md"], None).map_err(git_fehler)?.is_empty() {
            self.eintragen("chronik", "der CHANGELOG liegt schon auf GitHub", &projekt.kennung);
            return Ok(None);
        }
        if projekt.ordner.join(".gitignore").is_file() {
            let geaendert = Self::sperrliste(&projekt.ordner, |inhalt| {
                let zeilen = Tagebuch::zeilen(inhalt);
                let rest: Vec<&str> = zeilen.iter().copied().filter(|zeile| !matches!(zeile.trim(), "CHANGELOG.md" | "/CHANGELOG.md")).collect();
                (rest.len() != zeilen.len()).then(|| format!("{}\n", rest.join("\n")))
            })
            .map_err(fehler)?;
            if geaendert {
                git.aufruf(&["add", ".gitignore"], None).map_err(git_fehler)?;
            }
        }
        let mut lage = self.lage(&projekt.kennung);
        let text = Chronist::anfang(&self.ki, projekt, &mut lage)?;
        if text.is_empty() {
            self.eintragen("chronik", "CHANGELOG nicht angelegt: die KI hat keinen geliefert", &projekt.kennung);
            git.aufruf(&["reset", "--quiet", "--hard", "HEAD"], None).map_err(git_fehler)?;
            return Ok(None);
        }
        let datei = projekt.ordner.join("CHANGELOG.md");
        fs::write(&datei, text).map_err(fehler)?;
        git.aufruf(&["add", "CHANGELOG.md"], None).map_err(git_fehler)?;
        let aenderung = git.aufruf(&["diff", "--cached", "--binary"], None).map_err(git_fehler)?;
        git.aufruf(&["reset", "--quiet", "--hard", "HEAD"], None).map_err(git_fehler)?;
        match fs::remove_file(&datei) {
            Err(grund) if grund.kind() != io::ErrorKind::NotFound => return Err(grund.to_string()),
            _ => {}
        }
        projekt.regeln_einspielen().map_err(fehler)?;
        Ok(Some(aenderung))
    }

    pub(crate) fn chronik_einrichten(&mut self, brief: &JsonWert) {
        let kennung = Self::wort(brief.feld("projekt"));
        let projekt = self.projekt(&kennung);
        if !projekt.bekannt || projekt.repo().is_none() {
            return;
        }
        let aenderung = match self.chronik_vorbereiten(&projekt) {
            Ok(Some(aenderung)) => aenderung,
            Ok(None) => return,
            Err(grund) => return self.eintragen("chronik", &format!("CHANGELOG nicht angelegt: {}", Vorlage::anfang(&grund, Self::FEHLER)), &kennung),
        };
        let text = "# CHANGELOG.md auf GitHub\n\nDer Tower legt den CHANGELOG aus der Git-Geschichte an. Ab jetzt bekommt jede Version dort ihren Eintrag.\n";
        let name = match self.bericht_ablegen(&kennung, "chronik", &aenderung, text) {
            Ok(name) => name,
            Err(fehler) => return Self::fehler("chronik", &kennung, &fehler.to_string()),
        };
        self.vorschlagen(vec![("art", Self::text("neu")), ("projekt", Self::text(&kennung)), ("bericht", Self::text(&name)), ("titel", Self::text("CHANGELOG.md mit allen bisherigen Versionen"))]);
        self.eintragen("chronik", "CHANGELOG wird auf GitHub angelegt", &kennung);
    }

    pub(crate) fn auslagern_vorbereiten(&self, projekt: &Projekt) -> Result<Option<(String, Vec<String>)>, String> {
        let git = self.ki.git(&projekt.ordner);
        let fehler = |grund: io::Error| grund.to_string();
        let git_fehler = |grund: Fehlschlag| grund.to_string();
        self.regeldatei(&projekt.kennung).map_err(fehler)?;
        projekt.holen_mit(&git).map_err(git_fehler)?;
        let regelwerk = projekt.regelwerk();
        let eigene = projekt.ordner.join(Projekt::REGELDATEI);
        if !regelwerk.is_file() && eigene.is_file() {
            fs::copy(&eigene, &regelwerk).map_err(fehler)?;
            fs::set_permissions(&regelwerk, fs::Permissions::from_mode(Self::RECHT)).map_err(fehler)?;
        }
        let alle = git.aufruf(&["ls-files"], None).map_err(git_fehler)?;
        let dateien: Vec<String> =
            Tagebuch::zeilen(&alle).into_iter().filter(|pfad| Path::new(pfad).file_name().is_some_and(|name| name.to_string_lossy().to_lowercase() == "claude.md")).map(str::to_owned).collect();
        let inhalt = Self::sperrliste_text(&projekt.ordner).map_err(fehler)?;
        let eingetragen = Tagebuch::zeilen(&inhalt).iter().any(|zeile| matches!(zeile.trim(), "CLAUDE.md" | "/CLAUDE.md" | "**/CLAUDE.md"));
        if dateien.is_empty() && eingetragen {
            self.eintragen("regeln", "die CLAUDE.md liegt schon nur auf dem Tower", &projekt.kennung);
            return Ok(None);
        }
        if !eingetragen {
            Self::sperrliste(&projekt.ordner, |inhalt| Some(format!("{inhalt}{}CLAUDE.md\n", if !inhalt.is_empty() && !inhalt.ends_with('\n') { "\n" } else { "" }))).map_err(fehler)?;
            git.aufruf(&["add", ".gitignore"], None).map_err(git_fehler)?;
        }
        if !dateien.is_empty() {
            let mut argumente = vec!["rm", "--cached", "--quiet", "--"];
            argumente.extend(dateien.iter().map(String::as_str));
            git.aufruf(&argumente, None).map_err(git_fehler)?;
        }
        let aenderung = git.aufruf(&["diff", "--cached", "--binary"], None).map_err(git_fehler)?;
        git.aufruf(&["reset", "--quiet", "--hard", "HEAD"], None).map_err(git_fehler)?;
        projekt.regeln_einspielen().map_err(fehler)?;
        Ok(Some((aenderung, dateien)))
    }

    pub(crate) fn regeln_auslagern(&mut self, brief: &JsonWert) {
        let kennung = Self::wort(brief.feld("projekt"));
        let projekt = self.projekt(&kennung);
        if !projekt.bekannt || projekt.repo().is_none() {
            return;
        }
        let (aenderung, dateien) = match self.auslagern_vorbereiten(&projekt) {
            Ok(Some(ergebnis)) => ergebnis,
            Ok(None) => return,
            Err(grund) => return self.eintragen("regeln", &format!("CLAUDE.md nicht ausgelagert: {}", Vorlage::anfang(&grund, Self::FEHLER)), &kennung),
        };
        let entfernt = if dateien.is_empty() { "nichts".to_owned() } else { dateien.join(", ") };
        let text = format!(
            "# CLAUDE.md nur noch auf dem Tower\n\nDie CLAUDE.md steht jetzt in der .gitignore und ist nicht mehr im Repository und nicht mehr in den Paketen. Der Tower bewahrt sie auf und legt sie nach jedem Holen wieder ins Projekt.\n\nEntfernt: {entfernt}\n"
        );
        let name = match self.bericht_ablegen(&kennung, "regeln", &aenderung, &text) {
            Ok(name) => name,
            Err(fehler) => return Self::fehler("regeln_auslagern", &kennung, &fehler.to_string()),
        };
        self.vorschlagen(vec![("art", Self::text("neu")), ("projekt", Self::text(&kennung)), ("bericht", Self::text(&name)), ("titel", Self::text("CLAUDE.md nur noch auf dem Tower"))]);
        self.eintragen("regeln", "CLAUDE.md wird aus GitHub genommen, sie liegt künftig nur auf dem Tower", &kennung);
    }

    pub(crate) fn moment(&mut self, brief: &JsonWert) {
        let kennung = Self::wort(brief.feld("projekt"));
        if !self.bekannt(&kennung) {
            return;
        }
        let projekt = self.projekt(&kennung);
        let aufnahme = Momentaufnahme { ordner: self.ki.orte.moment.clone() };
        let vormerken = |phase: &str| {
            if let Err(fehler) = aufnahme.vormerken(&kennung, phase, "voll", self.zeit()) {
                Self::fehler("moment", &kennung, &fehler.to_string());
            }
        };
        vormerken("holen");
        if let Err(fehler) = projekt.holen_mit(&self.ki.git(&projekt.ordner)) {
            let grund = Vorlage::anfang(&fehler.to_string(), 200);
            if !projekt.ordner.is_dir() {
                let alt = Momentaufnahme::lesen(&aufnahme.ordner, &kennung);
                let neu = Momentaufnahme::mit(&alt, vec![("status", Auswertung::wort("gescheitert")), ("grund", JsonWert::Text(format!("GitHub ließ sich nicht holen: {grund}")))]);
                if let Err(fehler) = aufnahme.merken(&kennung, &neu) {
                    Self::fehler("moment", &kennung, &fehler.to_string());
                }
                return;
            }
            self.eintragen("moment", &format!("neuer Stand ließ sich nicht holen: {grund}"), &kennung);
        }
        vormerken("zählen");
        self.momentaufnahme(&projekt, true);
    }

    pub(crate) fn ziel(roh: Option<&JsonWert>) -> JsonWert {
        let Some(roh @ JsonWert::Tafel(_)) = roh else { return JsonWert::Nichts };
        let ganz = |name: &str| match roh.feld(name) {
            Some(JsonWert::Ganz(ziffern)) => ziffern.parse::<i64>().ok(),
            _ => None,
        };
        let (Some(abschnitt), Some(von)) = (ganz("abschnitt"), ganz("von")) else { return JsonWert::Nichts };
        let name = Self::gestutzt(roh.feld("name"), Self::NAME);
        if name.is_empty() || !(1..=von).contains(&abschnitt) || von > Self::ABSCHNITTE {
            return JsonWert::Nichts;
        }
        Auswertung::tafel(vec![
            ("name", JsonWert::Text(name)),
            ("abschnitt", Momentaufnahme::zahl(abschnitt)),
            ("von", Momentaufnahme::zahl(von)),
            ("titel", JsonWert::Text(Self::gestutzt(roh.feld("titel"), Self::NAME))),
        ])
    }

    pub(crate) fn annehmen(&mut self, brief: &JsonWert) {
        let kennung = Self::wort(brief.feld("projekt"));
        let text = Vorlage::anfang(Self::wort(brief.feld("text")).trim_matches(Projektliste::leer), Self::TEXT);
        if !self.bekannt(&kennung) || text.chars().count() < Self::TEXT_MIN {
            return;
        }
        let ziel = Self::ziel(brief.feld("ziel"));
        let sofort = Self::wahr(brief.feld("sofort"));
        let jetzt = self.zeit();
        let (_, laufend) = self.auftrag(&kennung);
        if laufend.is_some_and(|laufend| Self::BELEGT.contains(&Self::status(&laufend).as_str())) {
            let neu = Auswertung::tafel(vec![("projekt", Self::text(&kennung)), ("text", Self::text(&text)), ("sofort", JsonWert::Wahrheit(sofort)), ("zeit", JsonWert::Komma(jetzt)), ("ziel", ziel)]);
            match Warteschlange::oeffnen(&self.ort(Ort::WARTESCHLANGE)).anhaengen(&kennung, neu) {
                Ok(0) => self.eintragen("auftrag", &format!("neuer Auftrag abgelehnt, die Warteschlange ist voll ({})", Warteschlange::GRENZE), &kennung),
                Ok(platz) => self.eintragen("auftrag", &format!("in die Warteschlange gestellt (Platz {platz}): {}", Vorlage::anfang(&text, 120)), &kennung),
                Err(fehler) => Self::fehler("warteschlange", &kennung, &fehler.to_string()),
            }
            return;
        }
        let id: String = Secret::digest(&format!("{}{text}", JsonSchreiber::ZEILE.text(&JsonWert::Komma(jetzt)))).chars().take(10).collect();
        let mut auftrag = Auswertung::tafel(vec![
            ("id", JsonWert::Text(id)),
            ("text", Self::text(&text)),
            ("zeit", JsonWert::Komma(jetzt)),
            ("status", Self::text("prüft")),
            ("teile", JsonWert::Liste(Vec::new())),
            ("weggelassen", JsonWert::Liste(Vec::new())),
            ("grund", Self::text("")),
            ("ziel", ziel),
        ]);
        self.sichern(&kennung, &auftrag);
        self.eintragen("auftrag", &format!("wird eingeschätzt: {}", Vorlage::anfang(&text, 160)), &kennung);
        let projekt = self.projekt(&kennung);
        let mut lage = self.lage(&kennung);
        let ergebnis = Einschaetzung.pruefen(&self.ki, &projekt, &text, &mut lage);
        auftrag.setzen("status", Self::text("eingeschätzt"));
        auftrag.setzen("einschaetzung", ergebnis.clone());
        self.sichern(&kennung, &auftrag);
        let empfehlung = ergebnis.feld("empfehlung").map_or_else(|| "–".to_owned(), |wert| Self::wort(Some(wert)));
        let konflikt = if Self::wahr(ergebnis.feld("konflikte")) { ", Regelkonflikt" } else { "" };
        self.eintragen("auftrag", &format!("eingeschätzt: Empfehlung {empfehlung}{konflikt}"), &kennung);
        if sofort && Self::wort(ergebnis.feld("status")) != "gescheitert" {
            self.auftrag_freigeben(&Auswertung::tafel(vec![("projekt", Self::text(&kennung))]));
        }
    }

    pub(crate) fn auftrag_freigeben(&mut self, brief: &JsonWert) {
        let kennung = Self::wort(brief.feld("projekt"));
        if !self.bekannt(&kennung) {
            return;
        }
        let (_, laufend) = self.auftrag(&kennung);
        let Some(mut auftrag) = laufend.filter(|auftrag| Self::status(auftrag) == "eingeschätzt") else { return };
        let konflikte = match auftrag.feld("einschaetzung").and_then(|einschaetzung| einschaetzung.feld("konflikte")) {
            Some(JsonWert::Liste(konflikte)) => konflikte.clone(),
            _ => Vec::new(),
        };
        if !konflikte.is_empty() && Self::wahr(brief.feld("regeln")) {
            self.regeln_anpassen(&kennung, &konflikte);
        }
        auftrag.setzen("status", Self::text("neu"));
        auftrag.setzen("grund", Self::text(""));
        self.sichern(&kennung, &auftrag);
        self.eintragen("auftrag", "freigegeben, wird beim nächsten grünen Lauf geplant und gebaut", &kennung);
    }

    pub(crate) fn erledigen(&mut self, kennung: &str, mut auftrag: JsonWert, status: &str, grund: &str) -> JsonWert {
        let mut eintrag = self.eintrag(kennung);
        auftrag.setzen("status", Self::text(status));
        auftrag.setzen("grund", Self::text(grund));
        auftrag.setzen("ende", JsonWert::Komma(self.zeit()));
        let mut erledigt = vec![auftrag.clone()];
        if let Some(JsonWert::Liste(alt)) = eintrag.feld("erledigt") {
            erledigt.extend(alt.iter().cloned());
        }
        erledigt.truncate(Self::ERLEDIGT);
        eintrag.setzen("erledigt", JsonWert::Liste(erledigt));
        if let JsonWert::Tafel(paare) = &mut eintrag {
            paare.retain(|(name, _)| name != "auftrag");
        }
        self.speichern(kennung, eintrag);
        auftrag
    }

    pub(crate) fn auftrag_verwerfen(&mut self, brief: &JsonWert) {
        let kennung = Self::wort(brief.feld("projekt"));
        if !self.bekannt(&kennung) {
            return;
        }
        let (_, laufend) = self.auftrag(&kennung);
        if let Some(auftrag) = laufend.filter(|auftrag| Self::status(auftrag) == "eingeschätzt") {
            self.erledigen(&kennung, auftrag, "verworfen", "Nach der Einschätzung verworfen.");
            self.eintragen("auftrag", "nach der Einschätzung verworfen", &kennung);
        }
    }

    pub(crate) fn abbrechen(&mut self, brief: &JsonWert) {
        let kennung = Self::wort(brief.feld("projekt"));
        if !self.bekannt(&kennung) {
            return;
        }
        let (_, laufend) = self.auftrag(&kennung);
        if let Some(auftrag) = laufend.filter(|auftrag| Self::AKTIV.contains(&Self::status(auftrag).as_str())) {
            let projekt = self.projekt(&kennung);
            self.beenden(&projekt, auftrag, "abgebrochen", "Du hast den Auftrag abgebrochen.");
        }
    }

    pub(crate) fn beenden(&mut self, projekt: &Projekt, auftrag: JsonWert, status: &str, grund: &str) {
        let auftrag = self.erledigen(&projekt.kennung, auftrag, status, grund);
        let versionen: Vec<String> = match auftrag.feld("teile") {
            Some(JsonWert::Liste(teile)) => teile.iter().filter_map(|teil| teil.feld("version").filter(|version| KiKasse::wahr(version)).map(|version| Self::wort(Some(version)))).collect(),
            _ => Vec::new(),
        };
        let text = format!("{grund} Veröffentlicht: {}.", if versionen.is_empty() { "nichts".to_owned() } else { versionen.join(", ") });
        self.eintragen("auftrag", &format!("{status}: {text}"), &projekt.kennung);
        self.melder.senden(&format!("Tower: Auftrag {} {status}", projekt.titel()), &text, "default", "tada");
        let mut lage = self.lage(&projekt.kennung);
        self.meldung.melden(&self.ki, projekt, &format!("Auftrag {status}: {text}"), &Self::wort(auftrag.feld("text")), None, &mut lage);
        self.naechster(projekt, status);
    }

    pub(crate) fn naechster(&mut self, projekt: &Projekt, status: &str) {
        let schlange = Warteschlange::oeffnen(&self.ort(Ort::WARTESCHLANGE));
        let wartend = schlange.projekt(&projekt.kennung).len();
        if wartend == 0 {
            return;
        }
        if status != "fertig" {
            self.eintragen("auftrag", &format!("Warteschlange angehalten ({wartend} Aufträge), weil der Auftrag {status} ist"), &projekt.kennung);
            return;
        }
        let brief = match schlange.nehmen(&projekt.kennung) {
            Ok(Some(brief)) => brief,
            Ok(None) => return,
            Err(fehler) => return Self::fehler("warteschlange", &projekt.kennung, &fehler.to_string()),
        };
        let danach = schlange.projekt(&projekt.kennung).len();
        self.eintragen("auftrag", &format!("nächster Auftrag aus der Warteschlange, danach noch {danach}"), &projekt.kennung);
        self.annehmen(&brief);
        self.roadmap_pflegen(projekt, false);
    }

    pub(crate) fn melden(&mut self, brief: &JsonWert) {
        let kennung = Self::wort(brief.feld("projekt"));
        if !self.bekannt(&kennung) {
            return;
        }
        if Self::wahr(brief.feld("ok")) {
            let projekt = self.projekt(&kennung);
            match projekt.holen_mit(&self.ki.git(&projekt.ordner)) {
                Ok(_) => self.momentaufnahme(&projekt, false),
                Err(fehler) => Self::fehler("momentaufnahme nach Veröffentlichung", &kennung, &fehler.to_string()),
            }
        }
        let (_, laufend) = self.auftrag(&kennung);
        let Some(mut laufend) = laufend else { return };
        if !Entscheidung::gleich(laufend.feld("id"), brief.feld("auftrag")) || Self::status(&laufend) != "veröffentlicht gerade" {
            return;
        }
        let Some(stelle) = Self::stelle(&laufend) else { return };
        let ok = Self::wahr(brief.feld("ok"));
        let Some(teil) = Self::teil_mut(&mut laufend) else {
            return Self::fehler("melden", &kennung, "Auftrag ohne gültigen Teil");
        };
        let text = if ok {
            let version = Self::wort(brief.feld("version"));
            teil.setzen("status", Self::text("veröffentlicht"));
            teil.setzen("version", Self::text(&version));
            format!("Teil {} veröffentlicht als {version}", stelle + 1)
        } else {
            let grund = Vorlage::anfang(&Self::wort(brief.feld("grund")), Self::GRUND);
            let versuche = Momentaufnahme::ganz(teil.feld("versuche"), 0) + 1;
            teil.setzen("versuche", Momentaufnahme::zahl(versuche));
            teil.setzen("grund", Self::text(&grund));
            format!("Veröffentlichen gescheitert, neuer Versuch: {}", Vorlage::anfang(&grund, 160))
        };
        if ok {
            laufend.setzen("aktuell", Momentaufnahme::zahl(i64::try_from(stelle).unwrap_or(i64::MAX).saturating_add(1)));
        }
        laufend.setzen("status", Self::text("baut"));
        self.sichern(&kennung, &laufend);
        self.eintragen("auftrag", &text, &kennung);
    }

    pub(crate) fn feldtext(wert: Option<&JsonWert>) -> String {
        wert.map(|wert| Self::wort(Some(wert))).unwrap_or_default()
    }

    pub(crate) fn zahl(wert: Option<&JsonWert>) -> f64 {
        wert.filter(|wert| KiKasse::wahr(wert)).and_then(Projektliste::zahl).unwrap_or(0.0)
    }

    pub(crate) fn weg(eintrag: &mut JsonWert, name: &str) {
        if let JsonWert::Tafel(paare) = eintrag {
            paare.retain(|(vorhanden, _)| vorhanden != name);
        }
    }

    pub(crate) fn teil_setzen(auftrag: &mut JsonWert, felder: Vec<(&str, JsonWert)>) {
        if let Some(teil) = Self::teil_mut(auftrag) {
            for (name, wert) in felder {
                teil.setzen(name, wert);
            }
        }
    }

    pub(crate) fn code(eintrag: &JsonWert) -> Option<i64> {
        match eintrag.feld("code") {
            Some(JsonWert::Ganz(ziffern)) => ziffern.parse().ok(),
            Some(JsonWert::Komma(zahl)) if zahl.fract() == 0.0 && zahl.is_finite() => Some(*zahl as i64),
            _ => None,
        }
    }

    pub(crate) fn gesperrt(&mut self, arbeit: fn(&mut Self) -> i32) -> i32 {
        let datei = self.ort(Ort::SPERRE);
        let wo = datei.to_string_lossy().into_owned();
        let sperre = match fs::OpenOptions::new().write(true).create(true).truncate(true).open(&datei) {
            Ok(sperre) => sperre,
            Err(fehler) => {
                Self::log("sperre", &[("wo", &wo), ("ergebnis", &format!("Sperrdatei nicht geöffnet: {fehler}"))]);
                return 1;
            }
        };
        match sperre.try_lock() {
            Ok(()) => arbeit(self),
            Err(fs::TryLockError::WouldBlock) => {
                Self::log("sperre", &[("wo", &wo), ("ergebnis", "ein Lauf ist schon aktiv, er übernimmt auch die Nacharbeit")]);
                0
            }
            Err(fs::TryLockError::Error(fehler)) => {
                Self::log("sperre", &[("wo", &wo), ("ergebnis", &format!("Sperre nicht erhalten: {fehler}"))]);
                1
            }
        }
    }

    pub(crate) fn durchlauf(&mut self) -> i32 {
        self.gesperrt(Self::pruefen)
    }

    pub(crate) fn nacharbeiten(&mut self) -> i32 {
        self.gesperrt(Self::nacharbeit)
    }

    pub(crate) fn pruefen(&mut self) -> i32 {
        self.heilen();
        let (erzwingen, voll) = self.wuensche(false);
        for projekt in self.alle() {
            let fehlt = projekt.broken();
            if !fehlt.is_empty() {
                Self::log("pruefen", &[("projekt", &projekt.kennung), ("ergebnis", &format!("übersprungen: {}", fehlt.join(", ")))]);
                continue;
            }
            let beginn = Self::zahl(self.eintrag(&projekt.kennung).feld("beginn"));
            if voll || self.zeit() - beginn > Self::TAKT {
                self.einer(&projekt, erzwingen.contains(&projekt.kennung));
            }
            self.bauen(&projekt);
            self.wuensche(true);
        }
        self.nacharbeit()
    }

    pub(crate) fn rot_name(zeile: &str) -> Option<&str> {
        let zeile = zeile.trim_start();
        let ohne = zeile.strip_prefix('-').unwrap_or(zeile).trim_start();
        let wortzeichen = |zeichen: char| zeichen.is_alphanumeric() || zeichen == '_';
        let laenge = ohne.find(|zeichen: char| !(wortzeichen(zeichen) || zeichen == '.' || zeichen == '-')).unwrap_or(ohne.len());
        let (name, rest) = ohne.split_at(laenge);
        let rest = rest.strip_prefix(": rot")?;
        (!name.is_empty() && !rest.chars().next().is_some_and(wortzeichen)).then_some(name)
    }

    pub(crate) fn rote(text: &str) -> Vec<String> {
        let mut rote: Vec<String> = Vec::new();
        for zeile in text.lines() {
            if let Some(name) = Self::rot_name(zeile) {
                rote.push(name.to_owned());
            }
            if let Some(name) = zeile.strip_prefix("test ").and_then(|rest| rest.strip_suffix(" ... FAILED")).filter(|name| !name.is_empty() && !name.contains(char::is_whitespace)) {
                rote.push(name.to_owned());
            }
        }
        rote.sort();
        rote.dedup();
        rote
    }

    pub(crate) fn spur(text: &str) -> String {
        let rote = Self::rote(text);
        let quelle = if rote.is_empty() { Vorlage::ende(text, Self::SPUR).chars().filter(|zeichen| !zeichen.is_ascii_digit()).collect() } else { rote.join("\n") };
        Secret::digest(&quelle).chars().take(16).collect()
    }

    pub(crate) fn pruefergebnis(&self, projekt: &Projekt) -> (i64, String) {
        if let Err(fehler) = projekt.holen_mit(&self.ki.git(&projekt.ordner)) {
            return (-3, format!("Neuer Stand von GitHub ließ sich nicht holen: {fehler}"));
        }
        match Befehl::neu(projekt.befehl()).im(&projekt.ordner).mit_zeit(Self::ZEIT).roh(&self.ki.prozess) {
            Ok(ausgabe) => (i64::from(ausgabe.code), format!("{}{}", ausgabe.aus, ausgabe.fehler).trim().to_owned()),
            Err(Fehlschlag::Zeit { .. }) => (-1, "Zeitlimit von 6 Stunden überschritten.".to_owned()),
            Err(Fehlschlag::Start { grund, .. }) => (-2, format!("Teststeuerung ließ sich nicht starten: {grund}")),
            Err(anders) => (-2, format!("Teststeuerung ließ sich nicht starten: {anders}")),
        }
    }

    pub(crate) fn einer(&mut self, projekt: &Projekt, erzwingen: bool) {
        let kennung = projekt.kennung.clone();
        let alt = self.eintrag(&kennung);
        let mut laeuft = alt.clone();
        laeuft.setzen("laeuft_seit", JsonWert::Komma(self.zeit()));
        self.speichern(&kennung, laeuft);
        let (beginn, uhr) = (self.zeit(), Instant::now());
        let (code, text) = self.pruefergebnis(projekt);
        let text = Vorlage::ende(&text, Self::BERICHT);
        let sekunden = uhr.elapsed().as_secs_f64().round_ties_even() as i64;
        let mut eintrag = JsonWert::Tafel(match &alt {
            JsonWert::Tafel(paare) => paare.iter().filter(|(name, _)| Self::BEHALTEN.contains(&name.as_str())).cloned().collect(),
            _ => Vec::new(),
        });
        eintrag.setzen("beginn", JsonWert::Komma(beginn));
        eintrag.setzen("sekunden", Momentaufnahme::zahl(sekunden));
        eintrag.setzen("code", Momentaufnahme::zahl(code));
        eintrag.setzen("bericht", Self::text(&text));
        let titel = projekt.titel();
        if code == 0 {
            Self::weg(&mut eintrag, "rot_spur");
            Self::weg(&mut eintrag, "ki_offen");
            if Self::code(&alt).is_some_and(|vorher| vorher != 0) {
                self.melder.senden(&format!("Tower: {titel} wieder grün"), &text, "default", "white_check_mark");
                let mut lage = self.lage(&kennung);
                self.meldung.melden(&self.ki, projekt, "Das Projekt ist wieder grün", &text, None, &mut lage);
            }
        } else {
            let spur = Self::spur(&text);
            let neu = alt.feld("rot_spur").map(|wert| Self::wort(Some(wert))).as_deref() != Some(spur.as_str()) || erzwingen;
            if neu {
                eintrag.setzen("rot_spur", Self::text(&spur));
                Self::weg(&mut eintrag, "ki_offen");
                self.melder.senden(&format!("Tower: {titel} rot"), &text, "default", "rotating_light");
            }
            if code == 1 && (neu || eintrag.feld("ki_offen").is_some_and(KiKasse::wahr)) {
                if Stand::oeffnen(&self.ki.orte.stand).offen(&kennung) {
                    eintrag.setzen("ki_offen", JsonWert::Wahrheit(true));
                    self.eintragen("ki", "wartet, bis der offene Vorschlag veröffentlicht ist", &kennung);
                } else {
                    self.ki_einsetzen(projekt, &text, &mut eintrag, neu);
                }
            }
        }
        self.speichern(&kennung, eintrag);
        if code != -3 {
            self.momentaufnahme(projekt, false);
        }
        let dauer = Uhr::dauer(sekunden);
        self.eintragen("lauf", &format!("{}, Code {code}, Dauer {dauer}", if code == 0 { "grün" } else { "rot" }), &kennung);
        Self::log("einer", &[("projekt", &kennung), ("wo", &projekt.ordner.to_string_lossy()), ("dauer", &dauer), ("ergebnis", &format!("Code {code}"))]);
    }

    pub(crate) fn ki_einsetzen(&mut self, projekt: &Projekt, text: &str, eintrag: &mut JsonWert, neu: bool) {
        let kennung = projekt.kennung.clone();
        let titel = projekt.titel();
        let mut lage = self.lage(&kennung);
        let abschluss = match self.ki.helfen(projekt, text, &mut lage) {
            Ok(Kiergebnis::OhneSchluessel) => return,
            Ok(Kiergebnis::Aufgeschoben { grund } | Kiergebnis::Wartet { grund }) => {
                eintrag.setzen("ki_offen", JsonWert::Wahrheit(true));
                self.eintragen("ki", &format!("wartet: {grund}"), &kennung);
                if neu {
                    self.melder.senden(&format!("Tower: KI wartet bei {titel}"), &grund, "low", "hourglass");
                }
                return;
            }
            Ok(Kiergebnis::Umgebung { name, grund }) => Err((name, grund)),
            Ok(Kiergebnis::Fertig { abschluss, .. }) => Ok(abschluss),
            Ok(anders) => {
                eintrag.setzen("ki_offen", JsonWert::Wahrheit(true));
                self.eintragen("ki", &format!("KI-Hilfe mit unerwartetem Ergebnis: {}", anders.kurz()), &kennung);
                return;
            }
            Err(fehler) => {
                eintrag.setzen("ki_offen", JsonWert::Wahrheit(true));
                self.eintragen("ki", &format!("KI-Hilfe gescheitert: {}", Vorlage::anfang(&fehler, Self::FEHLER)), &kennung);
                return;
            }
        };
        Self::weg(eintrag, "ki_offen");
        let (name, nachricht) = match abschluss {
            Err((name, grund)) => (name, format!("Nur ein Problem des Towers: {grund}")),
            Ok(abschluss) if abschluss.patch && abschluss.gruen && projekt.repo().is_some() => {
                self.vorschlagen(vec![("art", Self::text("neu")), ("projekt", Self::text(&kennung)), ("bericht", Self::text(&abschluss.name)), ("titel", Self::text(&abschluss.titel))]);
                (abschluss.name, "Reparatur ist grün und geht als Vorschlag an GitHub".to_owned())
            }
            Ok(abschluss) => (abschluss.name, "Reparatur ist nicht fertig geworden, siehe KI-Bericht".to_owned()),
        };
        eintrag.setzen("ki_bericht", Self::text(&name));
        eintrag.setzen("ki_zeit", JsonWert::Komma(self.zeit()));
        self.eintragen("ki", &format!("{nachricht} ({name})"), &kennung);
        self.melder.senden(&format!("Tower: KI-Bericht {titel}"), &nachricht, "default", "robot");
        self.meldung.melden(&self.ki, projekt, &format!("KI-Hilfe fertig: {nachricht}"), text, Some(&name), &mut lage);
    }

    pub(crate) fn pausieren(&mut self, projekt: &Projekt, mut auftrag: JsonWert, grund: &str, vorher: &str) {
        Self::teil_setzen(&mut auftrag, vec![("status", Self::text("wartet"))]);
        auftrag.setzen("status", Self::text("pausiert"));
        auftrag.setzen("grund", Self::text(grund));
        self.sichern(&projekt.kennung, &auftrag);
        self.eintragen("auftrag", &format!("pausiert: {grund}"), &projekt.kennung);
        self.stillstand(projekt, vorher, grund);
    }

    pub(crate) fn planen(&mut self, projekt: &Projekt, mut auftrag: JsonWert) -> bool {
        let kennung = projekt.kennung.clone();
        self.eintragen("auftrag", "Opus plant den Auftrag", &kennung);
        let mut lage = self.lage(&kennung);
        let ergebnis = self.ki.planen(projekt, &Self::feldtext(auftrag.feld("text")), &mut lage);
        let grund = match ergebnis {
            Ok(Kiergebnis::Plan { teile, weggelassen, .. }) if teile.is_empty() => {
                let rest = Vorlage::anfang(&weggelassen.join(" "), Self::WEGGELASSEN);
                self.beenden(projekt, auftrag, "fertig", &format!("Opus hat keinen baubaren Teil gefunden. {rest}"));
                return false;
            }
            Ok(Kiergebnis::Plan { teile, weggelassen, .. }) => {
                let anzahl = teile.len();
                let teile = teile.into_iter().map(|text| Auswertung::tafel(vec![("text", JsonWert::Text(text)), ("status", Self::text("wartet")), ("versuche", Momentaufnahme::zahl(0))])).collect();
                auftrag.setzen("status", Self::text("baut"));
                auftrag.setzen("aktuell", Momentaufnahme::zahl(0));
                auftrag.setzen("weggelassen", Momentaufnahme::textliste(weggelassen));
                auftrag.setzen("grund", Self::text(""));
                auftrag.setzen("teile", JsonWert::Liste(teile));
                self.sichern(&kennung, &auftrag);
                self.eintragen("auftrag", &format!("geplant: {anzahl} Teile"), &kennung);
                return true;
            }
            Ok(Kiergebnis::Aufgeschoben { grund } | Kiergebnis::Wartet { grund }) => grund,
            Ok(Kiergebnis::OhneSchluessel) => "kein API-Schlüssel".to_owned(),
            Ok(anders) => format!("unerwartetes Ergebnis der Planung: {}", anders.kurz()),
            Err(fehler) => format!("Planung gescheitert: {}", Vorlage::anfang(&fehler, Self::FEHLER)),
        };
        let vorher = Self::feldtext(auftrag.feld("grund"));
        auftrag.setzen("grund", Self::text(&grund));
        self.sichern(&kennung, &auftrag);
        self.stillstand(projekt, &vorher, &grund);
        false
    }

    pub(crate) fn alarmieren(&mut self, projekt: &Projekt, auftrag: &mut JsonWert, versuche: i64, anzahl: usize) {
        let gemeldet = Self::teil(auftrag).map_or(-1, |teil| Momentaufnahme::ganz(teil.feld("gemeldet"), -1));
        if versuche <= 0 || versuche % Self::ALARM_VERSUCHE != 0 || gemeldet == versuche {
            return;
        }
        Self::teil_setzen(auftrag, vec![("gemeldet", Momentaufnahme::zahl(versuche))]);
        self.sichern(&projekt.kennung, auftrag);
        let nummer = Self::stelle(auftrag).map_or(0, |stelle| stelle + 1);
        let text = format!("Teil {nummer} von {anzahl} ist nach {versuche} Versuchen noch nicht grün. Die Werft baut weiter daran, bis er grün ist, und überspringt ihn nie.");
        self.eintragen("auftrag", &text, &projekt.kennung);
        self.melder.senden(&format!("Werft: {} hängt an Teil {nummer}", projekt.titel()), &text, "high", "warning");
    }

    pub(crate) fn teil_bauen(&mut self, projekt: &Projekt, mut auftrag: JsonWert) -> bool {
        let kennung = projekt.kennung.clone();
        let (Some(stelle), JsonWert::Liste(teile)) = (Self::stelle(&auftrag), auftrag.feld("teile").cloned().unwrap_or(JsonWert::Nichts)) else {
            Self::fehler("bauen", &kennung, "Auftrag ohne gültige Stelle oder Teile");
            return false;
        };
        let anzahl = teile.len();
        if stelle >= anzahl {
            self.beenden(projekt, auftrag, "fertig", "Alle Teile sind gebaut, geprüft und veröffentlicht.");
            return false;
        }
        let Some(teil) = Self::teil(&auftrag).cloned() else {
            Self::fehler("bauen", &kennung, "Auftrag ohne gültigen Teil");
            return false;
        };
        let versuche = Momentaufnahme::ganz(teil.feld("versuche"), 0);
        self.alarmieren(projekt, &mut auftrag, versuche, anzahl);
        let vorher = Self::feldtext(auftrag.feld("grund"));
        if self.neustart.bald(self.zeit()) {
            let zeit = self.neustart.zeit().unwrap_or(0.0);
            let grund = format!("Der Server startet um {} neu. Danach geht es von selbst weiter.", Uhr::text(zeit));
            auftrag.setzen("status", Self::text("pausiert"));
            auftrag.setzen("grund", Self::text(&grund));
            self.sichern(&kennung, &auftrag);
            self.eintragen("auftrag", &format!("pausiert: {grund}"), &kennung);
            return false;
        }
        Self::teil_setzen(&mut auftrag, vec![("status", Self::text("in Arbeit")), ("beginn", JsonWert::Komma(self.zeit()))]);
        auftrag.setzen("status", Self::text("baut"));
        auftrag.setzen("grund", Self::text(""));
        self.sichern(&kennung, &auftrag);
        self.aktiv_setzen(Some(kennung.clone()));
        let mut lage = self.lage(&kennung);
        let aufwand = Self::feldtext(auftrag.feld("einschaetzung").and_then(|einschaetzung| einschaetzung.feld("aufwand")));
        let modell = Modelltafel::bauer(versuche, &aufwand, &lage.kasse.anteile());
        let versuch = versuche.saturating_add(1);
        self.eintragen("auftrag", &format!("{} baut Teil {} von {anzahl} (Versuch {versuch})", Claude::<Prozesse>::gross(modell), stelle + 1), &kennung);
        let bauteil = Bauteil {
            auftrag: Self::feldtext(auftrag.feld("text")),
            teil: Self::feldtext(teil.feld("text")),
            versuche: u32::try_from(versuche).unwrap_or(0),
            grund: Self::feldtext(teil.feld("grund")),
            vorher: Self::feldtext(teil.feld("bericht")),
            modell,
        };
        let (beginn, kosten) = (Instant::now(), lage.kasse.monat_kosten(None));
        let ergebnis = match self.ki.bauen(projekt, &bauteil, &mut lage) {
            Ok(ergebnis) => ergebnis,
            Err(fehler) => {
                Self::log("bauen", &[("projekt", &kennung), ("ergebnis", &format!("Bau gescheitert: {fehler}"))]);
                Kiergebnis::Fertig { abschluss: Abschluss { name: String::new(), gruen: false, nachpruefung: String::new(), patch: false, titel: String::new() }, grund: fehler }
            }
        };
        Self::log(
            "versuch",
            &[
                ("projekt", &kennung),
                ("teil", &format!("{}/{anzahl}", stelle + 1)),
                ("versuch", &versuch.to_string()),
                ("modell", modell),
                ("dauer", &format!("{:.1} s", beginn.elapsed().as_secs_f64())),
                ("kosten", &format!("{:.4} $", lage.kasse.monat_kosten(None) - kosten)),
                ("ergebnis", &ergebnis.kurz()),
            ],
        );
        let (abschluss, grund) = match ergebnis {
            Kiergebnis::OhneSchluessel => {
                self.pausieren(projekt, auftrag, "kein API-Schlüssel", &vorher);
                return false;
            }
            Kiergebnis::Aufgeschoben { grund } | Kiergebnis::Wartet { grund } => {
                self.pausieren(projekt, auftrag, &grund, &vorher);
                return false;
            }
            Kiergebnis::Fertig { abschluss, grund } => (abschluss, grund),
            anders => {
                let abschluss = Abschluss { name: String::new(), gruen: false, nachpruefung: String::new(), patch: false, titel: String::new() };
                (abschluss, format!("unerwartetes Ergebnis des Baus: {}", anders.kurz()))
            }
        };
        Self::teil_setzen(&mut auftrag, vec![("bericht", Self::text(&abschluss.name))]);
        if abschluss.gruen && !abschluss.patch {
            Self::teil_setzen(&mut auftrag, vec![("status", Self::text("nichts zu ändern"))]);
            auftrag.setzen("aktuell", Momentaufnahme::zahl(i64::try_from(stelle).unwrap_or(i64::MAX).saturating_add(1)));
            self.sichern(&kennung, &auftrag);
            return true;
        }
        if abschluss.gruen && projekt.repo().is_some() {
            let felder =
                vec![("status", Self::text("wird veröffentlicht")), ("titel", Self::text(&abschluss.titel)), ("bericht", Self::text(&abschluss.name)), ("gesendet", JsonWert::Komma(self.zeit()))];
            Self::teil_setzen(&mut auftrag, felder);
            auftrag.setzen("status", Self::text("veröffentlicht gerade"));
            self.sichern(&kennung, &auftrag);
            self.vorschlagen(vec![
                ("art", Self::text("neu")),
                ("projekt", Self::text(&kennung)),
                ("bericht", Self::text(&abschluss.name)),
                ("titel", Self::text(&abschluss.titel)),
                ("auftrag", auftrag.feld("id").cloned().unwrap_or(JsonWert::Nichts)),
            ]);
            self.eintragen("auftrag", &format!("Teil {} ist grün und wird veröffentlicht", stelle + 1), &kennung);
            return false;
        }
        let felder = vec![("status", Self::text("wird repariert")), ("versuche", Momentaufnahme::zahl(versuche.saturating_add(1))), ("grund", Self::text(&Vorlage::ende(&grund, Self::GRUND)))];
        Self::teil_setzen(&mut auftrag, felder);
        self.sichern(&kennung, &auftrag);
        true
    }

    pub(crate) fn bauen(&mut self, projekt: &Projekt) {
        let kennung = projekt.kennung.clone();
        loop {
            let (eintrag, laufend) = self.auftrag(&kennung);
            let Some(auftrag) = laufend.filter(|auftrag| Self::BAUBAR.contains(&Self::status(auftrag).as_str())) else { return };
            if Self::code(&eintrag) != Some(0) || Stand::oeffnen(&self.ki.orte.stand).offen(&kennung) {
                return;
            }
            let weiter = if Self::status(&auftrag) == "neu" { self.planen(projekt, auftrag) } else { self.teil_bauen(projekt, auftrag) };
            if !weiter {
                return;
            }
        }
    }

    pub(crate) fn nacharbeit(&mut self) -> i32 {
        let stand = Stand::oeffnen(&self.ki.orte.stand);
        for projekt in self.alle() {
            let kennung = projekt.kennung.clone();
            let eintrag = stand.projekt(&kennung);
            let alt = self.eintrag(&kennung);
            let runde = Momentaufnahme::ganz(eintrag.feld("runde"), 0);
            if Stand::status(&eintrag) != Some("nacharbeit") || Momentaufnahme::ganz(alt.feld("nacharbeit_runde"), 0) >= runde {
                continue;
            }
            self.eintragen("ki", &format!("Opus arbeitet an {} weiter", Self::wort(eintrag.feld("version"))), &kennung);
            let beginn = Instant::now();
            let mut lage = self.lage(&kennung);
            let ergebnis = match self.ki.nacharbeiten(&projekt, &eintrag, &mut lage) {
                Ok(ergebnis) => ergebnis,
                Err(fehler) => {
                    Self::log("nacharbeit", &[("projekt", &kennung), ("ergebnis", &format!("Nacharbeit gescheitert: {fehler}"))]);
                    Kiergebnis::Fertig { abschluss: Abschluss { name: String::new(), gruen: false, nachpruefung: String::new(), patch: false, titel: String::new() }, grund: fehler }
                }
            };
            let abschluss = match ergebnis {
                Kiergebnis::OhneSchluessel => {
                    self.eintragen("ki", "Nacharbeit wartet: kein API-Schlüssel", &kennung);
                    continue;
                }
                Kiergebnis::Aufgeschoben { grund } | Kiergebnis::Wartet { grund } => {
                    self.eintragen("ki", &format!("Nacharbeit wartet: {grund}"), &kennung);
                    continue;
                }
                Kiergebnis::Fertig { abschluss, .. } => abschluss,
                anders => Abschluss { name: anders.kurz(), gruen: false, nachpruefung: String::new(), patch: false, titel: String::new() },
            };
            let gruen = abschluss.patch && abschluss.gruen;
            let brief = if gruen {
                vec![("art", Self::text("nacharbeit")), ("projekt", Self::text(&kennung)), ("bericht", Self::text(&abschluss.name)), ("runde", Momentaufnahme::zahl(runde))]
            } else {
                vec![
                    ("art", Self::text("frage")),
                    ("projekt", Self::text(&kennung)),
                    ("runde", Momentaufnahme::zahl(runde)),
                    ("grund", Self::text("Die KI ist nach deiner Ablehnung nicht weitergekommen.")),
                ]
            };
            self.vorschlagen(brief);
            let ende = if gruen { "grün, ein neuer Vorschlag kommt" } else { "nicht weitergekommen, die KI fragt dich, wie es weitergeht" };
            let name = Some(abschluss.name.as_str()).filter(|name| !name.is_empty());
            self.meldung.melden(&self.ki, &projekt, &format!("Nacharbeit nach deiner Ablehnung fertig: {ende}"), "", name, &mut lage);
            let mut neu = self.eintrag(&kennung);
            neu.setzen("nacharbeit_runde", Momentaufnahme::zahl(runde));
            self.speichern(&kennung, neu);
            Self::log("nacharbeit", &[("projekt", &kennung), ("dauer", &format!("{:.1} s", beginn.elapsed().as_secs_f64())), ("ergebnis", ende)]);
        }
        0
    }
}

pub(crate) struct Standardpruefung<P: Prozess = Prozesse> {
    pub(crate) prozess: P,
    pub(crate) uhr: fn() -> f64,
    pub(crate) zeit: Duration,
}

impl<P: Prozess> Part for Standardpruefung<P> {
    type Level = Tier<3>;
    const NAME: &'static str = "Standardpruefung";
}

impl<P: Prozess> Domain for Standardpruefung<P> {}

impl Standardpruefung {
    pub(crate) fn neu() -> Self {
        Self::mit(Prozesse, Uhr::jetzt)
    }
}

impl<P: Prozess> Standardpruefung<P> {
    pub(crate) const ZEIT: Duration = Duration::from_secs(3_600);
    pub(crate) const ZEITLIMIT: &'static str = "Zeitlimit von einer Stunde überschritten.";
    pub(crate) const FREMD: &'static [&'static str] = &["node_modules", "target", ".git", ".venv", "__pycache__"];
    pub(crate) const PYTHON: &'static str = "python3";
    pub(crate) const CACHE: &'static str = "PYTHONPYCACHEPREFIX";
    pub(crate) const ZEILEN: usize = 40;
    pub(crate) const FAELLIG: &'static str = "jeder Lauf";
    pub(crate) const ORDNUNG: &'static str = "tests/ordnung.test.mjs";

    pub(crate) fn mit(prozess: P, uhr: fn() -> f64) -> Self {
        Self { prozess, uhr, zeit: Self::ZEIT }
    }

    pub(crate) fn befehl(teile: &[&str]) -> Vec<OsString> {
        teile.iter().map(OsString::from).collect()
    }

    pub(crate) fn sprache(kennung: &str, ordner: &Path) -> Vec<(&'static str, Vec<Vec<OsString>>)> {
        match kennung {
            "rust" => vec![
                ("format", vec![Self::befehl(&["cargo", "fmt", "--all", "--", "--check"])]),
                ("clippy", vec![Self::befehl(&["cargo", "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"])]),
                ("tests", vec![Self::befehl(&["cargo", "test", "--workspace"])]),
            ],
            "python" => vec![
                ("syntax", vec![Self::befehl(&[Self::PYTHON, "-m", "compileall", "-q", "-x", r"(^|/)(\.venv|node_modules|target|\.git)(/|$)", "."])]),
                ("tests", if Self::python_tests(ordner) { vec![Self::befehl(&[Self::PYTHON, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"])] } else { Vec::new() }),
            ],
            _ => Vec::new(),
        }
    }

    pub(crate) fn python_tests(ordner: &Path) -> bool {
        fs::read_dir(ordner.join("tests")).is_ok_and(|eintraege| {
            eintraege.flatten().any(|eintrag| {
                let name = eintrag.file_name();
                let name = name.as_bytes();
                name.len() >= 8 && name.starts_with(b"test_") && name.ends_with(b".py")
            })
        })
    }

    pub(crate) fn skripte(ordner: &Path) -> Vec<PathBuf> {
        let mut gefunden = Vec::new();
        let mut offen = vec![ordner.to_path_buf()];
        while let Some(stelle) = offen.pop() {
            let Ok(eintraege) = fs::read_dir(&stelle) else { continue };
            for eintrag in eintraege.flatten() {
                let name = eintrag.file_name();
                let ordner_art = eintrag.file_type().is_ok_and(|art| art.is_dir());
                if ordner_art && Self::FREMD.iter().any(|fremd| name.as_bytes() == fremd.as_bytes()) {
                    continue;
                }
                if name.as_bytes().ends_with(b".js")
                    && let Ok(relativ) = eintrag.path().strip_prefix(ordner)
                {
                    gefunden.push(relativ.to_path_buf());
                }
                if ordner_art {
                    offen.push(eintrag.path());
                }
            }
        }
        gefunden.sort();
        gefunden
    }

    pub(crate) fn schritte(ordner: &Path) -> Vec<(&'static str, Vec<Vec<OsString>>)> {
        let mut liste: Vec<(&'static str, Vec<Vec<OsString>>)> = Sprache::alle(ordner).iter().flat_map(|sprache| Self::sprache(sprache.kennung, ordner)).collect();
        liste.push(("javascript", Self::skripte(ordner).into_iter().map(|datei| vec![OsString::from("node"), OsString::from("--check"), datei.into_os_string()]).collect()));
        liste.push(("ordnung", if ordner.join(Self::ORDNUNG).is_file() { vec![Self::befehl(&["node", Self::ORDNUNG])] } else { Vec::new() }));
        liste.retain(|(_, befehle)| !befehle.is_empty());
        liste
    }

    pub(crate) fn schritt(&self, befehle: &[Vec<OsString>], ordner: &Path, umgebung: &[(OsString, OsString)]) -> (i32, String) {
        let mut texte = Vec::new();
        for teile in befehle {
            let befehl = Befehl::neu(teile.clone()).im(ordner).mit_umgebung(umgebung.to_vec()).mit_zeit(self.zeit);
            let beginn = Instant::now();
            let ergebnis = self.prozess.starten(&befehl);
            let bericht = match &ergebnis {
                Ok(ausgabe) => format!("Code {}", ausgabe.code),
                Err(fehlschlag) => fehlschlag.to_string(),
            };
            Self::log(&befehl.kopf(), &[("wo", &befehl.wo()), ("dauer", &format!("{:.1} s", beginn.elapsed().as_secs_f64())), ("ergebnis", &bericht)]);
            let ausgabe = match ergebnis {
                Ok(ausgabe) => ausgabe,
                Err(Fehlschlag::Zeit { .. }) => return (-1, Self::ZEITLIMIT.to_string()),
                Err(Fehlschlag::Start { grund, .. }) => return (-2, format!("{} ließ sich nicht starten: {grund}", teile.first().map(|programm| programm.to_string_lossy()).unwrap_or_default())),
                Err(fehlschlag) => return (-2, fehlschlag.to_string()),
            };
            let zeile = teile.iter().map(|teil| teil.to_string_lossy()).collect::<Vec<_>>().join(" ");
            texte.push(format!("$ {zeile}\n{}{}", ausgabe.aus, ausgabe.fehler));
            if ausgabe.code != 0 {
                return (ausgabe.code, texte.join("\n"));
            }
        }
        (0, texte.join("\n"))
    }

    pub(crate) fn ende(text: &str) -> String {
        let zeilen = Tagebuch::zeilen(text.trim_matches(Projektliste::leer));
        zeilen.get(zeilen.len().saturating_sub(Self::ZEILEN)..).unwrap_or_default().join("\n")
    }

    pub(crate) fn eintrag(&self, gruen: bool, alt: Option<&JsonWert>) -> JsonWert {
        let erfolg = if gruen { JsonWert::Text(Uhr::minute((self.uhr)())) } else { alt.and_then(|alt| alt.feld("success_iso")).cloned().unwrap_or(JsonWert::Nichts) };
        JsonWert::Tafel(vec![
            ("result".to_string(), JsonWert::Text(if gruen { "ok" } else { "fail" }.to_string())),
            ("success_iso".to_string(), erfolg),
            ("next_due".to_string(), JsonWert::Text(Self::FAELLIG.to_string())),
        ])
    }

    pub(crate) fn ausfuehren(&self, ordner: &Path, aus: &mut dyn io::Write) -> io::Result<i32> {
        let beginn = Instant::now();
        let wo = ordner.to_string_lossy();
        let schritte = Self::schritte(ordner);
        if schritte.is_empty() {
            writeln!(aus, "- prüfung: rot (für diese Projektsprache kennt die Werft noch keine Prüfung)")?;
            Self::log("pruefung", &[("wo", &wo), ("dauer", "0.0 s"), ("ergebnis", "keine Prüfung für diese Projektsprache")]);
            return Ok(2);
        }
        let ziel = ordner.join(Projekt::STATUS);
        let heim = ziel.parent().map_or_else(|| ordner.to_path_buf(), Path::to_path_buf);
        let logs = heim.join("logs");
        fs::create_dir_all(&logs)?;
        let alt = JsonLeser::datei_tafel::<Self>(&ziel).map(JsonWert::Tafel).and_then(|status| status.feld("checks").cloned()).unwrap_or(JsonWert::Tafel(Vec::new()));
        let mut umgebung: Vec<(OsString, OsString)> = env::vars_os().filter(|(name, _)| name != Self::CACHE).collect();
        umgebung.push((Self::CACHE.into(), heim.join("pycache").into_os_string()));
        let mut checks = Vec::new();
        let mut rot = Vec::new();
        for (name, befehle) in schritte {
            let protokoll = logs.join(format!("{name}.log"));
            let start = Instant::now();
            let (code, text) = self.schritt(&befehle, ordner, &umgebung);
            fs::write(&protokoll, text.as_bytes())?;
            let gruen = code == 0;
            checks.push((name.to_string(), self.eintrag(gruen, alt.feld(name))));
            if gruen {
                writeln!(aus, "- {name}: grün")?;
            } else {
                writeln!(aus, "- {name}: rot → {}", protokoll.display())?;
                writeln!(aus, "{}", Self::ende(&text))?;
                rot.push(name);
            }
            aus.flush()?;
            let ergebnis = if gruen { "grün".to_string() } else { format!("rot mit Code {code}") };
            Self::log("schritt", &[("wo", &wo), ("dauer", &format!("{:.1} s", start.elapsed().as_secs_f64())), ("ergebnis", &ergebnis), ("schritt", name)]);
        }
        JsonSchreiber::DATEI.ablegen(&ziel, &JsonWert::Tafel(vec![("checks".to_string(), JsonWert::Tafel(checks))]))?;
        let ergebnis = if rot.is_empty() { "grün".to_string() } else { format!("rot: {}", rot.join(", ")) };
        Self::log("pruefung", &[("wo", &wo), ("dauer", &format!("{:.1} s", beginn.elapsed().as_secs_f64())), ("ergebnis", &ergebnis), ("status", &ziel.to_string_lossy())]);
        Ok(i32::from(!rot.is_empty()))
    }
}

pub(crate) struct Schluesselbrief {
    pub(crate) art: Option<String>,
    pub(crate) projekt: String,
    pub(crate) wert: Option<String>,
    pub(crate) bekannt: bool,
}

impl Part for Schluesselbrief {
    type Level = Tier<3>;
    const NAME: &'static str = "Schluesselbrief";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Diese Schlüsselart gibt es nicht", holds: |brief| brief.art_in(&Schluesselbrief::ARTEN.map(|(art, _)| art)) },
        Rule {
            text: "Diesen Platz gibt es nicht",
            holds: |brief| if brief.projekt.is_empty() { brief.art_in(Schluesselbrief::ALLGEMEIN) } else { brief.art_in(Schluesselbrief::PROJEKTARTEN) && brief.bekannt },
        },
        Rule { text: "Der Schlüssel sieht nicht richtig aus (20 bis 300 Zeichen, ohne Leerzeichen)", holds: |brief| brief.wert.as_deref().is_some_and(Schluesselbrief::form) },
    ];
}

impl Domain for Schluesselbrief {}

impl Schluesselbrief {
    pub(crate) const ARTEN: [(&'static str, &'static str); 4] =
        [("github-token", "GitHub-Token"), ("crates-token", "crates.io-Token"), ("anthropic-key", "API-Schlüssel (KI)"), ("admin-key", "Admin-Schlüssel (Console)")];
    pub(crate) const PROJEKTARTEN: &'static [&'static str] = &["github-token", "crates-token", "anthropic-key"];
    pub(crate) const ALLGEMEIN: &'static [&'static str] = &["anthropic-key", "admin-key", "github-token", "crates-token"];
    pub(crate) const KUERZESTE: usize = 20;
    pub(crate) const LAENGSTE: usize = 300;
    pub(crate) const PROBE: &'static str = "xxxxxxxxxxxxxxxxxxxx";

    pub(crate) fn aus(paare: &[(String, JsonWert)], liste: &Projektliste) -> Self {
        let brief = JsonWert::Tafel(paare.to_vec());
        let art = match brief.feld("art") {
            Some(JsonWert::Text(art)) => Some(art.clone()),
            _ => None,
        };
        let projekt = brief.feld("projekt").filter(|wert| KiKasse::wahr(wert)).map(|wert| Projektliste::wort(Some(wert))).unwrap_or_default();
        let wert = match brief.feld("wert") {
            Some(JsonWert::Text(wert)) => Some(wert.clone()),
            _ => None,
        };
        let bekannt = !projekt.is_empty() && liste.eintrag(&projekt).is_some();
        Self { art, projekt, wert, bekannt }
    }

    pub(crate) fn art_in(&self, arten: &[&str]) -> bool {
        self.art.as_deref().is_some_and(|art| arten.contains(&art))
    }

    pub(crate) fn form(wert: &str) -> bool {
        let kern = wert.strip_suffix('\n').unwrap_or(wert);
        (Self::KUERZESTE..=Self::LAENGSTE).contains(&kern.len()) && kern.bytes().all(|zeichen| zeichen.is_ascii_alphanumeric() || b"_.:-".contains(&zeichen))
    }
}

pub(crate) struct Tresor<A: Anfrage = Https, B: Besitzer = Chown> {
    pub(crate) wurzel: PathBuf,
    pub(crate) anfrage: A,
    pub(crate) besitzer: B,
    pub(crate) uhr: fn() -> f64,
}

impl<A: Anfrage, B: Besitzer> Part for Tresor<A, B> {
    type Level = Tier<3>;
    const NAME: &'static str = "Tresor";
}

impl<A: Anfrage, B: Besitzer> Domain for Tresor<A, B> {}

impl Tresor {
    pub(crate) fn neu() -> Self {
        Self::mit(PathBuf::from("/"), Https, Chown, Uhr::jetzt)
    }
}

impl<A: Anfrage, B: Besitzer> Tresor<A, B> {
    pub(crate) const ANTHROPIC: &'static str = "https://api.anthropic.com/v1";
    pub(crate) const ANTHROPIC_VERSION: &'static str = "2023-06-01";
    pub(crate) const ZEIT: Duration = Duration::from_secs(20);
    pub(crate) const FEHLERCODE: u16 = 400;
    pub(crate) const ORDNERRECHT: u32 = 0o700;
    pub(crate) const DATEIRECHT: u32 = 0o600;
    pub(crate) const STANDRECHT: u32 = 0o644;
    pub(crate) const HINWEIS_ANFANG: usize = 20;
    pub(crate) const HINWEIS_ENDE: usize = 6;

    pub(crate) fn mit(wurzel: PathBuf, anfrage: A, besitzer: B, uhr: fn() -> f64) -> Self {
        Self { wurzel, anfrage, besitzer, uhr }
    }

    pub(crate) fn ort(&self, fest: &str) -> PathBuf {
        self.wurzel.join(fest.trim_start_matches('/'))
    }

    pub(crate) fn liste(&self) -> Projektliste {
        Projektliste::oeffnen(&self.ort(Ort::PROJEKTLISTE))
    }

    pub(crate) fn platz(projekt: &str, art: &str) -> String {
        format!("{}:{art}", if projekt.is_empty() { "_" } else { projekt })
    }

    pub(crate) fn gleich(hinweis: &str, console: &str) -> bool {
        let (anfang, ende) = hinweis.split_once('|').unwrap_or((hinweis, ""));
        let teile = Self::teilen(console);
        let [vorn, hinten] = teile.as_slice() else { return false };
        if vorn.is_empty() || hinten.is_empty() {
            return false;
        }
        let kopf: String = vorn.chars().take(Self::HINWEIS_ANFANG).collect();
        let schwanz: String = hinten.chars().rev().take(Self::HINWEIS_ENDE).collect::<Vec<_>>().into_iter().rev().collect();
        anfang.starts_with(&kopf) && ende.ends_with(&schwanz)
    }

    pub(crate) fn teilen(text: &str) -> Vec<&str> {
        let mut teile = Vec::new();
        let mut rest = text;
        loop {
            let treffer = [rest.find("...").map(|stelle| (stelle, 3)), rest.find('…').map(|stelle| (stelle, '…'.len_utf8()))].into_iter().flatten().min();
            let Some((stelle, laenge)) = treffer else {
                teile.push(rest);
                return teile;
            };
            teile.push(&rest[..stelle]);
            rest = &rest[stelle + laenge..];
        }
    }

    pub(crate) fn stand(&self) -> JsonWert {
        JsonWert::Tafel(JsonLeser::datei_tafel::<Self>(&self.ort(Ort::TRESORSTAND)).unwrap_or_default())
    }

    pub(crate) fn schreiben(&self, stand: &JsonWert) -> io::Result<()> {
        JsonSchreiber::DATEI.ablegen_mit(&self.ort(Ort::TRESORSTAND), stand, Some(Self::STANDRECHT))
    }

    pub(crate) fn ziele(&self, projekt: &str, art: &str) -> Vec<(PathBuf, &'static str)> {
        let tresor = self.ort(Ort::TRESOR);
        let unter = |basis: PathBuf| if projekt.is_empty() { basis.join(art) } else { basis.join(projekt).join(art) };
        match art {
            "github-token" | "crates-token" => vec![(unter(tresor), "freigabe")],
            "admin-key" => vec![(tresor.join(art), "freigabe")],
            _ if !projekt.is_empty() => vec![(self.ort(Ort::PRUEF).join(".config/pruef/projekte").join(projekt).join(art), "pruef")],
            _ => vec![(self.ort(Ort::PRUEF).join(".config/pruef").join(art), "pruef"), (self.ort(Ort::SEITENHEIM).join(".config/pruef").join(art), "seite")],
        }
    }

    pub(crate) fn ablegen(&self, pfad: &Path, benutzer: &str, wert: &str) -> io::Result<()> {
        let (kennung, gruppe) = Benutzerdatenbank::unter(&self.wurzel).besitzer(benutzer)?;
        let eltern = pfad.parent().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Ziel ohne Ordner"))?;
        let fehlend: Vec<&Path> = eltern.ancestors().take_while(|ordner| !ordner.exists()).collect();
        for ordner in fehlend.into_iter().rev() {
            std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), Self::ORDNERRECHT).create(ordner)?;
            self.besitzer.uebergeben(ordner, kennung, gruppe)?;
        }
        let name = pfad.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Ziel ohne Dateinamen"))?;
        let mut zwischenname = OsString::from(".");
        zwischenname.push(name);
        zwischenname.push(".neu");
        let zwischen = pfad.with_file_name(zwischenname);
        match fs::remove_file(&zwischen) {
            Err(fehler) if fehler.kind() != io::ErrorKind::NotFound => return Err(fehler),
            _ => {}
        }
        let ergebnis = std::os::unix::fs::OpenOptionsExt::mode(fs::OpenOptions::new().write(true).create_new(true), Self::DATEIRECHT)
            .open(&zwischen)
            .and_then(|mut datei| {
                datei.write_all(format!("{wert}\n").as_bytes())?;
                datei.sync_all()
            })
            .and_then(|()| self.besitzer.uebergeben(&zwischen, kennung, gruppe))
            .and_then(|()| fs::rename(&zwischen, pfad));
        if ergebnis.is_err() {
            let _ = fs::remove_file(&zwischen);
        }
        Self::log("abgelegt", &[("wo", &pfad.to_string_lossy()), ("ergebnis", if ergebnis.is_ok() { "abgelegt" } else { "gescheitert" }), ("benutzer", benutzer)]);
        ergebnis
    }

    pub(crate) fn anfrage(&self, adresse: &str, kopf: &[(&str, &str)]) -> (u16, JsonWert) {
        let gesuch = kopf.iter().fold(Gesuch::neu("GET", adresse, Self::ZEIT), |gesuch, (name, wert)| gesuch.mit_kopf(name, wert));
        match gesuch.schicken(&self.anfrage) {
            Err(fehler) => (0, JsonWert::Tafel(vec![("fehler".into(), JsonWert::Text(fehler.to_string()))])),
            Ok(antwort) if antwort.code >= Self::FEHLERCODE => (antwort.code, JsonWert::Tafel(Vec::new())),
            Ok(antwort) if antwort.inhalt.is_empty() => (antwort.code, JsonWert::Tafel(Vec::new())),
            Ok(antwort) => (antwort.code, JsonLeser::lesen(&antwort.inhalt).unwrap_or(JsonWert::Tafel(Vec::new()))),
        }
    }

    pub(crate) fn schreibt(&self, wert: &str, repo: &str) -> bool {
        let anmeldung = Secret::base64(format!("x-access-token:{wert}").as_bytes());
        Log::verbergen(&anmeldung);
        let adresse = format!("https://github.com/{repo}.git/info/refs?service=git-receive-pack");
        self.anfrage(&adresse, &[("Authorization", &format!("Basic {anmeldung}")), ("User-Agent", "git/werft-tresor")]).0 == 200
    }

    pub(crate) fn konto(&self, wert: &str) -> String {
        let adresse = format!("{}/user", GitHub::<A>::API);
        let (code, daten) = self.anfrage(&adresse, &[("Authorization", &format!("Bearer {wert}")), ("User-Agent", "tower-tresor"), ("Accept", "application/vnd.github+json")]);
        if code != 200 {
            return String::new();
        }
        daten.feld("login").filter(|login| KiKasse::wahr(login)).map(|login| Projektliste::wort(Some(login))).unwrap_or_default()
    }

    pub(crate) fn pruefen_repo(&self, wert: &str, ziel: &str, vorhanden: bool) -> (Option<bool>, String, String) {
        let fertig = |gut: bool, text: &str| (Some(gut), text.to_string(), String::new());
        if self.konto(wert).is_empty() {
            return fertig(false, "GitHub lehnt den Token ab");
        }
        if !vorhanden || !self.schreibt(wert, ziel) {
            return fertig(false, &format!("angemeldet, darf aber nicht in {ziel} schreiben: im Token das Repo freigeben und Contents auf Read and write stellen"));
        }
        fertig(true, "funktioniert, darf schreiben")
    }

    pub(crate) fn vorpruefen(&self, art: &str, wert: &str, repo: &str) -> (Option<bool>, String) {
        Log::verbergen(wert);
        let (gut, text, _) = if art == "github-token" && !repo.is_empty() { self.pruefen_repo(wert, repo, true) } else { self.pruefen("", art, wert) };
        (gut, text)
    }

    pub(crate) fn pruefen(&self, projekt: &str, art: &str, wert: &str) -> (Option<bool>, String, String) {
        let fertig = |gut: bool, text: &str| (Some(gut), text.to_string(), String::new());
        match art {
            "github-token" if projekt.is_empty() => {
                let konto = self.konto(wert);
                if konto.is_empty() { fertig(false, "GitHub lehnt ab") } else { (Some(true), format!("funktioniert für {konto}"), konto) }
            }
            "github-token" => {
                let liste = self.liste();
                let eintrag = liste.eintrag(projekt).and_then(|eintrag| eintrag.feld("github"));
                let ziel = match eintrag {
                    Some(JsonWert::Text(repo)) => repo.clone(),
                    anders => Projektliste::wort(Some(anders.unwrap_or(&JsonWert::Nichts))),
                };
                self.pruefen_repo(wert, &ziel, matches!(eintrag, Some(JsonWert::Text(_))))
            }
            "crates-token" => (None, "liegt drin, crates.io prüft ihn erst beim Veröffentlichen".into(), String::new()),
            "anthropic-key" => {
                let code = self.anthropic("models?limit=1", wert);
                if code == 200 { fertig(true, "funktioniert") } else { fertig(false, &format!("Anthropic lehnt ab (Code {code})")) }
            }
            _ => {
                let code = self.anthropic("organizations/api_keys?limit=1", wert);
                if code == 200 { fertig(true, "funktioniert, darf Kosten lesen") } else { fertig(false, &format!("Console lehnt ab (Code {code})")) }
            }
        }
    }

    pub(crate) fn anthropic(&self, pfad: &str, wert: &str) -> u16 {
        self.anfrage(&format!("{}/{pfad}", Self::ANTHROPIC), &[("x-api-key", wert), ("anthropic-version", Self::ANTHROPIC_VERSION)]).0
    }

    pub(crate) fn hinweis(art: &str, wert: &str) -> String {
        if art != "anthropic-key" {
            return String::new();
        }
        let anfang: String = wert.chars().take(Self::HINWEIS_ANFANG).collect();
        let zahl = wert.chars().count();
        let ende: String = wert.chars().skip(zahl.saturating_sub(Self::HINWEIS_ENDE)).collect();
        format!("{anfang}|{ende}")
    }

    pub(crate) fn vermerk(&self, gut: Option<bool>, text: &str, hinweis: String) -> Vec<(String, JsonWert)> {
        vec![
            ("zeit".into(), JsonWert::Komma((self.uhr)())),
            ("ok".into(), gut.map_or(JsonWert::Nichts, JsonWert::Wahrheit)),
            ("pruefung".into(), JsonWert::Text(text.into())),
            ("hinweis".into(), JsonWert::Text(hinweis)),
        ]
    }

    pub(crate) fn vermerken(&self, projekt: &str, art: &str, wert: &str) -> io::Result<String> {
        Log::verbergen(wert);
        let beginn = Instant::now();
        let (gut, text, konto) = self.pruefen(projekt, art, wert);
        let mut eintrag = self.vermerk(gut, &text, Self::hinweis(art, wert));
        if art == "github-token" && projekt.is_empty() {
            eintrag.push(("konto".into(), JsonWert::Text(if gut == Some(true) { konto } else { String::new() })));
        }
        let platz = Self::platz(projekt, art);
        let mut stand = self.stand();
        stand.setzen(&platz, JsonWert::Tafel(eintrag));
        self.schreiben(&stand)?;
        Self::log("vermerkt", &[("wo", &platz), ("dauer", &format!("{:.1} s", beginn.elapsed().as_secs_f64())), ("ergebnis", &text)]);
        Ok(format!("{platz}: {text}"))
    }

    pub(crate) fn bestaetigen(&self, projekt: &str, art: &str, text: &str) -> io::Result<()> {
        let platz = Self::platz(projekt, art);
        let mut stand = self.stand();
        let Some(eintrag @ JsonWert::Tafel(_)) = stand.feld_mut(&platz) else { return Ok(()) };
        eintrag.setzen("zeit", JsonWert::Komma((self.uhr)()));
        eintrag.setzen("ok", JsonWert::Wahrheit(true));
        eintrag.setzen("pruefung", JsonWert::Text(text.into()));
        self.schreiben(&stand)?;
        Self::log("bestaetigt", &[("wo", &platz), ("ergebnis", text)]);
        Ok(())
    }

    pub(crate) fn entfernen(&self, kennung: &str, liste: &Projektliste) -> io::Result<String> {
        let raeumer = Raeumer { kennung: kennung.to_string(), bekannt: liste.eintrag(kennung).is_some() };
        let fehlt = raeumer.broken();
        if !fehlt.is_empty() {
            return Ok(format!("Entfernen von {kennung} abgelehnt: {}", fehlt.join(", ")));
        }
        let zahl = raeumer.ordner(&self.ort(Ort::TRESOR))? + raeumer.ordner(&self.ort(Ort::PRUEF).join(".config/pruef/projekte"))?;
        let JsonWert::Tafel(mut paare) = self.stand() else { return Ok(String::new()) };
        let vorher = paare.len();
        let praefix = format!("{kennung}:");
        paare.retain(|(platz, _)| !platz.starts_with(&praefix));
        let weg = vorher - paare.len();
        self.schreiben(&JsonWert::Tafel(paare))?;
        Ok(format!("{kennung}: {zahl} Schlüsselordner und {weg} Vermerke entfernt"))
    }

    pub(crate) fn einlagern(&self) -> i32 {
        let beginn = Instant::now();
        let kasten = self.ort(Ort::SCHLUESSELBRIEFE);
        let briefe = match Briefkasten::neu(&kasten).briefe() {
            Ok(briefe) => briefe,
            Err(fehler) => {
                Self::log("einlagern", &[("wo", &kasten.to_string_lossy()), ("ergebnis", &format!("Briefkasten nicht lesbar: {fehler}"))]);
                return 1;
            }
        };
        let liste = self.liste();
        let mut rot = 0_usize;
        for brief in &briefe {
            let start = Instant::now();
            let ergebnis = self.bearbeiten(brief, &liste).unwrap_or_else(|fehler| {
                rot += 1;
                format!("Brief {} gescheitert: {:?}", brief.name(), fehler.kind())
            });
            let weg = match fs::remove_file(&brief.pfad) {
                Err(fehler) if fehler.kind() != io::ErrorKind::NotFound => {
                    rot += 1;
                    format!("Brief bleibt liegen: {fehler}")
                }
                _ => "Brief gelöscht".to_string(),
            };
            Self::log("brief", &[("wo", &brief.pfad.to_string_lossy()), ("dauer", &format!("{:.1} s", start.elapsed().as_secs_f64())), ("ergebnis", &ergebnis), ("brief", &weg)]);
        }
        Self::log(
            "einlagern",
            &[("wo", &kasten.to_string_lossy()), ("dauer", &format!("{:.1} s", beginn.elapsed().as_secs_f64())), ("ergebnis", &format!("{} Briefe, {rot} gescheitert", briefe.len()))],
        );
        0
    }

    pub(crate) fn bearbeiten(&self, brief: &Brief, liste: &Projektliste) -> io::Result<String> {
        let paare = match &brief.inhalt {
            Ok(paare) => paare.as_slice(),
            Err(_) => return Ok(format!("Brief {} abgelehnt: unlesbar", brief.name())),
        };
        let daten = JsonWert::Tafel(paare.to_vec());
        if !paare.is_empty() && matches!(daten.feld("art"), Some(JsonWert::Text(art)) if art == "entfernen") {
            return self.entfernen(&Projektliste::wort(daten.feld("projekt")), liste);
        }
        let mut fall = Schluesselbrief::aus(paare, liste);
        if daten.feld("nachpruefen").is_some_and(KiKasse::wahr) {
            fall.wert = Some(Schluesselbrief::PROBE.into());
            let fehlt = fall.broken();
            if !fehlt.is_empty() {
                return Ok(format!("Brief {} abgelehnt: {}", brief.name(), fehlt.join(", ")));
            }
            return self.nachpruefen(&fall.projekt, fall.art.as_deref().unwrap_or_default());
        }
        let fehlt = fall.broken();
        let (false, Some(art), Some(wert)) = (!fehlt.is_empty(), fall.art.as_deref(), fall.wert.as_deref()) else {
            return Ok(format!("Brief {} abgelehnt: {}", brief.name(), fehlt.join(", ")));
        };
        Log::verbergen(wert);
        for (ziel, benutzer) in self.ziele(&fall.projekt, art) {
            self.ablegen(&ziel, benutzer, wert)?;
        }
        self.vermerken(&fall.projekt, art, wert)
    }

    pub(crate) fn gespeichert(&self, projekt: &str, art: &str) -> io::Result<Option<String>> {
        let Some((ziel, _)) = self.ziele(projekt, art).into_iter().next() else { return Ok(None) };
        if !ziel.is_file() {
            return Ok(None);
        }
        let text = fs::read_to_string(&ziel)?;
        let wert = text.trim_matches(Projektliste::leer).to_string();
        Log::verbergen(&wert);
        Ok(Some(wert))
    }

    pub(crate) fn nachpruefen(&self, projekt: &str, art: &str) -> io::Result<String> {
        if let Some(wert) = self.gespeichert(projekt, art)? {
            return self.vermerken(projekt, art, &wert);
        }
        let platz = Self::platz(projekt, art);
        let mut stand = self.stand();
        stand.setzen(&platz, JsonWert::Tafel(self.vermerk(Some(false), "kein Schlüssel gespeichert", String::new())));
        self.schreiben(&stand)?;
        Ok(format!("{platz}: kein Schlüssel gespeichert"))
    }

    pub(crate) fn bestand(&self) -> i32 {
        let beginn = Instant::now();
        let liste = self.liste();
        let allgemein = Schluesselbrief::ALLGEMEIN.iter().map(|art| (String::new(), *art));
        let projekte = liste.projekte().iter().flat_map(|(kennung, _)| Schluesselbrief::PROJEKTARTEN.iter().map(move |art| (kennung.clone(), *art)));
        let mut rot = 0_usize;
        let mut zahl = 0_usize;
        for (projekt, art) in allgemein.chain(projekte) {
            let ergebnis = self.gespeichert(&projekt, art).and_then(|wert| wert.map(|wert| self.vermerken(&projekt, art, &wert)).transpose());
            match ergebnis {
                Ok(Some(_)) => zahl += 1,
                Ok(None) => {}
                Err(fehler) => {
                    rot += 1;
                    Self::log("bestand", &[("wo", &Self::platz(&projekt, art)), ("ergebnis", &format!("gescheitert: {fehler}"))]);
                }
            }
        }
        Self::log(
            "bestand",
            &[("wo", &self.ort(Ort::TRESORSTAND).to_string_lossy()), ("dauer", &format!("{:.1} s", beginn.elapsed().as_secs_f64())), ("ergebnis", &format!("{zahl} geprüft, {rot} gescheitert"))],
        );
        i32::from(rot > 0)
    }
}

pub(crate) type Posten = (JsonWert, f64, i64);

pub(crate) struct Console<A: Anfrage = Https> {
    pub(crate) schluessel: String,
    pub(crate) wurzel: PathBuf,
    pub(crate) anfrage: A,
    pub(crate) uhr: fn() -> f64,
}

impl<A: Anfrage> Part for Console<A> {
    type Level = Tier<3>;
    const NAME: &'static str = "Console";
}

impl<A: Anfrage> Domain for Console<A> {}

impl Console {
    pub(crate) fn neu(schluessel: &str) -> Self {
        Self::mit(schluessel, PathBuf::from("/"), Https, Uhr::jetzt)
    }
}

impl<A: Anfrage> Console<A> {
    pub(crate) const API: &'static str = "https://api.anthropic.com/v1/organizations";
    pub(crate) const BETA: &'static str = "analytics-usage-cost-2026-08-24";
    pub(crate) const VERSION: &'static str = "2023-06-01";
    pub(crate) const ZEIT: Duration = Duration::from_secs(30);
    pub(crate) const AUSZUG: usize = 200;
    pub(crate) const FEHLERTEXT: usize = 300;
    pub(crate) const KOSTENSEITE: &'static str = "1000";
    pub(crate) const LISTENSEITE: &'static str = "100";
    pub(crate) const STUNDE: i64 = 3_600;
    pub(crate) const CENT: f64 = 100.0;
    pub(crate) const RECHT: u32 = 0o644;
    pub(crate) const OHNE: &'static str = "ohne";
    pub(crate) const GESAMT: &'static str = "gesamt";
    pub(crate) const STANDARD: &'static str = "Default";

    pub(crate) fn mit(schluessel: &str, wurzel: PathBuf, anfrage: A, uhr: fn() -> f64) -> Self {
        if !schluessel.is_empty() {
            Log::verbergen(schluessel);
        }
        Self { schluessel: schluessel.to_string(), wurzel, anfrage, uhr }
    }

    pub(crate) fn ort(&self, fest: &str) -> PathBuf {
        self.wurzel.join(fest.trim_start_matches('/'))
    }

    pub(crate) fn kodieren(parameter: &[(&str, String)]) -> String {
        let plus = |text: &str| {
            let mut aus = String::new();
            for byte in text.bytes() {
                match byte {
                    b' ' => aus.push('+'),
                    _ if byte.is_ascii_alphanumeric() || b"_.-~".contains(&byte) => aus.push(char::from(byte)),
                    _ => {
                        let _ = write!(aus, "%{byte:02X}");
                    }
                }
            }
            aus
        };
        parameter.iter().map(|(name, wert)| format!("{}={}", plus(name), plus(wert))).collect::<Vec<_>>().join("&")
    }

    pub(crate) fn text(wert: &JsonWert) -> String {
        match wert {
            JsonWert::Text(text) => text.clone(),
            anders => JsonSchreiber::ZEILE.text(anders),
        }
    }

    pub(crate) fn selbe(links: &JsonWert, rechts: &JsonWert) -> bool {
        JsonSchreiber::ZEILE.text(links) == JsonSchreiber::ZEILE.text(rechts)
    }

    pub(crate) fn holen(&self, pfad: &str, parameter: &[(&str, String)]) -> Result<JsonWert, String> {
        let gesuch = Gesuch::neu("GET", format!("{}{pfad}?{}", Self::API, Self::kodieren(parameter)), Self::ZEIT)
            .mit_kopf("x-api-key", &self.schluessel)
            .mit_kopf("anthropic-version", Self::VERSION)
            .mit_kopf("anthropic-beta", Self::BETA);
        let antwort = gesuch.schicken(&self.anfrage).map_err(|fehler| fehler.to_string())?;
        Self::antwort(&antwort)
    }

    pub(crate) fn antwort(antwort: &Antwort) -> Result<JsonWert, String> {
        if !antwort.erfolg() {
            let auszug = &antwort.inhalt[..antwort.inhalt.len().min(Self::AUSZUG)];
            return Err(format!("Console antwortet mit Code {}: {}", antwort.code, String::from_utf8_lossy(auszug)));
        }
        if antwort.inhalt.is_empty() {
            return Ok(JsonWert::Tafel(Vec::new()));
        }
        match JsonLeser::lesen(&antwort.inhalt).map_err(|grund| format!("Console-Antwort ist kein JSON: {grund}"))? {
            tafel @ JsonWert::Tafel(_) => Ok(tafel),
            _ => Err("Console-Antwort ist keine Tafel".into()),
        }
    }

    pub(crate) fn liste<'a>(daten: &'a JsonWert, feld: &str) -> Result<&'a [JsonWert], String> {
        match daten.feld(feld) {
            None => Ok(&[]),
            Some(JsonWert::Liste(werte)) => Ok(werte),
            Some(_) => Err(format!("Console-Antwort: {feld} ist keine Liste")),
        }
    }

    pub(crate) fn tafel<'a>(wert: Option<&'a JsonWert>, was: &str) -> Result<Option<&'a JsonWert>, String> {
        match wert {
            Some(tafel @ JsonWert::Tafel(_)) => Ok(Some(tafel)),
            Some(anders) if KiKasse::wahr(anders) => Err(format!("Console-Antwort: {was} ist keine Tafel")),
            _ => Ok(None),
        }
    }

    pub(crate) fn betrag(wert: Option<&JsonWert>) -> Result<f64, String> {
        let wert = wert.filter(|wert| KiKasse::wahr(wert));
        match wert {
            None => Ok(0.0),
            Some(JsonWert::Wahrheit(wahr)) => Ok(f64::from(u8::from(*wahr))),
            Some(JsonWert::Komma(zahl)) => Ok(*zahl),
            Some(JsonWert::Ganz(ziffern)) => ziffern.parse().map_err(|_| format!("Betrag ist keine Zahl: {ziffern}")),
            Some(JsonWert::Text(text)) => text.trim().parse().map_err(|_| format!("could not convert string to float: '{text}'")),
            Some(_) => Err("Betrag ist keine Zahl".into()),
        }
    }

    pub(crate) fn anzahl(wert: Option<&JsonWert>) -> Result<i64, String> {
        let wert = wert.filter(|wert| KiKasse::wahr(wert));
        match wert {
            None => Ok(0),
            Some(JsonWert::Wahrheit(wahr)) => Ok(i64::from(*wahr)),
            Some(JsonWert::Ganz(ziffern)) => ziffern.parse().map_err(|_| format!("Anfragen außerhalb des Bereichs: {ziffern}")),
            Some(JsonWert::Komma(zahl)) if zahl.is_finite() && zahl.trunc().abs() < 9.0e18 => Ok(zahl.trunc() as i64),
            Some(JsonWert::Text(text)) => text.trim().parse().map_err(|_| format!("invalid literal for int() with base 10: '{text}'")),
            Some(_) => Err("Anfragen sind keine ganze Zahl".into()),
        }
    }

    pub(crate) fn buchen(summen: &mut Vec<Posten>, kennung: JsonWert, kosten: f64, anfragen: i64) {
        match summen.iter_mut().find(|(vorhanden, _, _)| Self::selbe(vorhanden, &kennung)) {
            Some(posten) => {
                posten.1 += kosten;
                posten.2 = posten.2.saturating_add(anfragen);
            }
            None => summen.push((kennung, kosten, anfragen)),
        }
    }

    pub(crate) fn seite(daten: &JsonWert, gruppe: Option<&str>, summen: &mut Vec<Posten>) -> Result<(), String> {
        for zeile in Self::liste(daten, "data")? {
            if !matches!(zeile, JsonWert::Tafel(_)) {
                return Err("Console-Antwort: Zeile ist keine Tafel".into());
            }
            let kosten = Self::tafel(zeile.feld("cost"), "cost")?;
            let kennung = match gruppe {
                Some(gruppe) => Self::tafel(zeile.feld("group"), "group")?.and_then(|tafel| tafel.feld(gruppe)).cloned().unwrap_or(JsonWert::Nichts),
                None => JsonWert::Text(Self::GESAMT.into()),
            };
            let kennung = if KiKasse::wahr(&kennung) { kennung } else { JsonWert::Text(Self::OHNE.into()) };
            let betrag = Self::betrag(kosten.and_then(|kosten| kosten.feld("amount")))? / Self::CENT;
            let anfragen = Self::anzahl(kosten.and_then(|kosten| kosten.feld("requests")))?;
            Self::buchen(summen, kennung, betrag, anfragen);
        }
        Ok(())
    }

    pub(crate) fn kosten(&self, anfang: i64, ende: i64, gruppe: Option<&str>) -> Result<(Vec<Posten>, JsonWert), String> {
        let mut summen = Vec::new();
        let mut stand = JsonWert::Nichts;
        if anfang >= ende {
            return Ok((summen, stand));
        }
        let mut seite: Option<JsonWert> = None;
        loop {
            let mut parameter = vec![("starting_at", Uhr::utc_text(anfang)), ("ending_at", Uhr::utc_text(ende)), ("limit", Self::KOSTENSEITE.into())];
            if let Some(gruppe) = gruppe {
                parameter.push(("group_by[]", gruppe.into()));
            }
            if let Some(seite) = seite.as_ref().filter(|seite| KiKasse::wahr(seite)) {
                parameter.push(("page", Self::text(seite)));
            }
            let daten = self.holen("/analytics/cost", &parameter)?;
            if let Some(neu) = daten.feld("data_refreshed_at").filter(|neu| KiKasse::wahr(neu)) {
                stand = neu.clone();
            }
            Self::seite(&daten, gruppe, &mut summen)?;
            if !daten.feld("has_more").is_some_and(KiKasse::wahr) {
                return Ok((summen, stand));
            }
            let weiter = daten.feld("next_page").cloned().filter(KiKasse::wahr);
            if weiter.is_none() {
                return Err("Console meldet weitere Seiten ohne next_page".into());
            }
            seite = weiter;
        }
    }

    pub(crate) fn summe(summen: &[Posten]) -> (f64, i64) {
        (Projektliste::runden(KiKasse::summe(summen.iter().map(|posten| posten.1))), summen.iter().fold(0_i64, |summe, posten| summe.saturating_add(posten.2)))
    }

    pub(crate) fn posten<'a>(summen: &'a [Posten], kennung: &JsonWert) -> Option<&'a Posten> {
        summen.iter().find(|(vorhanden, _, _)| Self::selbe(vorhanden, kennung))
    }

    pub(crate) fn schluessel_liste(&self) -> Result<Vec<JsonWert>, String> {
        let mut liste: Vec<JsonWert> = Vec::new();
        let mut nach: Option<JsonWert> = None;
        loop {
            let mut parameter = vec![("limit", Self::LISTENSEITE.to_string())];
            if let Some(nach) = &nach {
                parameter.push(("after_id", Self::text(nach)));
            }
            let daten = self.holen("/api_keys", &parameter)?;
            liste.extend(Self::liste(&daten, "data")?.iter().cloned());
            if !daten.feld("has_more").is_some_and(KiKasse::wahr) || liste.is_empty() {
                return Ok(liste);
            }
            let weiter = daten.feld("last_id").filter(|wert| KiKasse::wahr(wert)).or_else(|| liste.last().and_then(|letzter| letzter.feld("id"))).cloned().filter(KiKasse::wahr);
            if weiter.is_none() {
                return Err("Console meldet weitere Schlüssel ohne last_id".into());
            }
            nach = weiter;
        }
    }

    pub(crate) fn hinweis(&self) -> String {
        let tresor = Tresor::mit(self.wurzel.clone(), Https, Chown, self.uhr);
        match tresor.stand().feld(&Tresor::<Https, Chown>::platz("", "anthropic-key")).and_then(|eintrag| eintrag.feld("hinweis")) {
            Some(JsonWert::Text(hinweis)) => hinweis.clone(),
            _ => String::new(),
        }
    }

    pub(crate) fn bereiche(&self, anfang: i64, tag: i64, jetzt: i64, schluessel: &[JsonWert]) -> Result<Vec<JsonWert>, String> {
        let daten = self.holen("/workspaces", &[("include_default", "true".into()), ("limit", Self::LISTENSEITE.into())])?;
        let liste = Self::liste(&daten, "data")?;
        let kennung = |bereich: &JsonWert| bereich.feld("id").cloned().ok_or_else(|| "Console-Antwort: Arbeitsbereich ohne id".to_string());
        let standard = match liste.iter().find(|bereich| matches!(bereich.feld("name"), Some(JsonWert::Text(name)) if name == Self::STANDARD)) {
            Some(bereich) => kennung(bereich)?,
            None => JsonWert::Text(Self::OHNE.into()),
        };
        let (monat, _) = self.kosten(anfang, jetzt, Some("workspace_id"))?;
        let (heute, _) = self.kosten(tag, jetzt, Some("workspace_id"))?;
        let hinweis = self.hinweis();
        let tower = schluessel
            .iter()
            .find(|eintrag| !hinweis.is_empty() && matches!(eintrag.feld("partial_key_hint"), Some(JsonWert::Text(teil)) if Tresor::<Https, Chown>::gleich(&hinweis, teil)))
            .map(|eintrag| eintrag.feld("workspace_id").filter(|wert| KiKasse::wahr(wert)).cloned().unwrap_or_else(|| standard.clone()));
        let mut ergebnis = Vec::new();
        for bereich in liste {
            let id = kennung(bereich)?;
            let platz = if Self::selbe(&id, &standard) { JsonWert::Text(Self::OHNE.into()) } else { id.clone() };
            let im_monat = Self::posten(&monat, &platz);
            let ist_tower = tower.as_ref().is_some_and(|tower| Self::selbe(&id, tower));
            ergebnis.push(JsonWert::Tafel(vec![
                ("id".into(), id),
                ("name".into(), bereich.feld("name").cloned().unwrap_or_else(|| JsonWert::Text(String::new()))),
                ("tower".into(), JsonWert::Wahrheit(ist_tower)),
                ("kosten".into(), JsonWert::Komma(Projektliste::runden(im_monat.map_or(0.0, |posten| posten.1)))),
                ("heute".into(), JsonWert::Komma(Projektliste::runden(Self::posten(&heute, &platz).map_or(0.0, |posten| posten.1)))),
                ("anfragen".into(), JsonWert::Ganz(im_monat.map_or(0, |posten| posten.2).to_string())),
            ]));
        }
        Ok(ergebnis)
    }

    pub(crate) fn eintrag(id: JsonWert, name: JsonWert, hinweis: JsonWert, status: JsonWert, kosten: f64, anfragen: i64) -> JsonWert {
        JsonWert::Tafel(vec![
            ("id".into(), id),
            ("name".into(), name),
            ("hinweis".into(), hinweis),
            ("status".into(), status),
            ("kosten".into(), JsonWert::Komma(Projektliste::runden(kosten))),
            ("anfragen".into(), JsonWert::Ganz(anfragen.to_string())),
        ])
    }

    pub(crate) fn bericht(&self, jetzt: f64) -> Result<JsonWert, String> {
        let sekunde = if jetzt.is_finite() { (jetzt.floor() as i64).clamp(Uhr::ERSTE, Uhr::LETZTE - Self::STUNDE) } else { 0 };
        let heute_tag = Uhr::ortstag(sekunde);
        let monatsanfang = Uhr::monatsanfang(heute_tag);
        let ende = sekunde.div_euclid(Self::STUNDE) * Self::STUNDE + Self::STUNDE;
        let anfang = Uhr::mitternacht(monatsanfang);
        let tag = Uhr::mitternacht(heute_tag);
        let vorher = Uhr::mitternacht(Uhr::monatsanfang(monatsanfang - 1));
        let (mut schluesselkosten, stand) = self.kosten(anfang, ende, Some("api_key_id"))?;
        let (modelle, _) = self.kosten(anfang, ende, Some("model"))?;
        let (heute, _) = self.kosten(tag, ende, None)?;
        let (vormonat, _) = self.kosten(vorher, anfang, None)?;
        let roh = self.schluessel_liste()?;
        let bereiche = self.bereiche(anfang, tag, ende, &roh)?;
        let leer = || JsonWert::Text(String::new());
        let mut schluessel = Vec::new();
        for eintrag in &roh {
            if !matches!(eintrag, JsonWert::Tafel(_)) {
                return Err("Console-Antwort: Schlüssel ist keine Tafel".into());
            }
            let id = eintrag.feld("id").cloned().unwrap_or(JsonWert::Nichts);
            let stelle = if matches!(id, JsonWert::Nichts) { None } else { schluesselkosten.iter().position(|(kennung, _, _)| Self::selbe(kennung, &id)) };
            let (_, kosten, anfragen) = stelle.map_or((JsonWert::Nichts, 0.0, 0), |stelle| schluesselkosten.remove(stelle));
            let feld = |name: &str| eintrag.feld(name).cloned().unwrap_or_else(leer);
            schluessel.push(Self::eintrag(id, feld("name"), feld("partial_key_hint"), feld("status"), kosten, anfragen));
        }
        for (kennung, kosten, anfragen) in schluesselkosten {
            let name = if Self::selbe(&kennung, &JsonWert::Text(Self::OHNE.into())) { "ohne Schlüssel" } else { "gelöschter Schlüssel" };
            schluessel.push(Self::eintrag(kennung, JsonWert::Text(name.into()), leer(), leer(), kosten, anfragen));
        }
        let mut je_id: Vec<Posten> = Vec::new();
        for eintrag in &schluessel {
            let id = eintrag.feld("id").cloned().unwrap_or(JsonWert::Nichts);
            let kosten = KiKasse::zahl(eintrag.feld("kosten"));
            let anfragen = Self::anzahl(eintrag.feld("anfragen"))?;
            match je_id.iter_mut().find(|(vorhanden, _, _)| Self::selbe(vorhanden, &id)) {
                Some(posten) => {
                    posten.1 = kosten;
                    posten.2 = anfragen;
                }
                None => je_id.push((id, kosten, anfragen)),
            }
        }
        let monat = Self::summe(&je_id);
        let ganz = Self::summe(&self.kosten(anfang, ende, None)?.0);
        let monat = if ganz.0 > monat.0 { ganz } else { monat };
        let tower = bereiche.iter().find(|bereich| matches!(bereich.feld("tower"), Some(JsonWert::Wahrheit(true)))).cloned().unwrap_or(JsonWert::Nichts);
        let mut modellliste: Vec<Posten> = modelle.into_iter().map(|(name, kosten, anfragen)| (name, Projektliste::runden(kosten), anfragen)).collect();
        modellliste.sort_by(|links, rechts| (-links.1).partial_cmp(&-rechts.1).unwrap_or(std::cmp::Ordering::Equal));
        let modelle = modellliste
            .into_iter()
            .map(|(name, kosten, anfragen)| JsonWert::Tafel(vec![("name".into(), name), ("kosten".into(), JsonWert::Komma(kosten)), ("anfragen".into(), JsonWert::Ganz(anfragen.to_string()))]))
            .collect();
        Ok(JsonWert::Tafel(vec![
            ("zeit".into(), JsonWert::Komma(jetzt)),
            ("monat".into(), JsonWert::Text(Uhr::monattext(heute_tag))),
            ("bereiche".into(), JsonWert::Liste(bereiche)),
            ("tower".into(), tower),
            ("stand".into(), stand),
            ("gesamt".into(), JsonWert::Komma(monat.0)),
            ("anfragen".into(), JsonWert::Ganz(monat.1.to_string())),
            ("heute".into(), JsonWert::Komma(Self::summe(&heute).0)),
            ("vormonat".into(), JsonWert::Komma(Self::summe(&vormonat).0)),
            ("modelle".into(), JsonWert::Liste(modelle)),
            ("schluessel".into(), JsonWert::Liste(schluessel)),
            ("fehler".into(), JsonWert::Text(String::new())),
        ]))
    }

    pub(crate) fn abfragen(&self) -> Result<i32, String> {
        let beginn = Instant::now();
        let jetzt = (self.uhr)();
        let ergebnis = self.bericht(jetzt).unwrap_or_else(|fehler| {
            let fehler: String = fehler.chars().take(Self::FEHLERTEXT).collect();
            JsonWert::Tafel(vec![("zeit".into(), JsonWert::Komma(jetzt)), ("fehler".into(), JsonWert::Text(fehler))])
        });
        let ziel = self.ort(Ort::CONSOLE);
        JsonSchreiber::DATEI.ablegen_mit(&ziel, &ergebnis, Some(Self::RECHT)).map_err(|fehler| format!("{} nicht geschrieben: {fehler}", ziel.display()))?;
        let bericht = match ergebnis.feld("fehler") {
            Some(JsonWert::Text(fehler)) if !fehler.is_empty() => format!("gescheitert: {fehler}"),
            _ => format!(
                "Monat {} €, {} Anfragen",
                JsonSchreiber::ZEILE.text(ergebnis.feld("gesamt").unwrap_or(&JsonWert::Nichts)),
                JsonSchreiber::ZEILE.text(ergebnis.feld("anfragen").unwrap_or(&JsonWert::Nichts))
            ),
        };
        Self::log("abfragen", &[("wo", &ziel.to_string_lossy()), ("dauer", &format!("{:.1} s", beginn.elapsed().as_secs_f64())), ("ergebnis", &bericht)]);
        Ok(0)
    }
}

pub(crate) struct Startpaket {
    pub(crate) quelle: PathBuf,
    pub(crate) heim: PathBuf,
    pub(crate) root: fn() -> bool,
}

impl Part for Startpaket {
    type Level = Tier<3>;
    const NAME: &'static str = "Startpaket";
    const RULES: &'static [Rule<Self>] = &[
        Rule {
            text: "Die Quelle ist ein Startpaket mit CLAUDE.md, starter/ und Riegeln",
            holds: |paket| {
                paket.quelle.join("CLAUDE.md").is_file() && paket.quelle.join("starter").join("app.js").is_file() && paket.quelle.join(".claude").join("hooks").join("design-guard.sh").is_file()
            },
        },
        Rule { text: "Das Einrichten läuft als root, damit die KI ihre Gesetze nicht ändern kann", holds: |paket| (paket.root)() },
    ];
}

impl Domain for Startpaket {}

impl Startpaket {
    pub(crate) const TEXT: &'static [&'static str] = &["md", "sh", "js", "mjs", "css", "html", "py", "rs", "toml", "json", "webmanifest", "svg", "txt", "yml", "yaml"];
    pub(crate) const WEG: &'static [&'static str] = &["target", "node_modules", ".venv", "__pycache__", ".DS_Store", ".git", "*.db", "*.sqlite*"];
    pub(crate) const RIEGEL: &'static str = "/.claude/hooks/";
    pub(crate) const HERKUNFT: &'static str = "liegt zentral unter `";
    pub(crate) const SKRIPT: &'static str = "sh";
    pub(crate) const SPRACHE_MAC: &'static str = "en_US.UTF-8";
    pub(crate) const SPRACHE_TOWER: &'static str = "C.UTF-8";
    pub(crate) const ORDNERRECHT: u32 = 0o755;
    pub(crate) const SKRIPTRECHT: u32 = 0o755;
    pub(crate) const DATEIRECHT: u32 = 0o644;
    pub(crate) const HAKENZEIT: &'static str = "10";
    pub(crate) const STATUS: &'static str = "/proc/self/status";
    pub(crate) const TOWER: &'static str = concat!(
        "# TOWER-BETRIEB\n\n",
        "Gilt zusätzlich zu allen Gesetzen unten und geht bei Widerspruch vor.\n\n",
        "- Du arbeitest unbeaufsichtigt auf dem Tower, im Auftrag der Prüfstrecke. Niemand kann dir antworten: ",
        "keine Rückfragen, kein Dev-Server zum Zeigen, kein MVP zum Bestätigen. Wo die Gesetze „vorher fragen“ ",
        "oder „Optionen vorlegen“ verlangen, wählst du die Empfehlung und schreibst Wahl und Grund in deinen ",
        "Bericht.\n",
        "- Du committest, pushst und veröffentlichst nie. Das macht allein das feste Programm des Towers, erst ",
        "nachdem Format, Clippy, Tests, Miri und Fuzz grün sind.\n",
        "- QND und BIN WEG gibt es hier nicht. Es gilt immer der vollständige, professionelle Ausbau.\n",
        "- Das Startpaket liegt unter `/srv/pruef/claude`. Jeder Verweis auf `STARTUP.md`, `ORDNUNG.md`, ",
        "`DESIGN.md`, `DEPS.md`, `starter/` und die Riegel meint die Dateien dort. Die Erfahrungen des Nutzers ",
        "stehen in `/srv/pruef/claude/tasks/lessons.md`: Lies sie, bevor du baust, und wende sie an.\n",
        "- Die Entwicklungsumgebung ist hier Linux (Ubuntu), nicht macOS. Werkzeuge und Package-Manager-Gesetz ",
        "gelten trotzdem. Vorhanden: Rust über rustup (cargo, clippy, rustfmt, Miri), Python 3.14 mit uv und ",
        "pyright, Node 24.20.0 über NVM mit pnpm 11.24.0, Playwright mit Chromium Headless für Oberflächentests ",
        "(nur headless, nie ein sichtbares Fenster). Die Projektsprache steht am Anfang jedes Auftrags.\n",
        "- Gibt es im Projekt eine eigene `CLAUDE.md`, gilt sie für das Projekt; diese Gesetze gelten darüber.\n\n",
        "---\n\n",
    );

    pub(crate) fn neu(quelle: PathBuf) -> Self {
        Self::mit(quelle, PathBuf::from(Ort::PRUEF), Self::als_root)
    }

    pub(crate) fn mit(quelle: PathBuf, heim: PathBuf, root: fn() -> bool) -> Self {
        Self { quelle, heim, root }
    }

    pub(crate) fn als_root() -> bool {
        fs::read_to_string(Self::STATUS).ok().and_then(|text| Self::effektiv(&text)) == Some(0)
    }

    pub(crate) fn effektiv(status: &str) -> Option<u32> {
        let zeile = status.lines().find_map(|zeile| zeile.strip_prefix("Uid:"))?;
        zeile.split_whitespace().nth(1)?.parse().ok()
    }

    pub(crate) fn ziel(&self) -> PathBuf {
        self.heim.join("claude")
    }

    pub(crate) fn konfig(&self) -> PathBuf {
        self.heim.join(".claude")
    }

    pub(crate) fn herkunft(text: &str) -> String {
        let mut rest = text;
        while let Some(stelle) = rest.find(Self::HERKUNFT) {
            rest = &rest[stelle + Self::HERKUNFT.len()..];
            if let Some(ende) = rest.find('`').filter(|ende| *ende > 0) {
                return rest[..ende].trim_end_matches('/').to_string();
            }
        }
        String::new()
    }

    pub(crate) fn weg(name: &OsStr) -> bool {
        let name = name.to_string_lossy();
        Self::WEG.iter().any(|muster| Projekt::passt(&name, muster))
    }

    pub(crate) fn anpassen(&self, datei: &Path, roh: &[u8], herkunft: &str) -> Option<String> {
        let endung = datei.extension().and_then(OsStr::to_str)?;
        if !Self::TEXT.contains(&endung) {
            return None;
        }
        let text = String::from_utf8_lossy(roh);
        let mut angepasst = if herkunft.is_empty() { text.to_string() } else { text.replace(herkunft, &self.ziel().to_string_lossy()) };
        if endung == Self::SKRIPT {
            angepasst = angepasst.replace(Self::SPRACHE_MAC, Self::SPRACHE_TOWER);
        }
        (angepasst != text).then_some(angepasst)
    }

    pub(crate) fn zeiten(quelle: &fs::Metadata, ziel: &Path) -> io::Result<()> {
        let zeiten = fs::FileTimes::new().set_accessed(quelle.accessed()?).set_modified(quelle.modified()?);
        fs::File::open(ziel)?.set_times(zeiten)
    }

    pub(crate) fn kopieren(&self, von: &Path, nach: &Path, herkunft: &str) -> io::Result<usize> {
        fs::create_dir(nach)?;
        let mut eintraege: Vec<fs::DirEntry> = fs::read_dir(von)?.collect::<io::Result<_>>()?;
        eintraege.sort_by_key(fs::DirEntry::file_name);
        let mut dateien = 0;
        for eintrag in eintraege {
            if Self::weg(&eintrag.file_name()) {
                continue;
            }
            let quelle = eintrag.path();
            let ziel = nach.join(eintrag.file_name());
            let art = eintrag.file_type()?;
            if art.is_symlink() {
                Self::log("ausgelassen", &[("wo", &quelle.to_string_lossy()), ("ergebnis", "Verweis wird nicht kopiert")]);
            } else if art.is_dir() {
                dateien += self.kopieren(&quelle, &ziel, herkunft)?;
            } else if art.is_file() {
                let roh = fs::read(&quelle)?;
                let angepasst = self.anpassen(&quelle, &roh, herkunft);
                fs::write(&ziel, angepasst.as_ref().map_or(roh.as_slice(), String::as_bytes))?;
                let skript = ziel.extension() == Some(OsStr::new(Self::SKRIPT));
                fs::set_permissions(&ziel, fs::Permissions::from_mode(if skript { Self::SKRIPTRECHT } else { Self::DATEIRECHT }))?;
                if angepasst.is_none() {
                    Self::zeiten(&eintrag.metadata()?, &ziel)?;
                }
                dateien += 1;
            }
        }
        fs::set_permissions(nach, fs::Permissions::from_mode(Self::ORDNERRECHT))?;
        Self::zeiten(&fs::metadata(von)?, nach)?;
        Ok(dateien)
    }

    pub(crate) fn riegel(ziel: &Path) -> JsonWert {
        let pfad = format!("{}{}", ziel.to_string_lossy(), Self::RIEGEL);
        let haken = |befehl: &str| {
            JsonWert::Tafel(vec![
                ("type".into(), JsonWert::Text("command".into())),
                ("command".into(), JsonWert::Text(format!("{pfad}{befehl}"))),
                ("timeout".into(), JsonWert::Ganz(Self::HAKENZEIT.into())),
            ])
        };
        let gruppe = |matcher: Option<&str>, haken: Vec<JsonWert>| {
            let mut paare = matcher.map(|matcher| vec![("matcher".to_string(), JsonWert::Text(matcher.into()))]).unwrap_or_default();
            paare.push(("hooks".into(), JsonWert::Liste(haken)));
            JsonWert::Tafel(paare)
        };
        JsonWert::Tafel(vec![(
            "hooks".into(),
            JsonWert::Tafel(vec![
                ("SessionStart".into(), JsonWert::Liste(vec![gruppe(None, vec![haken("design-guard.sh session")])])),
                (
                    "PreToolUse".into(),
                    JsonWert::Liste(vec![
                        gruppe(Some("Bash"), vec![haken("shell-guard.sh"), haken("design-guard.sh bash")]),
                        gruppe(Some("Write|Edit|NotebookEdit|MultiEdit"), vec![haken("design-guard.sh write")]),
                    ]),
                ),
            ]),
        )])
    }

    pub(crate) fn schreiben(ziel: &Path, inhalt: &str) -> io::Result<()> {
        let mut name = ziel.file_name().map(OsStr::to_os_string).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Ziel ohne Dateinamen"))?;
        name.push(".neu");
        let zwischen = ziel.with_file_name(name);
        fs::write(&zwischen, inhalt)?;
        fs::set_permissions(&zwischen, fs::Permissions::from_mode(Self::DATEIRECHT))?;
        fs::rename(&zwischen, ziel)
    }

    pub(crate) fn austauschen(&self, herkunft: &str) -> io::Result<usize> {
        let ziel = self.ziel();
        let neu = self.heim.join("claude.neu");
        let alt = self.heim.join("claude.alt");
        for ordner in [&neu, &alt] {
            let _ = fs::remove_dir_all(ordner);
        }
        let dateien = match self.kopieren(&self.quelle, &neu, herkunft) {
            Ok(dateien) => dateien,
            Err(fehler) => {
                let _ = fs::remove_dir_all(&neu);
                return Err(fehler);
            }
        };
        if ziel.exists() {
            fs::rename(&ziel, &alt)?;
        }
        fs::rename(&neu, &ziel)?;
        let _ = fs::remove_dir_all(&alt);
        Ok(dateien)
    }

    pub(crate) fn einrichten(&self, aus: &mut dyn io::Write) -> Result<i32, String> {
        let beginn = Instant::now();
        let wo = self.quelle.to_string_lossy().into_owned();
        let gebrochen = self.broken();
        if !gebrochen.is_empty() {
            let grund = gebrochen.join("; ");
            Self::log("einrichten", &[("wo", &wo), ("dauer", "0.0 s"), ("ergebnis", &format!("abgelehnt: {grund}"))]);
            writeln!(aus, "{grund}").map_err(|fehler| format!("Ausgabe nicht möglich: {fehler}"))?;
            return Ok(2);
        }
        let ergebnis = self.ausfuehren();
        let bericht = match &ergebnis {
            Ok(dateien) => format!("Startpaket eingerichtet: {dateien} Dateien, Gesetze und Riegel für die KI aktiv"),
            Err(fehler) => format!("gescheitert: {fehler}"),
        };
        Self::log("einrichten", &[("wo", &wo), ("dauer", &format!("{:.1} s", beginn.elapsed().as_secs_f64())), ("ergebnis", &bericht)]);
        ergebnis.map_err(|fehler| format!("Startpaket aus {wo} nicht eingerichtet: {fehler}"))?;
        writeln!(aus, "{bericht}").map_err(|fehler| format!("Ausgabe nicht möglich: {fehler}"))?;
        Ok(0)
    }

    pub(crate) fn ausfuehren(&self) -> io::Result<usize> {
        let herkunft = Self::herkunft(&String::from_utf8_lossy(&fs::read(self.quelle.join("CLAUDE.md"))?));
        let dateien = self.austauschen(&herkunft)?;
        let konfig = self.konfig();
        if let Err(fehler) = fs::create_dir(&konfig)
            && !(fehler.kind() == io::ErrorKind::AlreadyExists && konfig.is_dir())
        {
            return Err(fehler);
        }
        let gesetze = fs::read_to_string(self.ziel().join("CLAUDE.md"))?;
        Self::schreiben(&konfig.join("CLAUDE.md"), &format!("{}{gesetze}", Self::TOWER))?;
        Self::schreiben(&konfig.join("settings.json"), &JsonSchreiber::DATEI.text(&Self::riegel(&self.ziel())))?;
        Ok(dateien)
    }
}

pub(crate) struct Tower<P: Prozess = Prozesse> {
    pub(crate) wurzel: PathBuf,
    pub(crate) dienste: Vec<(String, String)>,
    pub(crate) prozess: P,
}

impl<P: Prozess> Part for Tower<P> {
    type Level = Tier<3>;
    const NAME: &'static str = "Tower";
}

impl<P: Prozess> Domain for Tower<P> {}

impl Tower {
    #[cfg_attr(not(test), expect(dead_code))]
    pub(crate) fn neu() -> Self {
        Self::mit(PathBuf::from("/"), &Einstellungen::laden(), Prozesse)
    }
}

impl<P: Prozess> Tower<P> {
    pub(crate) const DIENSTE: &'static [(&'static str, &'static str)] = &[
        ("pruef-lauf.timer", "Prüfstrecke"),
        ("pruef-nacharbeit.path", "Nacharbeit"),
        ("freigabe.path", "Briefträger"),
        ("tresor.path", "Tresor"),
        ("console.timer", "Console-Abfrage"),
        ("pruef-seite.service", "Diese Seite"),
        ("werft-update.path", "Selbst-Update"),
        ("werft-vorschau-bau.path", "Vorschau"),
    ];
    pub(crate) const FUEHLER: &'static [&'static str] = &["k10temp", "coretemp", "zenpower"];
    pub(crate) const TAETIGKEITEN: &'static [(&'static str, &'static str)] = &[
        ("strecke.py lauf", "Prüflauf aller Projekte"),
        ("strecke.py nacharbeit", "Nacharbeit nach einer Ablehnung"),
        ("claude -p", "KI {modell} arbeitet{ort}"),
        ("pruefung.py", "Teststeuerung läuft{ort}"),
        ("miri", "Miri prüft{ort}"),
        ("fuzz", "Fuzzing läuft{ort}"),
        ("cargo test", "Tests laufen{ort}"),
        ("clippy", "Clippy läuft{ort}"),
    ];
    pub(crate) const MODELL: &'static str = "--model ";
    pub(crate) const UNBEKANNT: &'static str = "unbekannt";
    pub(crate) const BENUTZER: &'static str = "pruef";
    pub(crate) const TIMER: &'static str = "pruef-lauf.timer";
    pub(crate) const ZEIT: Duration = Duration::from_secs(5);
    pub(crate) const KIB: u64 = 1_024;
    pub(crate) const TAUSEND: f64 = 1_000.0;

    pub(crate) fn mit(wurzel: PathBuf, einstellungen: &Einstellungen, prozess: P) -> Self {
        let mut dienste: Vec<(String, String)> = Self::DIENSTE.iter().map(|(einheit, titel)| ((*einheit).to_string(), (*titel).to_string())).collect();
        if let Some(JsonWert::Liste(zusaetzlich)) = einstellungen.wert("dienste") {
            for eintrag in zusaetzlich {
                match eintrag {
                    JsonWert::Liste(paar) if paar.len() == 2 => dienste.push((Console::<Https>::text(&paar[0]), Console::<Https>::text(&paar[1]))),
                    anders => Self::log("dienst_ungueltig", &[("wo", Ort::EINSTELLUNGEN), ("ergebnis", &JsonSchreiber::ZEILE.text(anders))]),
                }
            }
        }
        Self { wurzel, dienste, prozess }
    }

    pub(crate) fn ort(&self, fest: &str) -> PathBuf {
        self.wurzel.join(fest.trim_start_matches('/'))
    }

    pub(crate) fn lesen(&self, fest: &str) -> Result<String, String> {
        let pfad = self.ort(fest);
        fs::read(&pfad).map(|roh| String::from_utf8_lossy(&roh).into_owned()).map_err(|fehler| format!("{} nicht lesbar: {fehler}", pfad.display()))
    }

    pub(crate) fn speicher(text: &str) -> Result<Vec<(String, u64)>, String> {
        text.lines()
            .map(|zeile| {
                let (schluessel, rest) = zeile.split_once(':').unwrap_or((zeile, ""));
                let zahl: i64 = rest.split_whitespace().next().ok_or_else(|| format!("meminfo: Zeile ohne Wert: {zeile}"))?.parse().map_err(|_| format!("meminfo: kein Wert in {zeile}"))?;
                let bytes = u64::try_from(zahl).ok().and_then(|zahl| zahl.checked_mul(Self::KIB)).ok_or_else(|| format!("meminfo: Wert außerhalb des Bereichs in {zeile}"))?;
                Ok((schluessel.to_string(), bytes))
            })
            .collect()
    }

    pub(crate) fn erstes(text: &str, datei: &str) -> Result<String, String> {
        text.split_whitespace().next().map(str::to_string).ok_or_else(|| format!("{datei} ist leer"))
    }

    pub(crate) fn kerne(text: &str) -> Option<u64> {
        let text = text.trim();
        if text.is_empty() {
            return None;
        }
        text.split(',').try_fold(0_u64, |summe, teil| {
            let (von, bis) = teil.split_once('-').unwrap_or((teil, teil));
            let (von, bis): (u64, u64) = (von.parse().ok()?, bis.parse().ok()?);
            summe.checked_add(bis.checked_sub(von)?.checked_add(1)?)
        })
    }

    pub(crate) fn platten(text: &str) -> Result<[(u64, u64); 2], String> {
        let mut zeilen = text.lines().skip(1).map(|zeile| {
            let mut teile = zeile.split_whitespace().map(str::parse::<u64>);
            match (teile.next(), teile.next(), teile.next()) {
                (Some(Ok(gesamt)), Some(Ok(frei)), None) => Ok((frei, gesamt)),
                _ => Err(format!("df: unlesbare Zeile: {zeile}")),
            }
        });
        let daten = zeilen.next().ok_or("df: Zeile für /srv fehlt")??;
        let system = zeilen.next().ok_or("df: Zeile für / fehlt")??;
        Ok([daten, system])
    }

    pub(crate) fn zahlen(&self) -> Result<JsonWert, String> {
        let speicher = Self::speicher(&self.lesen("/proc/meminfo")?)?;
        let wert = |name: &str| speicher.iter().rev().find(|(schluessel, _)| schluessel == name).map_or(0, |(_, wert)| *wert);
        let laeuft: f64 = Self::erstes(&self.lesen("/proc/uptime")?, "uptime")?.parse().map_err(|_| "uptime: keine Zahl".to_string())?;
        let last = Self::erstes(&self.lesen("/proc/loadavg")?, "loadavg")?;
        let kerne =
            self.lesen("/sys/devices/system/cpu/online").ok().and_then(|text| Self::kerne(&text)).or_else(|| std::thread::available_parallelism().ok().and_then(|zahl| u64::try_from(zahl.get()).ok()));
        let df = Befehl::neu([OsString::from("df"), "-B1".into(), "--output=size,avail".into(), self.ort("/srv").into_os_string(), self.ort("/").into_os_string()]).mit_zeit(Self::ZEIT);
        let [daten, system] = Self::platten(&df.ausfuehren(&self.prozess).map_err(|fehler| fehler.to_string())?)?;
        let ganz = |zahl: u64| JsonWert::Ganz(zahl.to_string());
        Ok(JsonWert::Tafel(vec![
            ("laeuft".into(), JsonWert::Komma(laeuft)),
            ("last".into(), JsonWert::Text(last)),
            ("kerne".into(), kerne.map_or(JsonWert::Nichts, ganz)),
            ("ram_frei".into(), ganz(wert("MemAvailable"))),
            ("ram_gesamt".into(), ganz(wert("MemTotal"))),
            ("daten_frei".into(), ganz(daten.0)),
            ("daten_gesamt".into(), ganz(daten.1)),
            ("ssd_frei".into(), ganz(system.0)),
            ("ssd_gesamt".into(), ganz(system.1)),
            ("temp".into(), self.temperatur().map_or(JsonWert::Nichts, JsonWert::Komma)),
        ]))
    }

    pub(crate) fn temperatur(&self) -> Option<f64> {
        let mut ordner: Vec<PathBuf> =
            fs::read_dir(self.ort("/sys/class/hwmon")).ok()?.flatten().filter(|eintrag| eintrag.file_name().to_string_lossy().starts_with("hwmon")).map(|eintrag| eintrag.path()).collect();
        ordner.sort();
        ordner.iter().find_map(|ordner| {
            let name = fs::read_to_string(ordner.join("name")).ok()?;
            if !Self::FUEHLER.contains(&name.trim()) {
                return None;
            }
            let wert: i64 = fs::read_to_string(ordner.join("temp1_input")).ok()?.trim().parse().ok()?;
            Some(wert as f64 / Self::TAUSEND)
        })
    }

    pub(crate) fn dienste(&self) -> JsonWert {
        let befehl = Befehl::neu(["systemctl", "is-active"].into_iter().map(str::to_string).chain(self.dienste.iter().map(|(einheit, _)| einheit.clone()))).mit_zeit(Self::ZEIT);
        let antwort = befehl.roh(&self.prozess).map(|ausgabe| ausgabe.aus).unwrap_or_default();
        let mut zustaende = antwort.split_whitespace().map(str::to_string);
        JsonWert::Liste(
            self.dienste.iter().map(|(_, titel)| JsonWert::Liste(vec![JsonWert::Text(titel.clone()), JsonWert::Text(zustaende.next().unwrap_or_else(|| Self::UNBEKANNT.to_string()))])).collect(),
        )
    }

    pub(crate) fn wort(text: &str, vor: &str, zeichen: fn(char) -> bool) -> Option<String> {
        let mut rest = text;
        while let Some(stelle) = rest.find(vor) {
            rest = &rest[stelle + vor.len()..];
            let wort: String = rest.chars().take_while(|einzeln| zeichen(*einzeln)).collect();
            if !wort.is_empty() {
                return Some(wort);
            }
        }
        None
    }

    pub(crate) fn gross(wort: &str) -> String {
        let mut zeichen = wort.chars();
        zeichen.next().map_or_else(String::new, |erstes| erstes.to_uppercase().chain(zeichen.flat_map(char::to_lowercase)).collect())
    }

    pub(crate) fn taetigkeiten(text: &str) -> Vec<(String, u64)> {
        let kopie = format!("{}/", Ort::KI);
        let mut gefunden: Vec<(String, u64)> = Vec::new();
        for zeile in text.lines() {
            let (sekunden, befehl) = zeile.trim().split_once(' ').unwrap_or((zeile.trim(), ""));
            let Some((_, vorlage)) = Self::TAETIGKEITEN.iter().find(|(muster, _)| befehl.contains(muster)) else { continue };
            let modell = Self::wort(befehl, Self::MODELL, |zeichen| zeichen.is_alphanumeric() || zeichen == '_').map(|modell| Self::gross(&modell)).unwrap_or_default();
            let ort =
                Self::wort(befehl, &kopie, |zeichen| zeichen.is_ascii_lowercase() || zeichen.is_ascii_digit() || zeichen == '-').map(|kopie| format!(" in der Kopie {kopie}")).unwrap_or_default();
            let was = vorlage.replace("{modell}", &modell).replace("{ort}", &ort);
            let zeit = if !sekunden.is_empty() && sekunden.bytes().all(|zeichen| zeichen.is_ascii_digit()) { sekunden.parse().unwrap_or(u64::MAX) } else { 0 };
            match gefunden.iter_mut().find(|(bekannt, _)| *bekannt == was) {
                Some(eintrag) => eintrag.1 = eintrag.1.max(zeit),
                None => gefunden.push((was, zeit)),
            }
        }
        gefunden
    }

    pub(crate) fn arbeit(&self) -> JsonWert {
        let befehl = Befehl::neu(["ps", "-u", Self::BENUTZER, "-o", "etimes=,args="]).mit_zeit(Self::ZEIT);
        let Ok(ausgabe) = befehl.roh(&self.prozess) else { return JsonWert::Liste(Vec::new()) };
        JsonWert::Liste(
            Self::taetigkeiten(&ausgabe.aus)
                .into_iter()
                .map(|(was, sekunden)| JsonWert::Tafel(vec![("was".into(), JsonWert::Text(was)), ("sekunden".into(), JsonWert::Ganz(sekunden.to_string()))]))
                .collect(),
        )
    }

    pub(crate) fn zeitpunkt(text: &str) -> Option<f64> {
        let wert = text.trim().trim_start_matches('@');
        let ziffern = wert.replace('.', "");
        if ziffern.is_empty() || !ziffern.bytes().all(|zeichen| zeichen.is_ascii_digit()) {
            return None;
        }
        wert.parse().ok()
    }

    pub(crate) fn naechster_lauf(&self) -> Option<f64> {
        let befehl = Befehl::neu(["systemctl", "show", Self::TIMER, "-p", "NextElapseUSecRealtime", "--value", "--timestamp=unix"]).mit_zeit(Self::ZEIT);
        befehl.roh(&self.prozess).ok().and_then(|ausgabe| Self::zeitpunkt(&ausgabe.aus))
    }
}

pub(crate) struct Vorschaubrief {
    pub(crate) root: bool,
    pub(crate) bekannt: bool,
    pub(crate) repo: bool,
    pub(crate) selbst: bool,
}

impl Part for Vorschaubrief {
    type Level = Tier<3>;
    const NAME: &'static str = "Vorschaubrief";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Das Einspielen läuft als root", holds: |brief| brief.root },
        Rule { text: "Der Brief nennt ein Projekt mit GitHub-Repo", holds: |brief| brief.bekannt && brief.repo && !brief.selbst },
    ];
}

impl Domain for Vorschaubrief {}

impl Vorschaubrief {
    pub(crate) fn aus(projekt: &Projekt, root: bool) -> Self {
        Self { root, bekannt: projekt.bekannt, repo: projekt.repo().is_some(), selbst: projekt.selbst() }
    }
}

pub(crate) struct Vorschau<P: Prozess = Prozesse, A: Anfrage = Https> {
    pub(crate) wurzel: PathBuf,
    pub(crate) aufruf: String,
    pub(crate) gesperrt: Vec<String>,
    pub(crate) tagebuch: Option<Tagebuch>,
    pub(crate) prozess: P,
    pub(crate) anfrage: A,
    pub(crate) uhr: fn() -> f64,
    pub(crate) root: fn() -> bool,
    pub(crate) warten: Duration,
    pub(crate) nochmal: Duration,
    pub(crate) takt: Duration,
}

impl<P: Prozess, A: Anfrage> Part for Vorschau<P, A> {
    type Level = Tier<3>;
    const NAME: &'static str = "Vorschau";
}

impl<P: Prozess, A: Anfrage> Domain for Vorschau<P, A> {}

impl Vorschau {
    pub(crate) fn neu() -> Self {
        let programm = env::current_exe().unwrap_or_else(|_| Path::new(Ort::PROGRAMM).join("werft"));
        let tagebuch = Ort::umgebung().ok().map(|ort| Tagebuch::fuer(&ort));
        Self::mit(PathBuf::from("/"), &Einstellungen::laden(), programm.to_string_lossy().into_owned(), tagebuch, Prozesse, Https)
    }
}

impl<P: Prozess, A: Anfrage> Vorschau<P, A> {
    pub(crate) const PORTE: std::ops::RangeInclusive<u16> = 9001..=9020;
    pub(crate) const BENUTZER: &'static str = "vorschau";
    pub(crate) const CODE: &'static str = "/srv/vorschau/projekte";
    pub(crate) const DATEN: &'static str = "/srv/vorschau/daten";
    pub(crate) const EINHEIT: &'static str = "/etc/systemd/system/werft-vorschau@.service";
    pub(crate) const WARTEN: Duration = Duration::from_secs(90);
    pub(crate) const TAKT: Duration = Duration::from_secs(1);
    pub(crate) const VERSUCH: Duration = Duration::from_secs(5);
    pub(crate) const NOCHMAL: Duration = Duration::from_secs(3);
    pub(crate) const BAUZEIT: Duration = Duration::from_secs(1800);
    pub(crate) const KLONZEIT: Duration = Duration::from_secs(600);
    pub(crate) const KURZ: Duration = Duration::from_secs(60);
    pub(crate) const DIENSTZEIT: Duration = Duration::from_secs(120);
    pub(crate) const MELDUNG: usize = 800;
    pub(crate) const VERMERK: usize = 600;
    pub(crate) const STANDRECHT: u32 = 0o644;
    pub(crate) const ORDNERRECHT: u32 = 0o755;
    pub(crate) const UMGEBUNG: &'static [(&'static str, &'static str)] =
        &[("HOME", "/srv/vorschau"), ("LANG", "C.UTF-8"), ("TMPDIR", "/tmp"), ("PATH", "/srv/vorschau/.cargo/bin:/srv/vorschau/.local/bin:/usr/local/bin:/usr/bin:/bin")];
    pub(crate) const SCHUTZ_VORN: &'static [&'static str] = &[
        "NoNewPrivileges=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectControlGroups=yes",
        "RestrictSUIDSGID=yes",
        "LockPersonality=yes",
    ];
    pub(crate) const SCHUTZ_HINTEN: &'static [&'static str] = &["MemoryMax=8G", "TasksMax=1024", "CPUQuota=800%"];
    pub(crate) const UNZUGAENGLICH: &'static [&'static str] = &[Ort::PRUEF, Ort::FREIGABEHEIM, Ort::SEITENHEIM, Ort::AUFTRAG];
    pub(crate) const STATISCH: &'static str = "python3";

    pub(crate) fn mit(wurzel: PathBuf, einstellungen: &Einstellungen, aufruf: String, tagebuch: Option<Tagebuch>, prozess: P, anfrage: A) -> Self {
        let gesperrt = match einstellungen.wert("gesperrt") {
            Some(JsonWert::Liste(pfade)) => pfade.iter().map(|pfad| Projektliste::wort(Some(pfad))).collect(),
            _ => Vec::new(),
        };
        Self { wurzel, aufruf, gesperrt, tagebuch, prozess, anfrage, uhr: Uhr::jetzt, root: Startpaket::als_root, warten: Self::WARTEN, nochmal: Self::NOCHMAL, takt: Self::TAKT }
    }

    pub(crate) fn ort(&self, fest: &str) -> PathBuf {
        self.wurzel.join(fest.trim_start_matches('/'))
    }

    pub(crate) fn dienstname(kennung: &str) -> String {
        format!("werft-vorschau@{kennung}.service")
    }

    pub(crate) fn dauer(beginn: Instant) -> String {
        format!("{:.1} s", beginn.elapsed().as_secs_f64())
    }

    pub(crate) fn schutz(&self) -> Vec<String> {
        let mut schutz: Vec<String> = Self::SCHUTZ_VORN.iter().map(|zeile| (*zeile).to_string()).collect();
        schutz.push(format!("ReadWritePaths={}", Ort::VORSCHAU));
        let gesperrt: Vec<String> = self.gesperrt.iter().map(|pfad| format!("-{pfad}")).collect();
        schutz.push(format!("InaccessiblePaths={} {}", Self::UNZUGAENGLICH.join(" "), gesperrt.join(" ")));
        schutz.push(format!("ReadOnlyPaths={}", Path::new(Ort::VORSCHAUSTAND).parent().unwrap_or(Path::new(Ort::VORSCHAU)).display()));
        schutz.extend(Self::SCHUTZ_HINTEN.iter().map(|zeile| (*zeile).to_string()));
        schutz
    }

    pub(crate) fn einheit(&self) -> String {
        let mut zeilen: Vec<String> = ["[Unit]", "Description=Werft: Vorschau von %i", "After=network-online.target", "", "[Service]"].into_iter().map(str::to_string).collect();
        zeilen.push(format!("User={}", Self::BENUTZER));
        zeilen.push(format!("Group={}", Self::BENUTZER));
        zeilen.extend(Self::UMGEBUNG.iter().map(|(name, wert)| format!("Environment={name}={wert}")));
        zeilen.push(format!("ExecStart={} zeigen %i", self.aufruf));
        zeilen.extend(["Restart=on-failure", "RestartSec=5"].into_iter().map(str::to_string));
        zeilen.extend(self.schutz());
        zeilen.extend(["", "[Install]", "WantedBy=multi-user.target", ""].into_iter().map(str::to_string));
        zeilen.join("\n")
    }

    pub(crate) fn stand(&self) -> Vec<(String, JsonWert)> {
        JsonLeser::datei_tafel::<Self>(&self.ort(Ort::VORSCHAUSTAND)).unwrap_or_default()
    }

    pub(crate) fn eintrag(&self, kennung: &str) -> Option<JsonWert> {
        self.stand().into_iter().find(|(name, _)| name == kennung).map(|(_, eintrag)| eintrag).filter(|eintrag| matches!(eintrag, JsonWert::Tafel(_)))
    }

    pub(crate) fn ablegen(&self, stand: Vec<(String, JsonWert)>) -> io::Result<()> {
        let datei = self.ort(Ort::VORSCHAUSTAND);
        if let Some(eltern) = datei.parent() {
            match std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), Self::ORDNERRECHT).create(eltern) {
                Err(fehler) if fehler.kind() != io::ErrorKind::AlreadyExists => return Err(fehler),
                _ => {}
            }
        }
        JsonSchreiber::DATEI.ablegen_mit(&datei, &JsonWert::Tafel(stand), Some(Self::STANDRECHT))
    }

    pub(crate) fn merken(&self, kennung: &str, felder: Vec<(&str, JsonWert)>) -> io::Result<()> {
        let mut stand = self.stand();
        let mut eintrag = match stand.iter().find(|(name, _)| name == kennung) {
            Some((_, JsonWert::Tafel(paare))) => JsonWert::Tafel(paare.clone()),
            _ => JsonWert::Tafel(Vec::new()),
        };
        for (name, wert) in felder {
            eintrag.setzen(name, wert);
        }
        eintrag.setzen("zeit", JsonWert::Komma((self.uhr)()));
        match stand.iter_mut().find(|(name, _)| name == kennung) {
            Some(paar) => paar.1 = eintrag,
            None => stand.push((kennung.to_string(), eintrag)),
        }
        self.ablegen(stand)
    }

    pub(crate) fn vergessen(&self, kennung: &str) -> io::Result<()> {
        let mut stand = self.stand();
        stand.retain(|(name, _)| name != kennung);
        self.ablegen(stand)
    }

    pub(crate) fn portwert(wert: Option<&JsonWert>) -> Option<u16> {
        match wert {
            Some(JsonWert::Ganz(ziffern)) => ziffern.parse().ok(),
            _ => None,
        }
    }

    pub(crate) fn belegt(wert: Option<&JsonWert>) -> Option<f64> {
        match wert {
            Some(JsonWert::Ganz(ziffern)) => ziffern.parse().ok(),
            Some(JsonWert::Komma(zahl)) => Some(*zahl),
            _ => None,
        }
    }

    pub(crate) fn port(&self, kennung: &str) -> Result<u16, String> {
        let stand = self.stand();
        let eigener = stand.iter().find(|(name, _)| name == kennung).and_then(|(_, eintrag)| Self::portwert(eintrag.feld("port")));
        if let Some(port) = eigener.filter(|port| Self::PORTE.contains(port)) {
            return Ok(port);
        }
        let belegt: Vec<f64> = stand.iter().filter_map(|(_, eintrag)| Self::belegt(eintrag.feld("port"))).collect();
        Self::PORTE.clone().find(|port| !belegt.contains(&f64::from(*port))).ok_or_else(|| format!("Alle {} Vorschau-Ports sind belegt", Self::PORTE.len()))
    }

    pub(crate) fn art(ordner: &Path) -> Option<&'static str> {
        if ordner.join("Cargo.toml").is_file() && ordner.join("src").join("main.rs").is_file() {
            return Some("rust");
        }
        if ordner.join("pyproject.toml").is_file() && ordner.join("main.py").is_file() {
            return Some("python");
        }
        if ordner.join("static").join("index.html").is_file() || ordner.join("index.html").is_file() {
            return Some("statisch");
        }
        None
    }

    pub(crate) fn programm(ordner: &Path) -> Result<String, String> {
        let fehlt = || "Cargo.toml nennt kein Paket, das sich starten lässt".to_string();
        let text = fs::read_to_string(ordner.join("Cargo.toml")).map_err(|_| fehlt())?;
        let manifest = TomlLeser::lesen(&text).map_err(|_| fehlt())?;
        manifest.feld("package").and_then(|paket| paket.feld("name")).map(|name| Projektliste::wort(Some(name))).ok_or_else(fehlt)
    }

    pub(crate) fn finden(programm: &str) -> String {
        if programm.contains('/') {
            return programm.to_string();
        }
        let pfad = Self::UMGEBUNG.iter().find(|(name, _)| *name == "PATH").map_or("", |(_, wert)| *wert);
        pfad.split(':')
            .map(|ordner| Path::new(if ordner.is_empty() { "." } else { ordner }).join(programm))
            .find(|kandidat| fs::metadata(kandidat).is_ok_and(|art| art.is_file() && art.permissions().mode() & 0o111 != 0))
            .map_or_else(|| programm.to_string(), |kandidat| kandidat.to_string_lossy().into_owned())
    }

    pub(crate) fn ende(text: &str, laenge: usize) -> String {
        let text = text.trim_matches(Projektliste::leer);
        let zahl = text.chars().count();
        text.chars().skip(zahl.saturating_sub(laenge)).collect()
    }

    pub(crate) fn als(&self, befehl: &[OsString], ordner: &Path, zeit: Duration) -> Result<String, String> {
        let kopf = befehl.iter().take(3).map(|teil| teil.to_string_lossy()).collect::<Vec<_>>().join(" ");
        let (programm, rest) = befehl.split_first().ok_or_else(|| "Kein Befehl zum Ausführen".to_string())?;
        let mut argumente: Vec<OsString> = ["systemd-run", "--quiet", "--wait", "--pipe", "--collect"].into_iter().map(OsString::from).collect();
        argumente.push(format!("--uid={}", Self::BENUTZER).into());
        argumente.push(format!("--gid={}", Self::BENUTZER).into());
        let mut arbeitsordner = OsString::from("--working-directory=");
        arbeitsordner.push(ordner);
        argumente.push(arbeitsordner);
        argumente.extend(self.schutz().into_iter().map(|zeile| OsString::from(format!("--property={zeile}"))));
        argumente.extend(Self::UMGEBUNG.iter().map(|(name, wert)| OsString::from(format!("--setenv={name}={wert}"))));
        argumente.push(Self::finden(&programm.to_string_lossy()).into());
        argumente.extend(rest.iter().cloned());
        let ausgabe = Befehl::neu(argumente).mit_zeit(zeit).roh(&self.prozess).map_err(|fehlschlag| fehlschlag.to_string())?;
        if ausgabe.code != 0 {
            let meldung = if ausgabe.fehler.is_empty() { &ausgabe.aus } else { &ausgabe.fehler };
            return Err(format!("{kopf} scheiterte: {}", Self::ende(meldung, Self::MELDUNG)));
        }
        Ok(ausgabe.aus.trim_matches(Projektliste::leer).to_string())
    }

    pub(crate) fn worte(teile: &[&str]) -> Vec<OsString> {
        teile.iter().map(OsString::from).collect()
    }

    pub(crate) fn bauen(&self, art: &str, ordner: &Path) -> Result<(), String> {
        match art {
            "rust" => {
                self.als(&Self::worte(&["cargo", "build", "--release", "--quiet"]), ordner, Self::BAUZEIT)?;
                if !ordner.join("target").join("release").join(Self::programm(ordner)?).is_file() {
                    return Err("Nach dem Bauen fehlt das Programm".into());
                }
            }
            "python" => {
                let mut befehl = Self::worte(&["uv", "sync", "--quiet"]);
                if ordner.join("uv.lock").is_file() {
                    befehl.push("--frozen".into());
                }
                self.als(&befehl, ordner, Self::BAUZEIT)?;
            }
            _ => {}
        }
        Ok(())
    }

    pub(crate) fn antwortet(&self, port: u16, warten: Duration) -> bool {
        let ende = Instant::now() + warten;
        let gesuch = Gesuch::neu("GET", format!("http://127.0.0.1:{port}/"), Self::VERSUCH);
        while Instant::now() < ende {
            if gesuch.schicken(&self.anfrage).is_ok() {
                return true;
            }
            std::thread::sleep(self.takt.min(ende.saturating_duration_since(Instant::now())));
        }
        false
    }

    pub(crate) fn dienst(&self, argumente: &[&str]) -> Result<(), String> {
        let mut alle = vec!["systemctl"];
        alle.extend_from_slice(argumente);
        Befehl::neu(alle).mit_zeit(Self::DIENSTZEIT).roh(&self.prozess).map(|_| ()).map_err(|fehlschlag| fehlschlag.to_string())
    }

    pub(crate) fn einrichten(&self) -> Result<(), String> {
        let text = self.einheit();
        let ziel = self.ort(Self::EINHEIT);
        if ziel.is_file() && fs::read(&ziel).is_ok_and(|alt| alt == text.as_bytes()) {
            return Ok(());
        }
        let zwischen = ziel.with_file_name(".werft-vorschau@.service.neu");
        let schreiben = || -> io::Result<()> {
            fs::write(&zwischen, &text)?;
            fs::set_permissions(&zwischen, fs::Permissions::from_mode(Self::STANDRECHT))?;
            fs::rename(&zwischen, &ziel)
        };
        schreiben().map_err(|fehler| format!("{} ließ sich nicht schreiben: {fehler}", ziel.display()))?;
        Self::log("einheit", &[("wo", &ziel.to_string_lossy()), ("ergebnis", "neu geschrieben")]);
        self.dienst(&["daemon-reload"])
    }

    pub(crate) fn melden(&self, text: &str, kennung: &str) {
        Self::log("meldung", &[("wo", kennung), ("ergebnis", text)]);
        let Some(tagebuch) = &self.tagebuch else { return };
        if let Err(fehler) = tagebuch.schreiben("vorschau", text, kennung) {
            Self::log("tagebuch", &[("wo", kennung), ("ergebnis", &format!("nicht geschrieben: {fehler}"))]);
        }
    }

    pub(crate) fn alle(&self) -> i32 {
        let beginn = Instant::now();
        if let Err(fehler) = self.einrichten() {
            Self::log("alle", &[("wo", Self::EINHEIT), ("dauer", &Self::dauer(beginn)), ("ergebnis", &fehler)]);
            return 1;
        }
        let kasten = self.ort(Ort::VORSCHAUBRIEFE);
        let briefe = match Briefkasten::neu(&kasten).briefe() {
            Ok(briefe) => briefe,
            Err(fehler) => {
                Self::log("alle", &[("wo", &kasten.to_string_lossy()), ("dauer", &Self::dauer(beginn)), ("ergebnis", &format!("Briefkasten nicht lesbar: {fehler}"))]);
                return 1;
            }
        };
        let mut neueste: Vec<(String, JsonWert)> = Vec::new();
        for brief in &briefe {
            if let Err(fehler) = fs::remove_file(&brief.pfad).or_else(|fehler| if fehler.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(fehler) }) {
                Self::log("brief", &[("wo", &brief.pfad.to_string_lossy()), ("ergebnis", &format!("bleibt liegen: {fehler}"))]);
            }
            let Ok(paare) = &brief.inhalt else {
                Self::log("brief", &[("wo", &brief.pfad.to_string_lossy()), ("ergebnis", "unlesbar, verworfen")]);
                continue;
            };
            let daten = JsonWert::Tafel(paare.clone());
            let kennung = Projektliste::wort(daten.feld("projekt"));
            if !Projektliste::kennung_passt(&kennung) {
                Self::log("brief", &[("wo", &brief.pfad.to_string_lossy()), ("ergebnis", "ohne gültige Kennung, verworfen")]);
                continue;
            }
            match neueste.iter_mut().find(|(bekannt, _)| *bekannt == kennung) {
                Some(paar) => paar.1 = daten,
                None => neueste.push((kennung, daten)),
            }
        }
        let liste = Projektliste::oeffnen(&self.ort(Ort::PROJEKTLISTE));
        let programm = env::current_exe().unwrap_or_else(|_| Path::new(Ort::PROGRAMM).join("werft"));
        for (kennung, brief) in &neueste {
            if matches!(brief.feld("art"), Some(JsonWert::Text(art)) if art == "entfernen") {
                if let Err(fehler) = self.entfernen(kennung) {
                    Self::log("entfernen", &[("wo", kennung), ("ergebnis", &fehler)]);
                }
                continue;
            }
            let projekt = Projekt::aus(&liste, kennung, &self.ort(Ort::PROJEKTE), &self.ort(Ort::REGELN), programm.clone());
            let fehlt = Vorschaubrief::aus(&projekt, (self.root)()).broken();
            if !fehlt.is_empty() {
                Self::log("abgelehnt", &[("wo", kennung), ("ergebnis", &format!("Vorschau {kennung} abgelehnt: {}", fehlt.join(", ")))]);
                continue;
            }
            self.einspielen(&projekt);
        }
        Self::log("alle", &[("wo", &kasten.to_string_lossy()), ("dauer", &Self::dauer(beginn)), ("ergebnis", &format!("{} Briefe, {} Projekte", briefe.len(), neueste.len()))]);
        0
    }

    pub(crate) fn einspielen(&self, projekt: &Projekt) {
        let beginn = Instant::now();
        let kennung = projekt.kennung.as_str();
        let code = self.ort(Self::CODE);
        let neu = code.join(format!("{kennung}.neu"));
        let ergebnis = self.erneuern(projekt);
        let bericht = match &ergebnis {
            Ok(text) => text.clone(),
            Err(fehler) => {
                let _ = fs::remove_dir_all(&neu);
                let port = self.eintrag(kennung).and_then(|eintrag| Self::portwert(eintrag.feld("port"))).filter(|port| *port > 0);
                let bereit = port.is_some_and(|port| self.antwortet(port, self.nochmal));
                let meldung: String = fehler.chars().take(Self::VERMERK).collect();
                let zustand = if bereit { "läuft" } else { "fehler" };
                if let Err(grund) = self.merken(kennung, vec![("zustand", JsonWert::Text(zustand.into())), ("meldung", JsonWert::Text(meldung))]) {
                    Self::log("stand", &[("wo", kennung), ("ergebnis", &format!("nicht geschrieben: {grund}"))]);
                }
                let text = format!("{}: Vorschau nicht erneuert: {fehler}", projekt.titel());
                self.melden(&text, kennung);
                text
            }
        };
        Self::log("einspielen", &[("wo", kennung), ("dauer", &Self::dauer(beginn)), ("ergebnis", &bericht)]);
    }

    pub(crate) fn erneuern(&self, projekt: &Projekt) -> Result<String, String> {
        let kennung = projekt.kennung.as_str();
        let repo = projekt.repo().ok_or_else(|| "Das Projekt hat kein GitHub-Repo".to_string())?;
        let code = self.ort(Self::CODE);
        let (ziel, neu, alt) = (code.join(kennung), code.join(format!("{kennung}.neu")), code.join(format!("{kennung}.alt")));
        let vorher = ziel.is_dir();
        let fehler = |fehler: io::Error| fehler.to_string();
        let port = self.port(kennung)?;
        self.merken(kennung, vec![("port", JsonWert::Ganz(port.to_string())), ("zustand", JsonWert::Text("baut".into())), ("meldung", JsonWert::Text(String::new()))]).map_err(fehler)?;
        self.als(&[OsString::from("mkdir"), "-p".into(), code.clone().into(), self.ort(Self::DATEN).join(kennung).into()], &self.ort(Ort::VORSCHAU), Self::KURZ)?;
        let _ = fs::remove_dir_all(&neu);
        let quelle = format!("https://github.com/{repo}.git");
        self.als(&[OsString::from("git"), "clone".into(), "--quiet".into(), "--depth".into(), "1".into(), quelle.into(), neu.clone().into()], &code, Self::KLONZEIT)?;
        let Some(art) = Self::art(&neu) else {
            let _ = fs::remove_dir_all(&neu);
            let leer = JsonWert::Text(String::new());
            self.merken(kennung, vec![("zustand", JsonWert::Text("keine".into())), ("art", leer), ("meldung", JsonWert::Text("Kein Server und keine Seite zum Zeigen.".into()))]).map_err(fehler)?;
            return Ok("Kein Server und keine Seite zum Zeigen.".into());
        };
        self.bauen(art, &neu)?;
        let sha = self.als(&[OsString::from("git"), "-C".into(), neu.clone().into(), "rev-parse".into(), "--short".into(), "HEAD".into()], &code, Self::KURZ)?;
        let frueher = self.eintrag(kennung).unwrap_or(JsonWert::Tafel(Vec::new()));
        let _ = fs::remove_dir_all(&alt);
        if vorher {
            fs::rename(&ziel, &alt).map_err(fehler)?;
        }
        fs::rename(&neu, &ziel).map_err(fehler)?;
        let programm = if art == "rust" { Self::programm(&ziel)? } else { String::new() };
        self.merken(kennung, vec![("art", JsonWert::Text(art.into())), ("programm", JsonWert::Text(programm))]).map_err(fehler)?;
        let dienst = Self::dienstname(kennung);
        self.dienst(&["enable", "--quiet", &dienst])?;
        self.dienst(&["restart", &dienst])?;
        if !self.antwortet(port, self.warten) {
            self.zurueck(kennung, &frueher, vorher)?;
            return Err(format!("Die neue Fassung antwortet nicht{}", if vorher { ", die alte läuft weiter" } else { "" }));
        }
        self.merken(kennung, vec![("zustand", JsonWert::Text("läuft".into())), ("sha", JsonWert::Text(sha.clone())), ("meldung", JsonWert::Text(String::new()))]).map_err(fehler)?;
        let text = format!("{}: Vorschau läuft auf Port {port} ({sha})", projekt.titel());
        self.melden(&text, kennung);
        Ok(text)
    }

    pub(crate) fn zurueck(&self, kennung: &str, frueher: &JsonWert, vorher: bool) -> Result<(), String> {
        if !vorher {
            return Ok(());
        }
        let code = self.ort(Self::CODE);
        let (ziel, alt, kaputt) = (code.join(kennung), code.join(format!("{kennung}.alt")), code.join(format!("{kennung}.kaputt")));
        let _ = fs::remove_dir_all(&kaputt);
        fs::rename(&ziel, &kaputt).and_then(|()| fs::rename(&alt, &ziel)).map_err(|fehler| format!("Rückfall auf die alte Fassung gescheitert: {fehler}"))?;
        let felder: Vec<(&str, JsonWert)> = ["art", "programm"].into_iter().filter_map(|name| frueher.feld(name).map(|wert| (name, wert.clone()))).collect();
        if !felder.is_empty() {
            self.merken(kennung, felder).map_err(|fehler| fehler.to_string())?;
        }
        Self::log("zurueck", &[("wo", &ziel.to_string_lossy()), ("ergebnis", "alte Fassung wieder eingesetzt")]);
        self.dienst(&["restart", &Self::dienstname(kennung)])
    }

    pub(crate) fn entfernen(&self, kennung: &str) -> Result<(), String> {
        self.dienst(&["disable", "--now", &Self::dienstname(kennung)])?;
        let code = self.ort(Self::CODE);
        for ordner in [code.join(kennung), code.join(format!("{kennung}.neu")), code.join(format!("{kennung}.alt")), code.join(format!("{kennung}.kaputt")), self.ort(Self::DATEN).join(kennung)] {
            let _ = fs::remove_dir_all(ordner);
        }
        self.vergessen(kennung).map_err(|fehler| fehler.to_string())?;
        self.melden("Vorschau entfernt", kennung);
        Ok(())
    }

    pub(crate) fn zeigen(&self, kennung: &str) -> Result<Befehl, String> {
        let eintrag = if Projektliste::kennung_passt(kennung) { self.eintrag(kennung) } else { None };
        let Some((eintrag, port)) = eintrag.and_then(|eintrag| Self::portwert(eintrag.feld("port")).filter(|port| Self::PORTE.contains(port)).map(|port| (eintrag, port))) else {
            return Err(format!("Für {kennung} ist keine Vorschau eingerichtet"));
        };
        let ordner = self.ort(Self::CODE).join(kennung);
        let befehl: Vec<OsString> = match eintrag.feld("art") {
            Some(JsonWert::Text(art)) if art == "rust" => vec![ordner.join("target").join("release").join(Projektliste::wort(eintrag.feld("programm"))).into()],
            Some(JsonWert::Text(art)) if art == "python" => {
                let mut befehl = Self::worte(&["uv", "run", "--quiet"]);
                if ordner.join("uv.lock").is_file() {
                    befehl.push("--frozen".into());
                }
                befehl.push("main.py".into());
                befehl
            }
            Some(JsonWert::Text(art)) if art == "statisch" => {
                let seite = if ordner.join("static").is_dir() { ordner.join("static") } else { ordner.clone() };
                let mut befehl = Self::worte(&[Self::STATISCH, "-m", "http.server", &port.to_string(), "--bind", "0.0.0.0", "--directory"]);
                befehl.push(seite.into());
                befehl
            }
            _ => return Err(format!("{kennung} hat nichts zum Zeigen")),
        };
        let mut umgebung: Vec<(OsString, OsString)> = env::vars_os().collect();
        let datenbank = self.ort(Self::DATEN).join(kennung).join("daten.sqlite");
        for (name, wert) in [("APP_HOST", OsString::from("0.0.0.0")), ("APP_PORT", port.to_string().into()), ("APP_ENV", "development".into()), ("APP_DB", datenbank.into())] {
            match umgebung.iter_mut().find(|(bekannt, _)| bekannt == name) {
                Some((_, alt)) => *alt = wert,
                None => umgebung.push((name.into(), wert)),
            }
        }
        Ok(Befehl::neu(befehl).im(ordner).mit_umgebung(umgebung))
    }
}

pub(crate) struct Ampel {
    pub(crate) laeufe: Vec<(String, Option<String>, Option<String>)>,
}

impl Ampel {
    pub(crate) const FERTIG: &'static str = "completed";
    pub(crate) const ROT: &'static [&'static str] = &["failure", "cancelled", "timed_out", "action_required", "startup_failure"];
    pub(crate) const FELDER: &'static [&'static str] = &["name", "status", "conclusion"];

    pub(crate) fn lesen(antwort: &JsonWert) -> Result<Self, String> {
        let Some(JsonWert::Liste(laeufe)) = antwort.feld("check_runs") else { return Err("'check_runs'".into()) };
        let text = |wert: Option<&JsonWert>| match wert {
            Some(JsonWert::Text(text)) => Some(text.clone()),
            _ => None,
        };
        let mut gelesen = Vec::with_capacity(laeufe.len());
        for lauf in laeufe {
            if !matches!(lauf, JsonWert::Tafel(_)) {
                return Err("Ein Prüflauf von GitHub ist kein Objekt".into());
            }
            if let Some(feld) = Self::FELDER.iter().find(|feld| lauf.feld(feld).is_none()) {
                return Err(format!("'{feld}'"));
            }
            gelesen.push((Projektliste::wort(lauf.feld("name")), text(lauf.feld("status")), text(lauf.feld("conclusion"))));
        }
        Ok(Self { laeufe: gelesen })
    }

    pub(crate) fn leer(&self) -> bool {
        self.laeufe.is_empty()
    }

    pub(crate) fn fertig(&self) -> bool {
        !self.leer() && self.laeufe.iter().all(|(_, status, _)| status.as_deref() == Some(Self::FERTIG))
    }

    pub(crate) fn rot(&self) -> Vec<String> {
        self.laeufe.iter().filter(|(_, _, schluss)| schluss.as_deref().is_some_and(|schluss| Self::ROT.contains(&schluss))).map(|(name, _, _)| name.clone()).collect()
    }
}

pub(crate) struct Entscheidung {
    pub(crate) art: String,
    pub(crate) status: Option<String>,
    pub(crate) gleich: bool,
}

impl Part for Entscheidung {
    type Level = Tier<3>;
    const NAME: &'static str = "Entscheidung";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Diese Entscheidung gibt es nicht", holds: |entscheidung| Entscheidung::erlaubt(&entscheidung.art).is_some() },
        Rule {
            text: "Der Vorschlag hat sich inzwischen geändert. Bitte die Seite neu laden",
            holds: |entscheidung| entscheidung.gleich && Entscheidung::erlaubt(&entscheidung.art).is_some_and(|stufen| entscheidung.status.as_deref().is_some_and(|status| stufen.contains(&status))),
        },
    ];
}

impl Domain for Entscheidung {}

impl Entscheidung {
    pub(crate) const ERLAUBT: &'static [(&'static str, &'static [&'static str])] =
        &[("freigeben", &["wartet"]), ("ablehnen", &["wartet"]), ("nochmal", &["frage"]), ("verwerfen", &["wartet", "frage"])];

    pub(crate) fn erlaubt(art: &str) -> Option<&'static [&'static str]> {
        Self::ERLAUBT.iter().find(|(bekannt, _)| *bekannt == art).map(|(_, stufen)| *stufen)
    }

    pub(crate) fn gleich(links: Option<&JsonWert>, rechts: Option<&JsonWert>) -> bool {
        links.map(|wert| JsonSchreiber::ZEILE.text(wert)) == rechts.map(|wert| JsonSchreiber::ZEILE.text(wert))
    }

    pub(crate) fn aus(brief: &JsonWert, eintrag: &JsonWert) -> Self {
        let art = match brief.feld("art") {
            Some(JsonWert::Text(art)) => art.clone(),
            _ => String::new(),
        };
        Self { art, status: Stand::status(eintrag).map(str::to_string), gleich: Self::gleich(brief.feld("sha"), eintrag.feld("sha")) }
    }
}

pub(crate) struct Freigabebrief {
    pub(crate) repo: bool,
}

impl Part for Freigabebrief {
    type Level = Tier<3>;
    const NAME: &'static str = "Freigabebrief";
    const RULES: &'static [Rule<Self>] = &[Rule { text: "Projekt hat ein GitHub-Repository", holds: |brief| brief.repo }];
}

impl Domain for Freigabebrief {}

pub(crate) struct Freigabe<P: Prozess = Prozesse, A: Anfrage = Https> {
    pub(crate) wurzel: PathBuf,
    pub(crate) autor: String,
    pub(crate) mail: String,
    pub(crate) programm: PathBuf,
    pub(crate) tagebuch: Option<Tagebuch>,
    pub(crate) prozess: P,
    pub(crate) anfrage: A,
    pub(crate) uhr: fn() -> f64,
    pub(crate) warten: Duration,
    pub(crate) ohne_tests: Duration,
    pub(crate) takt: Duration,
}

impl<P: Prozess, A: Anfrage> Part for Freigabe<P, A> {
    type Level = Tier<3>;
    const NAME: &'static str = "Freigabe";
}

impl<P: Prozess, A: Anfrage> Domain for Freigabe<P, A> {}

impl Freigabe {
    pub(crate) fn neu() -> Self {
        let tagebuch = Ort::umgebung().ok().map(|ort| Tagebuch::fuer(&ort));
        Self::mit(PathBuf::from("/"), &Einstellungen::laden(), tagebuch, Prozesse, Https)
    }
}

pub(crate) type Werkzeuge<P, A> = (Git<P>, GitHub<A>);

impl<P: Prozess + Clone, A: Anfrage + Clone> Freigabe<P, A> {
    pub(crate) const GRENZE: i64 = 3;
    pub(crate) const WARTEN: Duration = Duration::from_secs(45 * 60);
    pub(crate) const OHNE_TESTS: Duration = Duration::from_secs(5 * 60);
    pub(crate) const TAKT: Duration = Duration::from_secs(30);
    pub(crate) const PAKETZEIT: Duration = Duration::from_secs(600);
    pub(crate) const ARCHIVZEIT: Duration = Duration::from_secs(300);
    pub(crate) const VEROEFFENTLICHEN: Duration = Duration::from_secs(3600);
    pub(crate) const GEBAUT: &'static [&'static str] = &[".cargo_vcs_info.json", "Cargo.toml.orig"];
    pub(crate) const TITEL: &'static str = "Reparatur der Prüfstrecke";
    pub(crate) const TITELLAENGE: usize = 120;
    pub(crate) const GRUNDLAENGE: usize = 2000;
    pub(crate) const MELDUNG: usize = 600;
    pub(crate) const BERICHT: usize = 50_000;
    pub(crate) const RELEASE: usize = 200;
    pub(crate) const SHA: usize = 12;
    pub(crate) const KAESTEN: &'static [(&'static str, &'static [&'static str], &'static [&'static str])] =
        &[(Ort::VORSCHLAEGE, &["neu", "nacharbeit"], &["frage"]), (Ort::ENTSCHEIDUNGEN, &["freigeben", "ablehnen", "nochmal", "verwerfen"], &["gruenden", "entfernen"])];

    pub(crate) fn mit(wurzel: PathBuf, einstellungen: &Einstellungen, tagebuch: Option<Tagebuch>, prozess: P, anfrage: A) -> Self {
        let programm = env::current_exe().unwrap_or_else(|_| Path::new(Ort::PROGRAMM).join("werft"));
        Self {
            wurzel,
            autor: Projektliste::wort(einstellungen.wert("autor")),
            mail: Projektliste::wort(einstellungen.wert("mail")),
            programm,
            tagebuch,
            prozess,
            anfrage,
            uhr: Uhr::jetzt,
            warten: Self::WARTEN,
            ohne_tests: Self::OHNE_TESTS,
            takt: Self::TAKT,
        }
    }

    pub(crate) fn ort(&self, fest: &str) -> PathBuf {
        self.wurzel.join(fest.trim_start_matches('/'))
    }

    pub(crate) fn dauer(beginn: Instant) -> String {
        format!("{:.1} s", beginn.elapsed().as_secs_f64())
    }

    pub(crate) fn jetzt(&self) -> i64 {
        let zeit = (self.uhr)();
        if zeit.is_finite() { zeit.floor() as i64 } else { 0 }
    }

    pub(crate) fn liste(&self) -> Projektliste {
        Projektliste::oeffnen(&self.ort(Ort::PROJEKTLISTE))
    }

    pub(crate) fn projekt(&self, liste: &Projektliste, kennung: &str) -> Projekt {
        Projekt::aus(liste, kennung, &self.ort(Ort::PROJEKTE), &self.ort(Ort::REGELN), self.programm.clone())
    }

    pub(crate) fn stand(&self) -> Stand {
        Stand::oeffnen(&self.ort(Ort::STAND))
    }

    pub(crate) fn tafel(felder: Vec<(&str, JsonWert)>) -> JsonWert {
        JsonWert::Tafel(felder.into_iter().map(|(name, wert)| (name.to_owned(), wert)).collect())
    }

    pub(crate) fn text(wert: &str) -> JsonWert {
        JsonWert::Text(wert.to_owned())
    }

    pub(crate) fn kuerzen(text: &str, laenge: usize) -> String {
        text.chars().take(laenge).collect()
    }

    pub(crate) fn feld(eintrag: &JsonWert, name: &str) -> Result<String, String> {
        eintrag.feld(name).map(|wert| Projektliste::wort(Some(wert))).ok_or_else(|| format!("'{name}'"))
    }

    pub(crate) fn roh(eintrag: &JsonWert, name: &str) -> Result<JsonWert, String> {
        eintrag.feld(name).cloned().ok_or_else(|| format!("'{name}'"))
    }

    pub(crate) fn wahr_oder(wert: Option<&JsonWert>, sonst: &str) -> String {
        wert.filter(|wert| KiKasse::wahr(wert)).map_or_else(|| sonst.to_string(), |wert| Projektliste::wort(Some(wert)))
    }

    pub(crate) fn setzen(&self, kennung: &str, eintrag: &JsonWert, felder: Vec<(&str, JsonWert)>) -> Result<(), String> {
        let mut neu = eintrag.clone();
        for (name, wert) in felder {
            neu.setzen(name, wert);
        }
        let datei = self.ort(Ort::STAND);
        Stand::oeffnen(&datei).setzen(kennung, neu, (self.uhr)()).map_err(|fehler| format!("{} ließ sich nicht schreiben: {fehler}", datei.display()))
    }

    pub(crate) fn tagebuch(&self, text: &str, kennung: &str) {
        Self::log("tagebuch", &[("wo", kennung), ("ergebnis", text)]);
        let Some(tagebuch) = &self.tagebuch else { return };
        if let Err(fehler) = tagebuch.schreiben("freigabe", text, kennung) {
            Self::log("tagebuch", &[("wo", kennung), ("ergebnis", &format!("nicht geschrieben: {fehler}"))]);
        }
    }

    pub(crate) fn eilmeldung(titel: &str, text: &str) {
        Self::log("eilmeldung", &[("ergebnis", titel), ("text", text), ("melder", "in Rust noch nicht angeschlossen, nur im Protokoll")]);
    }

    pub(crate) fn einwerfen(&self, ordner: &str, felder: Vec<(&str, JsonWert)>) -> Result<(), String> {
        let kasten = self.ort(ordner);
        let pfad = Briefkasten::neu(&kasten).einwerfen(&Self::tafel(felder)).map_err(|fehler| format!("Brief nach {} nicht eingeworfen: {fehler}", kasten.display()))?;
        Self::log("brief", &[("wo", &pfad.to_string_lossy()), ("ergebnis", "eingeworfen")]);
        Ok(())
    }

    pub(crate) fn schluessel(&self, projekt: &Projekt, name: &str) -> Result<String, String> {
        let tresor = self.ort(Ort::TRESOR);
        for pfad in [tresor.join(&projekt.kennung).join(name), tresor.join(name)] {
            if pfad.is_file() {
                let wert = fs::read_to_string(&pfad).map_err(|fehler| format!("{} nicht lesbar: {fehler}", pfad.display()))?.trim().to_string();
                Log::verbergen(&wert);
                return Ok(wert);
            }
        }
        let art = Schluesselbrief::ARTEN.iter().find(|(art, _)| *art == name).map_or(name, |(_, text)| text);
        Err(format!("Im Tresor fehlt der {art} für {} und für alle Projekte", projekt.titel()))
    }

    pub(crate) fn werkzeuge(&self, projekt: &Projekt) -> Result<Werkzeuge<P, A>, String> {
        let schluessel = self.schluessel(projekt, "github-token")?;
        let git = Git::mit(self.ort(Ort::ARBEIT).join(&projekt.kennung), Some(&schluessel), Git::<P>::QUELLE, self.prozess.clone());
        Ok((git, GitHub::mit(projekt.repo().unwrap_or_default(), Some(&schluessel), self.anfrage.clone())))
    }

    pub(crate) fn git(git: &Git<P>, argumente: &[&str]) -> Result<String, String> {
        git.aufruf(argumente, None).map_err(|fehlschlag| fehlschlag.to_string())
    }

    pub(crate) fn einreichen(&self, git: &Git<P>, nachricht: &str) -> Result<String, String> {
        let (name, mail) = (format!("user.name={}", self.autor), format!("user.email={}", self.mail));
        Self::git(git, &["-c", &name, "-c", &mail, "commit", "--quiet", "-m", nachricht])
    }

    pub(crate) fn github(github: &GitHub<A>, methode: &str, pfad: &str, daten: Option<&JsonWert>) -> Result<JsonWert, String> {
        github.aufrufen(methode, pfad, daten, true).map_err(|fehler| fehler.to_string())
    }

    pub(crate) fn ampel(github: &GitHub<A>, sha: &str) -> Result<Ampel, String> {
        let antwort = github.aufrufen("GET", &format!("/commits/{sha}/check-runs?per_page=100"), None, false).map_err(|fehler| fehler.to_string())?;
        Ampel::lesen(&antwort)
    }

    pub(crate) fn version(ordner: &Path) -> Result<String, String> {
        ["Cargo.toml", "pyproject.toml"]
            .iter()
            .map(|name| ordner.join(name))
            .find(|datei| datei.is_file())
            .and_then(|datei| Fassung::datei(&datei).ok())
            .and_then(|text| Fassung::lesen(&text))
            .ok_or_else(|| "Version in Cargo.toml oder pyproject.toml nicht gefunden".to_string())
    }

    pub(crate) fn umschreiben(pfad: &Path, aendern: impl FnOnce(&str) -> String) -> Result<(), String> {
        let text = Fassung::datei(pfad).map_err(|fehler| format!("{} nicht lesbar: {fehler}", pfad.display()))?;
        fs::write(pfad, aendern(&text)).map_err(|fehler| format!("{} ließ sich nicht schreiben: {fehler}", pfad.display()))
    }

    pub(crate) fn anheben(ordner: &Path, alt: &str, neu: &str) -> Result<(), String> {
        let (pakete, manifeste) = Projekt::pakete(ordner)?;
        for manifest in &manifeste {
            Self::umschreiben(&ordner.join(manifest), |text| Fassung::manifest(text, &pakete, alt, neu))?;
        }
        let python = ordner.join("pyproject.toml");
        if manifeste.is_empty() && python.is_file() {
            Self::umschreiben(&python, |text| Fassung::eigene(text, alt, neu))?;
        }
        let sperre = ordner.join("Cargo.lock");
        if sperre.is_file() {
            Self::umschreiben(&sperre, |text| Fassung::sperrdatei(text, &pakete, alt, neu))?;
        }
        Ok(())
    }

    pub(crate) fn chronik(&self, ordner: &Path, version: &str, titel: &str, bericht: &Path) -> Result<(), String> {
        let pfad = ordner.join("CHANGELOG.md");
        if !pfad.is_file() {
            return Ok(());
        }
        let punkte: Vec<String> =
            Fassung::datei(&bericht.join("chronik.md")).map(|text| Tagebuch::zeilen(&text).into_iter().filter(|zeile| zeile.starts_with("- ")).map(str::to_string).collect()).unwrap_or_default();
        let liste = if punkte.is_empty() { format!("- {titel}") } else { punkte.join("\n") };
        let tag = Uhr::tagtext(Uhr::ortstag(self.jetzt()));
        Self::umschreiben(&pfad, |text| {
            let (kopf, rest) = text.split_once('\n').unwrap_or((text, ""));
            format!("{kopf}\n\n## {version} ({tag})\n\n{liste}\n{rest}")
        })
    }

    pub(crate) fn paketinhalt(&self, projekt: &Projekt, git: &Git<P>) -> Result<bool, String> {
        if projekt.selbst() {
            return Ok(true);
        }
        let geaendert: Vec<PathBuf> = Self::git(git, &["diff", "--cached", "--name-only"])?.lines().map(PathBuf::from).collect();
        let (_, manifeste) = Projekt::pakete(&git.ordner)?;
        for manifest in manifeste {
            let basis = Path::new(&manifest).parent().map(Path::to_path_buf).unwrap_or_default();
            let argumente: Vec<OsString> =
                vec!["cargo".into(), "package".into(), "--list".into(), "--allow-dirty".into(), "--offline".into(), "--manifest-path".into(), git.ordner.join(&manifest).into()];
            let liste = Befehl::neu(argumente).im(&git.ordner).mit_zeit(Self::PAKETZEIT).ausfuehren(&self.prozess).map_err(|fehlschlag| fehlschlag.to_string())?;
            if liste.lines().map(str::trim).any(|datei| !datei.is_empty() && !Self::GEBAUT.contains(&datei) && geaendert.contains(&basis.join(datei))) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn etikett(version: &str, paket: bool) -> String {
        if paket { version.to_string() } else { "(nur GitHub)".to_string() }
    }

    pub(crate) fn beschreibung(projekt: &Projekt, zweig: &str, bericht: &str) -> String {
        let zahl = bericht.chars().count();
        let ende: String = bericht.chars().skip(zahl.saturating_sub(Self::BERICHT)).collect();
        format!(
            "Vorschlag der Prüfstrecke auf dem Tower. Der Tower hat ihn schon selbst geprüft (Format, Clippy, Tests, Miri, Fuzz). Sind die Tests auf GitHub grün, wird er vollautomatisch übernommen und veröffentlicht.\n\nZum Ausprobieren in einem anderen Projekt:\n\n```toml\n{} = {{ git = \"https://github.com/{}\", branch = \"{zweig}\" }}\n```\n\n<details><summary>Bericht der KI</summary>\n\n{ende}\n\n</details>\n",
            projekt.kennung,
            projekt.repo().unwrap_or_default()
        )
    }

    pub(crate) fn titel(wert: Option<&JsonWert>) -> String {
        Self::kuerzen(Self::wahr_oder(wert, Self::TITEL).trim().trim_end_matches('.'), Self::TITELLAENGE)
    }

    pub(crate) fn vorschlagen(&self, projekt: &Projekt, brief: &JsonWert) -> Result<(), String> {
        let kennung = projekt.kennung.as_str();
        let stand = self.stand();
        let eintrag = stand.projekt(kennung);
        let neu = matches!(brief.feld("art"), Some(JsonWert::Text(art)) if art == "neu");
        if neu && stand.offen(kennung) {
            self.tagebuch("neuer Vorschlag übersprungen, es wartet schon einer", kennung);
            return Ok(());
        }
        if !neu && (Stand::status(&eintrag) != Some("nacharbeit") || !Entscheidung::gleich(eintrag.feld("runde"), brief.feld("runde"))) {
            self.tagebuch("Nacharbeit passt nicht mehr zum Stand, verworfen", kennung);
            return Ok(());
        }
        let bericht = Self::feld(brief, "bericht")?;
        let ordner = self.ort(Ort::BERICHTE).join(&bericht);
        let patch = ordner.join("reparatur.patch");
        if bericht.is_empty() || !bericht.bytes().all(|zeichen| zeichen.is_ascii_lowercase() || zeichen.is_ascii_digit() || zeichen == b'-') || !patch.is_file() {
            return Err("Reparatur des Berichts fehlt".into());
        }
        let aenderung = Fassung::datei(&patch).map_err(|fehler| format!("{} nicht lesbar: {fehler}", patch.display()))?;
        if Aenderung::verboten(&aenderung) {
            return Err("die Änderung berührt .github, das darf der Tower nicht".into());
        }
        let (git, github) = self.werkzeuge(projekt)?;
        let repo = projekt.repo().unwrap_or_default();
        let anwenden = ["apply", "--index", "--3way", "--whitespace=nowarn"];
        let (version, zweig, titel, paket) = if neu {
            git.holen(repo, Projekt::ZWEIG).map_err(|fehlschlag| fehlschlag.to_string())?;
            let alt = Self::version(&git.ordner)?;
            Self::git(&git, &["checkout", "--quiet", "-B", "tower/arbeit"])?;
            git.aufruf(&anwenden, Some(&aenderung)).map_err(|fehlschlag| fehlschlag.to_string())?;
            let titel = Self::titel(brief.feld("titel"));
            let paket = self.paketinhalt(projekt, &git)?;
            let (version, zweig) = if paket {
                let version = Fassung::naechste(&alt)?;
                Self::anheben(&git.ordner, &alt, &version)?;
                self.chronik(&git.ordner, &version, &titel, &ordner)?;
                let zweig = format!("tower/{version}");
                (version, zweig)
            } else {
                (alt, format!("tower/intern-{}", Uhr::stempel(self.jetzt())))
            };
            Self::git(&git, &["branch", "-M", &zweig])?;
            Self::git(&git, &["add", "-A"])?;
            self.einreichen(&git, &format!("{} {}: {titel}", projekt.titel(), Self::etikett(&version, paket)))?;
            (version, zweig, titel, paket)
        } else {
            let (version, zweig, titel) = (Self::feld(&eintrag, "version")?, Self::feld(&eintrag, "zweig")?, Self::feld(&eintrag, "titel")?);
            git.holen(repo, &zweig).map_err(|fehlschlag| fehlschlag.to_string())?;
            Self::git(&git, &["checkout", "--quiet", "-B", &zweig])?;
            git.aufruf(&anwenden, Some(&aenderung)).map_err(|fehlschlag| fehlschlag.to_string())?;
            self.einreichen(&git, &format!("{} {version}: Nacharbeit nach Ablehnung {}", projekt.titel(), Self::feld(&eintrag, "runde")?))?;
            (version, zweig, titel, true)
        };
        Self::git(&git, &["push", "--quiet", if neu { "--force" } else { "--force-with-lease" }, "origin", &format!("HEAD:refs/heads/{zweig}")])?;
        let sha = Self::git(&git, &["rev-parse", "HEAD"])?;
        let berichtdatei = ordner.join("bericht.md");
        let text = fs::read(&berichtdatei).map(|roh| Fassung::zeilenenden(&String::from_utf8_lossy(&roh))).map_err(|fehler| format!("{} nicht lesbar: {fehler}", berichtdatei.display()))?;
        let eintrag = if neu {
            let daten = Self::tafel(vec![
                ("title", Self::text(&format!("{} {}: {titel}", projekt.titel(), Self::etikett(&version, paket)))),
                ("head", Self::text(&zweig)),
                ("base", Self::text(Projekt::ZWEIG)),
                ("body", Self::text(&Self::beschreibung(projekt, &zweig, &text))),
            ]);
            let antwort = Self::github(&github, "POST", "/pulls", Some(&daten))?;
            Self::tafel(vec![
                ("version", Self::text(&version)),
                ("paket", JsonWert::Wahrheit(paket)),
                ("zweig", Self::text(&zweig)),
                ("titel", Self::text(&titel)),
                ("pr", Self::roh(&antwort, "number")?),
                ("url", Self::roh(&antwort, "html_url")?),
                ("ablehnungen", JsonWert::Liste(Vec::new())),
                ("runde", JsonWert::Ganz("0".into())),
                ("grenze", JsonWert::Ganz(Self::GRENZE.to_string())),
            ])
        } else {
            eintrag
        };
        let auftrag = Self::wahr_oder(brief.feld("auftrag"), "");
        self.setzen(
            kennung,
            &eintrag,
            vec![("status", Self::text("wartet")), ("sha", Self::text(&sha)), ("bericht", Self::text(&bericht)), ("meldung", Self::text("")), ("auftrag", Self::text(&auftrag))],
        )?;
        self.tagebuch(&format!("{} {version} vorgeschlagen: {}", projekt.titel(), Self::feld(&eintrag, "url")?), kennung);
        if neu {
            self.automatisch(projekt)?;
        }
        Ok(())
    }

    pub(crate) fn automatisch(&self, projekt: &Projekt) -> Result<(), String> {
        let kennung = projekt.kennung.as_str();
        let eintrag = self.stand().projekt(kennung);
        let (_, github) = self.werkzeuge(projekt)?;
        let sha = Self::feld(&eintrag, "sha")?;
        let beginn = Instant::now();
        let mut grund = "Die Tests auf GitHub sind nicht rechtzeitig fertig geworden.".to_string();
        while beginn.elapsed() < self.warten {
            let ampel = Self::ampel(&github, &sha)?;
            let ohne = ampel.leer() && beginn.elapsed() > self.ohne_tests;
            if ohne || ampel.fertig() {
                let rot = ampel.rot();
                if rot.is_empty() {
                    if let Err(fehler) = self.veroeffentlichen(projekt, &eintrag) {
                        self.setzen(kennung, &eintrag, vec![("status", Self::text("gescheitert")), ("meldung", Self::text(&Self::kuerzen(&fehler, Self::MELDUNG)))])?;
                        self.zurueckmelden(projekt, &eintrag, false, &format!("Veröffentlichen gescheitert: {fehler}"))?;
                        return Err(fehler);
                    }
                    return self.zurueckmelden(projekt, &eintrag, true, "");
                }
                grund = format!("Die Tests auf GitHub sind rot: {}", rot.join(", "));
                break;
            }
            Self::log("warten", &[("wo", kennung), ("dauer", &Self::dauer(beginn)), ("ergebnis", "Tests auf GitHub laufen noch")]);
            std::thread::sleep(self.takt);
        }
        Self::github(&github, "PATCH", &format!("/pulls/{}", Self::feld(&eintrag, "pr")?), Some(&Self::tafel(vec![("state", Self::text("closed"))])))?;
        self.setzen(kennung, &eintrag, vec![("status", Self::text("verworfen")), ("meldung", Self::text(&grund))])?;
        self.tagebuch(&format!("{} nicht veröffentlicht: {grund}", Self::feld(&eintrag, "version")?), kennung);
        self.zurueckmelden(projekt, &eintrag, false, &grund)
    }

    pub(crate) fn paket(eintrag: &JsonWert) -> bool {
        eintrag.feld("paket").is_none_or(KiKasse::wahr)
    }

    pub(crate) fn veroeffentlichen(&self, projekt: &Projekt, eintrag: &JsonWert) -> Result<(), String> {
        let kennung = projekt.kennung.as_str();
        let (git, github) = self.werkzeuge(projekt)?;
        self.setzen(kennung, eintrag, vec![("status", Self::text("läuft")), ("meldung", Self::text("Wird veröffentlicht …"))])?;
        let paket = Self::paket(eintrag);
        let (version, pr) = (Self::feld(eintrag, "version")?, Self::feld(eintrag, "pr")?);
        let daten = Self::tafel(vec![
            ("merge_method", Self::text("squash")),
            ("sha", Self::roh(eintrag, "sha")?),
            ("commit_title", Self::text(&format!("{} {}: {} (#{pr})", projekt.titel(), Self::etikett(&version, paket), Self::feld(eintrag, "titel")?))),
        ]);
        let zusammen = Self::github(&github, "PUT", &format!("/pulls/{pr}/merge"), Some(&daten))?;
        let sha = Self::feld(&zusammen, "sha")?;
        if projekt.selbst() {
            if paket {
                self.release(projekt, &github, eintrag, &sha);
            }
            return self.einspielen(projekt, eintrag, &git, &sha);
        }
        self.einwerfen(Ort::VORSCHAUBRIEFE, vec![("projekt", Self::text(kennung)), ("sha", Self::text(&sha))])?;
        if !paket {
            self.setzen(kennung, eintrag, vec![("status", Self::text("veröffentlicht")), ("meldung", Self::text(""))])?;
            let text = format!("{}: {} ist auf GitHub übernommen. Am Paket hat sich nichts geändert, deshalb gibt es keine neue Version auf crates.io", projekt.titel(), Self::feld(eintrag, "titel")?);
            self.tagebuch(&text, kennung);
            return Ok(());
        }
        Self::git(&git, &["fetch", "--quiet", "origin"])?;
        Self::git(&git, &["checkout", "--quiet", "--detach", &sha])?;
        Self::git(&git, &["clean", "-fdq"])?;
        let token = self.schluessel(projekt, "crates-token")?;
        let mut umgebung: Vec<(OsString, OsString)> = env::vars_os().filter(|(name, _)| name != "CARGO_REGISTRY_TOKEN").collect();
        umgebung.push(("CARGO_REGISTRY_TOKEN".into(), token.into()));
        Befehl::neu(["cargo", "publish", "--workspace"])
            .im(&git.ordner)
            .mit_umgebung(umgebung)
            .mit_zeit(Self::VEROEFFENTLICHEN)
            .ausfuehren(&self.prozess)
            .map_err(|fehlschlag| fehlschlag.to_string())?;
        let tresor = Tresor::mit(self.wurzel.clone(), self.anfrage.clone(), Chown, self.uhr);
        if let Err(fehler) = tresor.bestaetigen(kennung, "crates-token", &format!("von crates.io angenommen ({version} veröffentlicht)")) {
            Self::log("tresor", &[("wo", kennung), ("ergebnis", &format!("Bestätigung nicht geschrieben: {fehler}"))]);
        }
        self.release(projekt, &github, eintrag, &sha);
        self.setzen(kennung, eintrag, vec![("status", Self::text("veröffentlicht")), ("meldung", Self::text(""))])?;
        self.tagebuch(&format!("{} {version} ist auf crates.io und GitHub veröffentlicht", projekt.titel()), kennung);
        Ok(())
    }

    pub(crate) fn release(&self, projekt: &Projekt, github: &GitHub<A>, eintrag: &JsonWert, sha: &str) {
        let version = Projektliste::wort(eintrag.feld("version"));
        let daten = Self::tafel(vec![
            ("tag_name", Self::text(&format!("v{version}"))),
            ("target_commitish", Self::text(sha)),
            ("name", Self::text(&format!("{} {version}", projekt.titel()))),
            ("body", eintrag.feld("titel").cloned().unwrap_or(JsonWert::Nichts)),
        ]);
        if let Err(fehler) = Self::github(github, "POST", "/releases", Some(&daten)) {
            self.tagebuch(&format!("{} {version}: GitHub-Release nicht angelegt: {}", projekt.titel(), Self::kuerzen(&fehler, Self::RELEASE)), &projekt.kennung);
        }
    }

    pub(crate) fn einspielen(&self, projekt: &Projekt, eintrag: &JsonWert, git: &Git<P>, sha: &str) -> Result<(), String> {
        Self::git(git, &["fetch", "--quiet", "origin"])?;
        let name = format!("{}-{}", Uhr::stempel(self.jetzt()), Self::kuerzen(sha, Self::SHA));
        let pakete = self.ort(Ort::PAKETE);
        let (zwischen, ziel) = (pakete.join(format!(".{name}.tar")), pakete.join(format!("{name}.tar")));
        let argumente: Vec<OsString> =
            vec!["git".into(), "-C".into(), git.ordner.clone().into(), "archive".into(), "--format=tar".into(), "-o".into(), zwischen.clone().into(), sha.into(), "strecke".into()];
        git.befehl(argumente).mit_zeit(Self::ARCHIVZEIT).ausfuehren(&git.prozess).map_err(|fehlschlag| fehlschlag.to_string())?;
        fs::rename(&zwischen, &ziel).map_err(|fehler| format!("{} ließ sich nicht ablegen: {fehler}", ziel.display()))?;
        self.einwerfen(
            Ort::AKTUALISIERUNG,
            vec![("projekt", Self::text(&projekt.kennung)), ("sha", Self::text(sha)), ("paket", Self::text(&format!("{name}.tar"))), ("version", Self::roh(eintrag, "version")?)],
        )?;
        self.setzen(&projekt.kennung, eintrag, vec![("status", Self::text("läuft")), ("meldung", Self::text("Wird probeweise gestartet …"))])?;
        self.tagebuch(&format!("{} {} übernommen, wird eingespielt", projekt.titel(), Self::feld(eintrag, "version")?), &projekt.kennung);
        Ok(())
    }

    pub(crate) fn zurueckmelden(&self, projekt: &Projekt, eintrag: &JsonWert, ok: bool, grund: &str) -> Result<(), String> {
        let version = if Self::paket(eintrag) { Self::roh(eintrag, "version")? } else { Self::text("nur GitHub") };
        self.einwerfen(
            Ort::WUENSCHE,
            vec![
                ("art", Self::text("ergebnis")),
                ("projekt", Self::text(&projekt.kennung)),
                ("auftrag", eintrag.feld("auftrag").cloned().unwrap_or_else(|| Self::text(""))),
                ("ok", JsonWert::Wahrheit(ok)),
                ("version", version),
                ("grund", Self::text(grund)),
            ],
        )
    }

    pub(crate) fn pruefen(&self, projekt: &Projekt, brief: &JsonWert) -> Result<JsonWert, String> {
        let eintrag = self.stand().projekt(&projekt.kennung);
        match Entscheidung::aus(brief, &eintrag).broken().first() {
            Some(fehlt) => Err((*fehlt).to_string()),
            None => Ok(eintrag),
        }
    }

    pub(crate) fn freigeben(&self, projekt: &Projekt, brief: &JsonWert) -> Result<(), String> {
        let eintrag = self.pruefen(projekt, brief)?;
        let (_, github) = self.werkzeuge(projekt)?;
        let anfrage = Self::github(&github, "GET", &format!("/pulls/{}", Self::feld(&eintrag, "pr")?), None)?;
        let offen = matches!(anfrage.feld("state"), Some(JsonWert::Text(zustand)) if zustand == "open");
        if !offen || !Entscheidung::gleich(anfrage.feld("head").and_then(|kopf| kopf.feld("sha")), eintrag.feld("sha")) {
            return Err("Der Pull Request ist nicht mehr offen oder wurde geändert".into());
        }
        let ampel = Self::ampel(&github, &Self::feld(&eintrag, "sha")?)?;
        if !ampel.fertig() {
            return self.setzen(&projekt.kennung, &eintrag, vec![("meldung", Self::text("Die Tests auf GitHub laufen noch. Bitte in ein paar Minuten nochmal freigeben."))]);
        }
        if !ampel.rot().is_empty() {
            return self.setzen(&projekt.kennung, &eintrag, vec![("meldung", Self::text("Die Tests auf GitHub sind rot. So wird nichts veröffentlicht. Bitte ablehnen."))]);
        }
        self.tagebuch(&format!("du hast {} freigegeben", Self::feld(&eintrag, "version")?), &projekt.kennung);
        self.veroeffentlichen(projekt, &eintrag)
    }

    pub(crate) fn ablehnungen(eintrag: &JsonWert) -> Result<Vec<JsonWert>, String> {
        match eintrag.feld("ablehnungen") {
            Some(JsonWert::Liste(liste)) => Ok(liste.clone()),
            Some(_) => Err("ablehnungen ist keine Liste".into()),
            None => Err("'ablehnungen'".into()),
        }
    }

    pub(crate) fn naechste_runde(eintrag: &JsonWert) -> Result<JsonWert, String> {
        match eintrag.feld("runde") {
            Some(JsonWert::Ganz(ziffern)) => {
                Fassung::ganzzahl(ziffern).and_then(|runde| runde.checked_add(1)).map(|runde| JsonWert::Ganz(runde.to_string())).ok_or_else(|| format!("Runde {ziffern} ist zu groß"))
            }
            Some(_) => Err("runde ist keine ganze Zahl".into()),
            None => Err("'runde'".into()),
        }
    }

    pub(crate) fn grund(brief: &JsonWert) -> String {
        Self::kuerzen(Self::wahr_oder(brief.feld("grund"), "").trim(), Self::GRUNDLAENGE)
    }

    pub(crate) fn ablehnung(&self, grund: &str) -> JsonWert {
        Self::tafel(vec![("grund", Self::text(grund)), ("zeit", JsonWert::Komma((self.uhr)()))])
    }

    pub(crate) fn ablehnen(&self, projekt: &Projekt, brief: &JsonWert) -> Result<(), String> {
        let eintrag = self.pruefen(projekt, brief)?;
        let grund = Self::grund(brief);
        let mut ablehnungen = Self::ablehnungen(&eintrag)?;
        ablehnungen.push(self.ablehnung(&grund));
        let grenze = match eintrag.feld("grenze") {
            None => Self::GRENZE as f64,
            Some(wert) => Projektliste::zahl(wert).ok_or_else(|| "grenze ist keine Zahl".to_string())?,
        };
        let zahl = ablehnungen.len();
        if zahl as f64 >= grenze {
            let meldung = format!("{zahl}-mal abgelehnt. Die KI braucht dich: Was genau soll anders sein?");
            self.setzen(&projekt.kennung, &eintrag, vec![("status", Self::text("frage")), ("ablehnungen", JsonWert::Liste(ablehnungen)), ("meldung", Self::text(&meldung))])?;
            Self::eilmeldung(&format!("Tower: KI braucht dich bei {}", projekt.titel()), &format!("{zahl}-mal abgelehnt. Sag ihr auf der Seite, wie es weitergeht."));
        } else {
            let runde = Self::naechste_runde(&eintrag)?;
            self.setzen(
                &projekt.kennung,
                &eintrag,
                vec![("status", Self::text("nacharbeit")), ("ablehnungen", JsonWert::Liste(ablehnungen)), ("runde", runde), ("meldung", Self::text("Opus arbeitet weiter."))],
            )?;
        }
        self.tagebuch(&format!("du hast {} abgelehnt: {}", Self::feld(&eintrag, "version")?, if grund.is_empty() { "ohne Grund" } else { &grund }), &projekt.kennung);
        Ok(())
    }

    pub(crate) fn nochmal(&self, projekt: &Projekt, brief: &JsonWert) -> Result<(), String> {
        let eintrag = self.pruefen(projekt, brief)?;
        let grund = Self::grund(brief);
        let mut ablehnungen = Self::ablehnungen(&eintrag)?;
        if !grund.is_empty() {
            ablehnungen.push(self.ablehnung(&grund));
        }
        let grenze = i64::try_from(ablehnungen.len()).unwrap_or(i64::MAX).saturating_add(Self::GRENZE);
        let runde = Self::naechste_runde(&eintrag)?;
        self.setzen(
            &projekt.kennung,
            &eintrag,
            vec![
                ("status", Self::text("nacharbeit")),
                ("ablehnungen", JsonWert::Liste(ablehnungen)),
                ("runde", runde),
                ("grenze", JsonWert::Ganz(grenze.to_string())),
                ("meldung", Self::text("Opus arbeitet weiter.")),
            ],
        )?;
        self.tagebuch(&format!("neuer Versuch für {}: {}", Self::feld(&eintrag, "version")?, if grund.is_empty() { "ohne Hinweis" } else { &grund }), &projekt.kennung);
        Ok(())
    }

    pub(crate) fn verwerfen(&self, projekt: &Projekt, brief: &JsonWert) -> Result<(), String> {
        let eintrag = self.pruefen(projekt, brief)?;
        let (_, github) = self.werkzeuge(projekt)?;
        Self::github(&github, "PATCH", &format!("/pulls/{}", Self::feld(&eintrag, "pr")?), Some(&Self::tafel(vec![("state", Self::text("closed"))])))?;
        self.setzen(&projekt.kennung, &eintrag, vec![("status", Self::text("verworfen")), ("meldung", Self::text(""))])?;
        self.tagebuch(&format!("du hast {} verworfen", Self::feld(&eintrag, "version")?), &projekt.kennung);
        Ok(())
    }

    pub(crate) fn entscheiden(&self, art: &str, projekt: &Projekt, brief: &JsonWert) -> Result<(), String> {
        match art {
            "neu" | "nacharbeit" => self.vorschlagen(projekt, brief),
            "freigeben" => self.freigeben(projekt, brief),
            "ablehnen" => self.ablehnen(projekt, brief),
            "nochmal" => self.nochmal(projekt, brief),
            "verwerfen" => self.verwerfen(projekt, brief),
            _ => Err(format!("{art} kennt die Rust-Freigabe nicht")),
        }
    }

    pub(crate) fn bearbeiten(&self, brief: &Brief, eigene: &[&str], fremde: &[&str], liste: &Projektliste) -> String {
        let daten = brief.inhalt.as_ref().ok().map(|paare| JsonWert::Tafel(paare.clone()));
        let art = match daten.as_ref().and_then(|daten| daten.feld("art")) {
            Some(JsonWert::Text(art)) => art.clone(),
            _ => String::new(),
        };
        if fremde.contains(&art.as_str()) {
            return format!("{art} braucht die KI oder Python, Brief bleibt für Python liegen");
        }
        let ergebnis = self.bearbeiten_mit(daten.as_ref(), &art, brief, eigene, liste);
        match fs::remove_file(&brief.pfad) {
            Err(fehler) if fehler.kind() != io::ErrorKind::NotFound => format!("{ergebnis}, Brief bleibt liegen: {fehler}"),
            _ => ergebnis,
        }
    }

    pub(crate) fn bearbeiten_mit(&self, daten: Option<&JsonWert>, art: &str, brief: &Brief, eigene: &[&str], liste: &Projektliste) -> String {
        let kennung = daten.map(|daten| Projektliste::wort(daten.feld("projekt"))).unwrap_or_default();
        let projekt = self.projekt(liste, &kennung);
        let fehlt = Freigabebrief { repo: projekt.repo().is_some() }.broken();
        let Some(daten) = daten.filter(|_| eigene.contains(&art) && fehlt.is_empty()) else {
            let grund = if fehlt.is_empty() { "Art unbekannt".to_string() } else { fehlt.join(", ") };
            return format!("Brief {} ungültig: {grund}", brief.name());
        };
        Self::log("entscheiden", &[("wo", &kennung), ("ergebnis", &format!("freigabe.{art} für {kennung}"))]);
        let Err(fehler) = self.entscheiden(art, &projekt, daten) else { return format!("freigabe.{art} für {kennung} erledigt") };
        let text = format!("{art} gescheitert: {fehler}");
        self.tagebuch(&text, &kennung);
        Self::eilmeldung(&format!("Tower: Problem bei {}", if kennung.is_empty() { "der Freigabe" } else { &kennung }), &text);
        let eintrag = self.stand().projekt(&kennung);
        if !kennung.is_empty()
            && KiKasse::wahr(&eintrag)
            && let Err(grund) = self.setzen(&kennung, &eintrag, vec![("meldung", Self::text(&Self::kuerzen(&fehler, Self::MELDUNG)))])
        {
            Self::log("stand", &[("wo", &kennung), ("ergebnis", &grund)]);
        }
        text
    }

    pub(crate) fn wiederaufnehmen(&self, liste: &Projektliste) {
        for (kennung, _) in liste.projekte() {
            let eintrag = self.stand().projekt(kennung);
            let offen = [eintrag.feld("pr"), eintrag.feld("sha")].into_iter().all(|wert| wert.is_some_and(KiKasse::wahr));
            if Stand::status(&eintrag) != Some("wartet") || !offen {
                continue;
            }
            let projekt = self.projekt(liste, kennung);
            self.tagebuch(&format!("{} {}: Warten auf die GitHub-Prüfung wieder aufgenommen", projekt.titel(), Projektliste::wort(eintrag.feld("version"))), kennung);
            if let Err(fehler) = self.automatisch(&projekt) {
                Self::log("wiederaufnehmen", &[("wo", kennung), ("ergebnis", &format!("Wiederaufnahme {kennung} gescheitert: {fehler}"))]);
            }
        }
    }

    pub(crate) fn alle(&self) -> i32 {
        let beginn = Instant::now();
        let sperrdatei = self.ort(Ort::AUFTRAG).join("freigabe.lock");
        let sperre = match fs::File::create(&sperrdatei).and_then(|datei| datei.lock().map(|()| datei)) {
            Ok(sperre) => sperre,
            Err(fehler) => {
                Self::log("alle", &[("wo", &sperrdatei.to_string_lossy()), ("dauer", &Self::dauer(beginn)), ("ergebnis", &format!("Sperre nicht möglich: {fehler}"))]);
                return 1;
            }
        };
        let liste = self.liste();
        let mut zahl = 0_usize;
        for (ordner, eigene, fremde) in Self::KAESTEN {
            let kasten = self.ort(ordner);
            let briefe = match Briefkasten::neu(&kasten).briefe() {
                Ok(briefe) => briefe,
                Err(fehler) => {
                    Self::log("briefkasten", &[("wo", &kasten.to_string_lossy()), ("ergebnis", &format!("nicht lesbar: {fehler}"))]);
                    continue;
                }
            };
            for brief in &briefe {
                let start = Instant::now();
                let ergebnis = self.bearbeiten(brief, eigene, fremde, &liste);
                Self::log("brief", &[("wo", &brief.pfad.to_string_lossy()), ("dauer", &Self::dauer(start)), ("ergebnis", &ergebnis)]);
            }
            zahl += briefe.len();
        }
        self.wiederaufnehmen(&liste);
        drop(sperre);
        Self::log("alle", &[("wo", &self.ort(Ort::AUFTRAG).to_string_lossy()), ("dauer", &Self::dauer(beginn)), ("ergebnis", &format!("{zahl} Briefe"))]);
        0
    }
}

pub(crate) struct Aktualisierungsbrief {
    pub(crate) root: bool,
    pub(crate) paket: String,
    pub(crate) bekannt: bool,
    pub(crate) selbst: bool,
}

impl Part for Aktualisierungsbrief {
    type Level = Tier<3>;
    const NAME: &'static str = "Aktualisierungsbrief";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Das Einspielen läuft als root", holds: |brief| brief.root },
        Rule { text: "Der Brief nennt ein Paket der Werft", holds: |brief| Aktualisierungsbrief::paket_passt(&brief.paket) && brief.bekannt && brief.selbst },
    ];
}

impl Domain for Aktualisierungsbrief {}

impl Aktualisierungsbrief {
    pub(crate) const ENDUNG: &'static str = ".tar";
    pub(crate) const SHA: usize = 12;

    pub(crate) fn paket_passt(name: &str) -> bool {
        let Some(kern) = name.strip_suffix(Self::ENDUNG).filter(|kern| kern.is_ascii() && kern.len() > Self::SHA + 1) else { return false };
        let (vorn, sha) = kern.split_at(kern.len() - Self::SHA);
        let Some(vorn) = vorn.strip_suffix('-') else { return false };
        sha.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) && !vorn.is_empty() && vorn.bytes().all(|byte| byte.is_ascii_digit() || byte == b'-')
    }
}

pub(crate) struct Aktualisierung<P: Prozess = Prozesse, A: Anfrage = Lokal, B: Besitzer = Chown> {
    pub(crate) wurzel: PathBuf,
    pub(crate) port: u16,
    pub(crate) tagebuch: Option<Tagebuch>,
    pub(crate) prozess: P,
    pub(crate) anfrage: A,
    pub(crate) besitzer: B,
    pub(crate) uhr: fn() -> f64,
    pub(crate) root: fn() -> bool,
    pub(crate) warten: Duration,
    pub(crate) takt: Duration,
}

impl<P: Prozess, A: Anfrage, B: Besitzer> Part for Aktualisierung<P, A, B> {
    type Level = Tier<3>;
    const NAME: &'static str = "Aktualisierung";
}

impl<P: Prozess, A: Anfrage, B: Besitzer> Domain for Aktualisierung<P, A, B> {}

impl Aktualisierung {
    pub(crate) fn neu() -> Self {
        let ort = Ort::umgebung().ok();
        let port = ort.as_ref().map_or(Ort::STANDARDPORT, Ort::port);
        Self::mit(PathBuf::from("/"), port, ort.map(|ort| Tagebuch::fuer(&ort)), Prozesse, Lokal, Chown)
    }
}

impl<P: Prozess, A: Anfrage, B: Besitzer> Aktualisierung<P, A, B> {
    pub(crate) const PAKET: &'static str = "/opt/strecke.paket";
    pub(crate) const PROBE: u16 = 8443;
    pub(crate) const EINHEIT: &'static str = "werft-probe.service";
    pub(crate) const SEITE: &'static str = "pruef-seite.service";
    pub(crate) const WARTEN: Duration = Duration::from_secs(45);
    pub(crate) const TAKT: Duration = Duration::from_secs(1);
    pub(crate) const VERSUCH: Duration = Duration::from_secs(5);
    pub(crate) const UEBERSETZEN: Duration = Duration::from_secs(120);
    pub(crate) const NEUSTART: Duration = Duration::from_secs(90);
    pub(crate) const ALTER: f64 = 86_400.0;
    pub(crate) const WEG: &'static [&'static str] = &["systemd", "tower-pruef"];
    pub(crate) const SEITEN: &'static [&'static str] = &["/api/status", "/", "/app.js", "/styles.css"];
    pub(crate) const UMGEBUNG: &'static [&'static str] = &["HOME=/srv/seite", "PATH=/usr/local/bin:/usr/bin:/bin"];
    pub(crate) const PYTHON: &'static str = "python3";
    pub(crate) const ORDNERRECHT: u32 = 0o755;
    pub(crate) const DATEIRECHT: u32 = 0o644;
    pub(crate) const AUSZUG: usize = 600;
    pub(crate) const MELDUNG: usize = 600;

    pub(crate) fn mit(wurzel: PathBuf, port: u16, tagebuch: Option<Tagebuch>, prozess: P, anfrage: A, besitzer: B) -> Self {
        Self { wurzel, port, tagebuch, prozess, anfrage, besitzer, uhr: Uhr::jetzt, root: Startpaket::als_root, warten: Self::WARTEN, takt: Self::TAKT }
    }

    pub(crate) fn ort(&self, fest: &str) -> PathBuf {
        self.wurzel.join(fest.trim_start_matches('/'))
    }

    pub(crate) fn dauer(beginn: Instant) -> String {
        format!("{:.1} s", beginn.elapsed().as_secs_f64())
    }

    pub(crate) fn alle(&self) -> i32 {
        let beginn = Instant::now();
        let kasten = self.ort(Ort::AKTUALISIERUNG);
        let briefe = match Briefkasten::neu(&kasten).briefe() {
            Ok(briefe) => briefe,
            Err(fehler) => {
                Self::log("alle", &[("wo", &kasten.to_string_lossy()), ("dauer", &Self::dauer(beginn)), ("ergebnis", &format!("Briefkasten nicht lesbar: {fehler}"))]);
                return 1;
            }
        };
        self.alte_pakete();
        let Some((letzter, frueher)) = briefe.split_last() else {
            Self::log("alle", &[("wo", &kasten.to_string_lossy()), ("dauer", &Self::dauer(beginn)), ("ergebnis", "keine Briefe")]);
            return 0;
        };
        for brief in frueher {
            self.wegraeumen(brief);
        }
        let daten = letzter.inhalt.as_ref().ok().map(|paare| JsonWert::Tafel(paare.clone())).unwrap_or(JsonWert::Nichts);
        let liste = Projektliste::oeffnen(&self.ort(Ort::PROJEKTLISTE));
        let projekt = self.projekt(&liste, &Projektliste::wort(daten.feld("projekt")));
        let fehlt = Aktualisierungsbrief { root: (self.root)(), paket: Self::paketname(&daten), bekannt: projekt.bekannt, selbst: projekt.selbst() }.broken();
        let bericht = if fehlt.is_empty() { self.einspielen(&projekt, &daten) } else { format!("Brief {} abgelehnt: {}", letzter.name(), fehlt.join(", ")) };
        self.wegraeumen(letzter);
        Self::log("alle", &[("wo", &kasten.to_string_lossy()), ("dauer", &Self::dauer(beginn)), ("ergebnis", &bericht)]);
        0
    }

    pub(crate) fn projekt(&self, liste: &Projektliste, kennung: &str) -> Projekt {
        let programm = env::current_exe().unwrap_or_else(|_| Path::new(Ort::PROGRAMM).join("werft"));
        Projekt::aus(liste, kennung, &self.ort(Ort::PROJEKTE), &self.ort(Ort::REGELN), programm)
    }

    pub(crate) fn paketname(daten: &JsonWert) -> String {
        daten.feld("paket").map(|wert| Projektliste::wort(Some(wert))).unwrap_or_default()
    }

    pub(crate) fn alte_pakete(&self) {
        let Ok(eintraege) = fs::read_dir(self.ort(Ort::PAKETE)) else { return };
        let grenze = (self.uhr)() - Self::ALTER;
        for pfad in eintraege.flatten().map(|eintrag| eintrag.path()).filter(|pfad| pfad.extension() == Some(OsStr::new("tar"))) {
            let zeit = fs::metadata(&pfad).and_then(|art| art.modified()).ok().and_then(|zeit| zeit.duration_since(UNIX_EPOCH).ok()).map(|zeit| zeit.as_secs_f64());
            if zeit.is_some_and(|zeit| zeit < grenze) {
                let _ = fs::remove_file(&pfad);
                Self::log("paket", &[("wo", &pfad.to_string_lossy()), ("ergebnis", "älter als ein Tag, entfernt")]);
            }
        }
    }

    pub(crate) fn wegraeumen(&self, brief: &Brief) {
        let daten = brief.inhalt.as_ref().ok().map(|paare| JsonWert::Tafel(paare.clone())).unwrap_or(JsonWert::Nichts);
        let paket = Self::paketname(&daten);
        if Aktualisierungsbrief::paket_passt(&paket) {
            let _ = fs::remove_file(self.ort(Ort::PAKETE).join(&paket));
        }
        if let Err(fehler) = fs::remove_file(&brief.pfad)
            && fehler.kind() != io::ErrorKind::NotFound
        {
            Self::log("brief", &[("wo", &brief.pfad.to_string_lossy()), ("ergebnis", &format!("bleibt liegen: {fehler}"))]);
        }
    }

    pub(crate) fn einspielen(&self, projekt: &Projekt, brief: &JsonWert) -> String {
        let eintrag = Stand::oeffnen(&self.ort(Ort::STAND)).projekt(&projekt.kennung);
        let ergebnis = self.auspacken(&self.ort(Ort::PAKETE).join(Self::paketname(brief))).and_then(|()| self.probe()).and_then(|()| self.umschalten());
        let grund = ergebnis.err().unwrap_or_default();
        self.ende(projekt, &eintrag, brief, grund.is_empty(), &grund)
    }

    pub(crate) fn rechte(pfad: &Path) -> io::Result<()> {
        let art = fs::symlink_metadata(pfad)?;
        if art.is_dir() {
            fs::set_permissions(pfad, fs::Permissions::from_mode(Self::ORDNERRECHT))?;
            for eintrag in fs::read_dir(pfad)? {
                Self::rechte(&eintrag?.path())?;
            }
            return Ok(());
        }
        fs::set_permissions(pfad, fs::Permissions::from_mode(Self::DATEIRECHT))
    }

    pub(crate) fn auspacken(&self, datei: &Path) -> Result<(), String> {
        let (zwischen, neu) = (self.ort(Self::PAKET), self.ort(Ort::PROGRAMM_NEU));
        let fehler = |grund: io::Error| grund.to_string();
        for ordner in [&zwischen, &neu] {
            let _ = fs::remove_dir_all(ordner);
        }
        std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), Self::ORDNERRECHT).create(&zwischen).map_err(fehler)?;
        let roh = fs::read(datei).map_err(|grund| format!("{} nicht lesbar: {grund}", datei.display()))?;
        let zahl = Archiv::auspacken(&roh, &zwischen)?;
        let quelle = zwischen.join("strecke");
        if !quelle.join("strecke.py").is_file() {
            let _ = fs::remove_dir_all(&zwischen);
            return Err("Im Paket fehlt strecke/strecke.py".into());
        }
        for name in Self::WEG {
            let ziel = quelle.join(name);
            match fs::symlink_metadata(&ziel) {
                Ok(art) if art.is_dir() => fs::remove_dir_all(&ziel).map_err(fehler)?,
                Ok(_) => fs::remove_file(&ziel).map_err(fehler)?,
                Err(_) => {}
            }
        }
        fs::rename(&quelle, &neu).map_err(fehler)?;
        let _ = fs::remove_dir_all(&zwischen);
        Self::rechte(&neu).map_err(fehler)?;
        Self::log("auspacken", &[("wo", &neu.to_string_lossy()), ("ergebnis", &format!("{zahl} Einträge"))]);
        let mut umgebung: Vec<(OsString, OsString)> = env::vars_os().collect();
        umgebung.push(("PYTHONPYCACHEPREFIX".into(), "/tmp/werft-pycache".into()));
        let befehl = Befehl::neu([OsString::from(Self::PYTHON), "-m".into(), "compileall".into(), "-q".into(), neu.clone().into()]).mit_umgebung(umgebung).mit_zeit(Self::UEBERSETZEN);
        let ausgabe = befehl.roh(&self.prozess).map_err(|fehlschlag| fehlschlag.to_string())?;
        if ausgabe.code != 0 {
            let zahl = ausgabe.aus.chars().count();
            let auszug: String = ausgabe.aus.chars().skip(zahl.saturating_sub(Self::AUSZUG)).collect();
            return Err(format!("Die neue Fassung lässt sich nicht übersetzen: {auszug}"));
        }
        Ok(())
    }

    pub(crate) fn dienst(&self, argumente: &[&str], zeit: Duration) -> Option<Ausgabe> {
        let mut alle = vec!["systemctl"];
        alle.extend_from_slice(argumente);
        Befehl::neu(alle).mit_zeit(zeit).roh(&self.prozess).ok()
    }

    pub(crate) fn probe(&self) -> Result<(), String> {
        let neu = self.ort(Ort::PROGRAMM_NEU);
        let _ = self.dienst(&["stop", Self::EINHEIT], Self::NEUSTART);
        let mut argumente: Vec<OsString> = ["systemd-run", "--quiet", "--collect"].into_iter().map(OsString::from).collect();
        argumente.push(format!("--unit={}", Self::EINHEIT).into());
        argumente.extend(["--uid=seite", "--gid=seite"].into_iter().map(OsString::from));
        let mut ordner = OsString::from("--working-directory=");
        ordner.push(&neu);
        argumente.push(ordner);
        argumente.extend(Self::UMGEBUNG.iter().map(|wert| OsString::from(format!("--setenv={wert}"))));
        argumente.push(format!("--setenv=WERFT_PORT={}", Self::PROBE).into());
        argumente.extend([OsString::from(Self::PYTHON), "-B".into(), neu.join("strecke.py").into(), "seite".into()]);
        Befehl::neu(argumente).mit_zeit(Self::NEUSTART).ausfuehren(&self.prozess).map_err(|fehlschlag| fehlschlag.to_string())?;
        let bereit = self.antwortet(Self::PROBE, true);
        let _ = self.dienst(&["stop", Self::EINHEIT], Self::NEUSTART);
        if bereit { Ok(()) } else { Err("Die neue Werft antwortet im Probelauf nicht. Die alte läuft unverändert weiter".into()) }
    }

    pub(crate) fn seite(&self, port: u16, pfad: &str) -> bool {
        let gesuch = Gesuch::neu("GET", format!("{}{port}{pfad}", Lokal::ADRESSE), Self::VERSUCH);
        let Ok(antwort) = gesuch.schicken(&self.anfrage) else { return false };
        antwort.erfolg() && (pfad != "/api/status" || JsonLeser::lesen(&antwort.inhalt).is_ok_and(|daten| daten.feld("projekte").is_some()))
    }

    pub(crate) fn antwortet(&self, port: u16, probe: bool) -> bool {
        let ende = Instant::now() + self.warten;
        while Instant::now() < ende {
            if probe && self.dienst(&["is-active", "--quiet", Self::EINHEIT], Self::VERSUCH).is_none_or(|ausgabe| ausgabe.code != 0) {
                return false;
            }
            if Self::SEITEN.iter().all(|pfad| self.seite(port, pfad)) {
                return true;
            }
            std::thread::sleep(self.takt.min(ende.saturating_duration_since(Instant::now())));
        }
        false
    }

    pub(crate) fn umschalten(&self) -> Result<(), String> {
        let (ziel, neu, alt) = (self.ort(Ort::PROGRAMM), self.ort(Ort::PROGRAMM_NEU), self.ort(Ort::PROGRAMM_ALT));
        let fehler = |grund: io::Error| grund.to_string();
        let _ = fs::remove_dir_all(&alt);
        fs::rename(&ziel, &alt).map_err(fehler)?;
        fs::rename(&neu, &ziel).map_err(fehler)?;
        let _ = self.dienst(&["restart", Self::SEITE], Self::NEUSTART);
        if self.antwortet(self.port, false) {
            Self::log("umschalten", &[("wo", &ziel.to_string_lossy()), ("ergebnis", "neue Fassung läuft")]);
            return Ok(());
        }
        fs::rename(&ziel, &neu).map_err(fehler)?;
        fs::rename(&alt, &ziel).map_err(fehler)?;
        let _ = self.dienst(&["restart", Self::SEITE], Self::NEUSTART);
        Self::log("umschalten", &[("wo", &ziel.to_string_lossy()), ("ergebnis", "Rückfall auf die alte Fassung")]);
        Err("Die neue Werft lief nach dem Umschalten nicht. Die alte Fassung läuft wieder".into())
    }

    pub(crate) fn ende(&self, projekt: &Projekt, eintrag: &JsonWert, brief: &JsonWert, ok: bool, grund: &str) -> String {
        let version = [brief.feld("version"), eintrag.feld("version")].into_iter().flatten().find(|wert| KiKasse::wahr(wert)).map(|wert| Projektliste::wort(Some(wert))).unwrap_or_default();
        if matches!(eintrag, JsonWert::Tafel(paare) if !paare.is_empty()) {
            let mut neu = eintrag.clone();
            neu.setzen("status", JsonWert::Text(if ok { "veröffentlicht" } else { "verworfen" }.into()));
            neu.setzen("meldung", JsonWert::Text(grund.chars().take(Self::MELDUNG).collect()));
            let datei = self.ort(Ort::STAND);
            let besitzer = || Benutzerdatenbank::unter(&self.wurzel).besitzer("freigabe");
            let geschrieben =
                Stand::oeffnen(&datei).setzen(&projekt.kennung, neu, (self.uhr)()).and_then(|()| besitzer()).and_then(|(kennung, gruppe)| self.besitzer.uebergeben(&datei, kennung, gruppe));
            if let Err(fehler) = geschrieben {
                Self::log("stand", &[("wo", &datei.to_string_lossy()), ("ergebnis", &format!("nicht geschrieben: {fehler}"))]);
            }
        }
        let text = if ok { format!("{} {version} läuft jetzt auf dem Tower", projekt.titel()) } else { format!("{} {version} nicht eingespielt: {grund}", projekt.titel()) };
        if let Some(tagebuch) = &self.tagebuch
            && let Err(fehler) = tagebuch.schreiben("freigabe", &text, &projekt.kennung)
        {
            Self::log("tagebuch", &[("wo", &projekt.kennung), ("ergebnis", &format!("nicht geschrieben: {fehler}"))]);
        }
        Self::log("meldung", &[("wo", &projekt.kennung), ("ergebnis", &text), ("melder", "in Rust noch nicht angeschlossen, nur im Protokoll")]);
        let mut zurueck = eintrag.clone();
        if !matches!(zurueck, JsonWert::Tafel(_)) {
            zurueck = JsonWert::Tafel(Vec::new());
        }
        zurueck.setzen("version", JsonWert::Text(version));
        let freigabe = Freigabe::mit(self.wurzel.clone(), &Einstellungen::standard(), None, Prozesse, Https);
        if let Err(fehler) = freigabe.zurueckmelden(projekt, &zurueck, ok, grund) {
            Self::log("zurueckmelden", &[("wo", &projekt.kennung), ("ergebnis", &fehler)]);
        }
        text
    }
}

pub(crate) struct Einrichtungslage {
    pub(crate) root: bool,
    pub(crate) ubuntu: bool,
    pub(crate) python: bool,
}

impl Part for Einrichtungslage {
    type Level = Tier<3>;
    const NAME: &'static str = "Einrichtungslage";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Die Einrichtung läuft als root", holds: |lage| lage.root },
        Rule { text: "Der Rechner läuft mit Ubuntu", holds: |lage| lage.ubuntu },
        Rule { text: "Python ist mindestens 3.12", holds: |lage| lage.python },
    ];
}

impl Domain for Einrichtungslage {}

pub(crate) type Schritt<E> = (&'static str, fn(&E) -> bool, fn(&E) -> Result<(), String>);

pub(crate) struct Einrichtung<P: Prozess = Prozesse, B: Besitzer = Chown> {
    pub(crate) wurzel: PathBuf,
    pub(crate) code: PathBuf,
    pub(crate) programm: PathBuf,
    pub(crate) prozess: P,
    pub(crate) besitzer: B,
    pub(crate) root: fn() -> bool,
}

impl<P: Prozess, B: Besitzer> Part for Einrichtung<P, B> {
    type Level = Tier<3>;
    const NAME: &'static str = "Einrichtung";
}

impl<P: Prozess, B: Besitzer> Domain for Einrichtung<P, B> {}

impl Einrichtung {
    pub(crate) fn neu() -> Self {
        let arbeit = env::current_dir().map(|ordner| ordner.join("strecke")).ok().filter(|ordner| ordner.join("strecke.py").is_file());
        let code = arbeit.unwrap_or_else(|| Ort::umgebung().map_or_else(|_| PathBuf::from(Ort::PROGRAMM), |ort| ort.code().to_path_buf()));
        let programm = env::current_exe().unwrap_or_else(|_| Path::new(Ort::PROGRAMM).join("werft"));
        Self::mit(PathBuf::from("/"), code, programm, Prozesse, Chown)
    }
}

impl<P: Prozess + Clone, B: Besitzer> Einrichtung<P, B> {
    pub(crate) const PAKETE: &'static [&'static str] = &["git", "curl", "jq", "perl", "lsof", "openssl", "ufw", "build-essential", "pkg-config", "python3", "ca-certificates", "iproute2", "unzip"];
    pub(crate) const BENUTZER: &'static [(&'static str, &'static [&'static str])] = &[("pruef", &[]), ("seite", &[]), ("freigabe", &["pruef"]), ("vorschau", &[])];
    pub(crate) const ORDNER: &'static [(&'static str, &'static str, &'static str, u32)] = &[
        (Ort::PRUEF, "pruef", "pruef", 0o750),
        (Ort::PROJEKTE, "pruef", "pruef", 0o775),
        (Ort::STRECKE, "pruef", "pruef", 0o755),
        (Ort::BERICHTE, "pruef", "pruef", 0o775),
        (Ort::KI, "pruef", "pruef", 0o775),
        ("/srv/pruef/.claude", "pruef", "pruef", 0o775),
        (Ort::SEITENHEIM, "seite", "seite", 0o755),
        (Ort::TLS, "seite", "seite", 0o700),
        (Ort::FREIGABEHEIM, "freigabe", "freigabe", 0o700),
        (Ort::ARBEIT, "freigabe", "freigabe", 0o700),
        ("/srv/freigabe/.config", "freigabe", "freigabe", 0o700),
        (Ort::TRESOR, "freigabe", "freigabe", 0o700),
        (Ort::AUFTRAG, "freigabe", "freigabe", 0o755),
        (Ort::AKTUALISIERUNG, "freigabe", "freigabe", 0o755),
        (Ort::PAKETE, "freigabe", "freigabe", 0o755),
        (Ort::ENTSCHEIDUNGEN, "freigabe", "seite", 0o2770),
        (Ort::SCHLUESSELBRIEFE, "root", "seite", 0o730),
        (Ort::VORSCHLAEGE, "freigabe", "pruef", 0o2770),
        (Ort::WUENSCHE, "seite", "pruef", 0o2770),
        (Ort::VORSCHAUBRIEFE, "freigabe", "seite", 0o2770),
        (Ort::VORSCHAU, "vorschau", "vorschau", 0o755),
        ("/srv/vorschau/projekte", "vorschau", "vorschau", 0o755),
        ("/srv/vorschau/daten", "vorschau", "vorschau", 0o755),
        ("/srv/vorschau/werft", "root", "root", 0o755),
        ("/usr/local/lib/strecke", "root", "root", 0o755),
        ("/etc/werft", "root", "root", 0o755),
    ];
    pub(crate) const ZWISCHEN: &'static str = "/opt/strecke.einrichtung";
    pub(crate) const WEG: &'static [&'static str] = &["systemd", "tower-pruef", "__pycache__", ".DS_Store"];
    pub(crate) const NODE: &'static str = "v24.20.0";
    pub(crate) const PNPM: &'static str = "11.24.0";
    pub(crate) const RUST: &'static [(&'static str, &'static str)] = &[("pruef", "default"), ("freigabe", "minimal"), ("vorschau", "minimal")];
    pub(crate) const UV: &'static [&'static str] = &["pruef", "vorschau"];
    pub(crate) const STARTEN: &'static [&'static str] = &[
        "pruef-seite.service",
        "pruef-lauf.timer",
        "pruef-nacharbeit.path",
        "pruef-wunsch.path",
        "freigabe.path",
        "freigabe.timer",
        "tresor.path",
        "console.path",
        "console.timer",
        "werft-update.path",
        "werft-vorschau-bau.path",
    ];
    pub(crate) const PORTE: &'static [&'static str] = &["22", "443", "9001:9020"];
    pub(crate) const GESCHUETZT: &'static [&'static str] = &["pruef-lauf.service", "pruef-nacharbeit.service", "pruef-seite.service", "freigabe.service", "tresor.service", "console.service"];
    pub(crate) const EINHEITEN: &'static str = "/etc/systemd/system";
    pub(crate) const OS: &'static str = "/etc/os-release";
    pub(crate) const CLAUDE_HEIM: &'static str = "/root/werft-claude";
    pub(crate) const STARTPAKET_QUELLE: &'static str = "/root/werft-startpaket";
    pub(crate) const AKTIV: &'static str = "Status: active";
    pub(crate) const ZEIT: Duration = Duration::from_secs(1800);
    pub(crate) const ALS_ZEIT: Duration = Duration::from_secs(3600);
    pub(crate) const KURZ: Duration = Duration::from_secs(10);
    pub(crate) const MELDUNG: usize = 800;
    pub(crate) const DATEIRECHT: u32 = 0o644;
    pub(crate) const ORDNERRECHT: u32 = 0o755;
    pub(crate) const PROGRAMMRECHT: u32 = 0o755;
    pub(crate) const PRIVAT: u32 = 0o700;
    pub(crate) const SCHRITTE: &'static [Schritt<Self>] = &[
        ("Systempakete", Self::pakete_fehlen, Self::pakete),
        ("Benutzer pruef, seite, freigabe, vorschau", Self::benutzer_fehlen, Self::benutzer),
        ("Ordner und Rechte unter /srv", Self::ordner_falsch, Self::ordner),
        ("Einstellungen dieses Rechners", Self::einstellungen_fehlen, Self::einstellungen_anlegen),
        ("Programm der Werft nach /opt/strecke", Self::code_anders, Self::code_einspielen),
        ("Rust für pruef, freigabe, vorschau", Self::rust_fehlt, Self::rust),
        ("uv für pruef und vorschau", Self::uv_fehlt, Self::uv),
        ("Node, pnpm, pyright und Playwright für pruef", Self::node_fehlt, Self::node),
        ("Claude Code als KI-Werkzeug", Self::claude_fehlt, Self::claude),
        ("Startpaket mit Gesetzen und Riegeln", Self::startpaket_fehlt, Self::startpaket),
        ("Dienste der Werft", Self::einheiten_anders, Self::einheiten),
        ("Firewall für Seite, Vorschau und SSH aus dem Heimnetz", Self::firewall_fehlt, Self::firewall),
    ];

    pub(crate) fn mit(wurzel: PathBuf, code: PathBuf, programm: PathBuf, prozess: P, besitzer: B) -> Self {
        Self { wurzel, code, programm, prozess, besitzer, root: Startpaket::als_root }
    }

    pub(crate) fn ort(&self, fest: &str) -> PathBuf {
        self.wurzel.join(fest.trim_start_matches('/'))
    }

    pub(crate) fn einstellungen(&self) -> Einstellungen {
        Einstellungen::lesen(&self.ort(Ort::EINSTELLUNGEN))
    }

    pub(crate) fn texte(wert: Option<&JsonWert>) -> Vec<String> {
        match wert {
            Some(JsonWert::Liste(werte)) => werte.iter().map(|wert| Projektliste::wort(Some(wert))).collect(),
            _ => Vec::new(),
        }
    }

    pub(crate) fn werkzeug(&self, name: &str, standard: &str) -> String {
        match self.einstellungen().wert(name) {
            Some(JsonWert::Text(wert)) if !wert.trim().is_empty() => wert.trim().to_string(),
            _ => standard.to_string(),
        }
    }

    pub(crate) fn befehl(&self, argumente: &[&str], umgebung: &[(&str, &str)], zeit: Duration) -> Result<Ausgabe, String> {
        let mut befehl = Befehl::neu(argumente.iter().copied()).mit_zeit(zeit);
        if !umgebung.is_empty() {
            let mut alle: Vec<(OsString, OsString)> = env::vars_os().filter(|(name, _)| !umgebung.iter().any(|(eigen, _)| name == eigen)).collect();
            alle.extend(umgebung.iter().map(|(name, wert)| (OsString::from(name), OsString::from(wert))));
            befehl = befehl.mit_umgebung(alle);
        }
        befehl.roh(&self.prozess).map_err(|fehlschlag| fehlschlag.to_string())
    }

    pub(crate) fn pflicht(&self, argumente: &[&str], umgebung: &[(&str, &str)], zeit: Duration) -> Result<String, String> {
        let ausgabe = self.befehl(argumente, umgebung, zeit)?;
        if ausgabe.code == 0 {
            return Ok(ausgabe.aus);
        }
        let meldung = if ausgabe.fehler.trim().is_empty() { ausgabe.aus.trim() } else { ausgabe.fehler.trim() };
        let zahl = meldung.chars().count();
        let ende: String = meldung.chars().skip(zahl.saturating_sub(Self::MELDUNG)).collect();
        Err(format!("{} scheiterte: {ende}", argumente.iter().take(4).copied().collect::<Vec<_>>().join(" ")))
    }

    pub(crate) fn gelingt(&self, argumente: &[&str]) -> bool {
        self.befehl(argumente, &[], Self::ZEIT).is_ok_and(|ausgabe| ausgabe.code == 0)
    }

    pub(crate) fn knoten(&self, heim: &str) -> String {
        format!("{heim}/.nvm/versions/node/{}/bin", self.werkzeug("node", Self::NODE))
    }

    pub(crate) fn als(&self, benutzer: &str, skript: &str) -> Result<String, String> {
        let heim = format!("/srv/{benutzer}");
        let pfad = format!("PATH={heim}/.cargo/bin:{heim}/.local/bin:{}:/usr/bin:/bin", self.knoten(&heim));
        let heimat = format!("HOME={heim}");
        self.pflicht(&["runuser", "-u", benutzer, "--", "env", "-i", &heimat, "TMPDIR=/tmp", "LANG=C.UTF-8", &pfad, "sh", "-c", skript], &[], Self::ALS_ZEIT)
    }

    pub(crate) fn lage(&self) -> Einrichtungslage {
        let ubuntu = fs::read_to_string(self.ort(Self::OS)).is_ok_and(|text| text.to_lowercase().contains("ubuntu"));
        let python = self.gelingt(&["python3", "-c", "import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)"]);
        Einrichtungslage { root: (self.root)(), ubuntu, python }
    }

    pub(crate) fn ausfuehren(&self, nur_pruefen: bool, aus: &mut dyn io::Write) -> Result<i32, String> {
        let schreiben = |aus: &mut dyn io::Write, text: &str| writeln!(aus, "{text}").and_then(|()| aus.flush()).map_err(|fehler| format!("Ausgabe nicht möglich: {fehler}"));
        let fehlt = self.lage().broken();
        if !fehlt.is_empty() {
            Self::log("ausfuehren", &[("ergebnis", &format!("Abbruch: {}", fehlt.join(", ")))]);
            schreiben(aus, &format!("Abbruch: {}", fehlt.join(", ")))?;
            return Ok(2);
        }
        let mut offen = 0_usize;
        for (titel, noetig, tun) in Self::SCHRITTE {
            if !noetig(self) {
                schreiben(aus, &format!("- {titel}: fertig"))?;
                continue;
            }
            offen += 1;
            if nur_pruefen {
                Self::log("schritt", &[("wo", titel), ("ergebnis", "fehlt")]);
                schreiben(aus, &format!("- {titel}: fehlt"))?;
                continue;
            }
            schreiben(aus, &format!("- {titel}: wird eingerichtet …"))?;
            let beginn = Instant::now();
            let ergebnis = tun(self);
            let bericht = ergebnis.as_ref().map_or_else(Clone::clone, |()| "eingerichtet".to_string());
            Self::log("schritt", &[("wo", titel), ("dauer", &format!("{:.1} s", beginn.elapsed().as_secs_f64())), ("ergebnis", &bericht)]);
            ergebnis.map_err(|fehler| format!("{titel}: {fehler}"))?;
            schreiben(aus, &format!("  {titel}: fertig"))?;
        }
        if nur_pruefen {
            schreiben(aus, &if offen > 0 { format!("{offen} Schritte offen") } else { "Alles eingerichtet".to_string() })?;
            return Ok(i32::from(offen > 0));
        }
        let adresse = Projektliste::wort(self.einstellungen().wert("adresse"));
        schreiben(aus, &format!("Die Werft läuft: https://{adresse}  Schlüssel trägst du dort im Tresor ein."))?;
        Ok(0)
    }

    pub(crate) fn pakete_fehlen(&self) -> bool {
        Self::PAKETE.iter().any(|paket| !self.gelingt(&["dpkg", "-s", paket]))
    }

    pub(crate) fn pakete(&self) -> Result<(), String> {
        let umgebung = [("DEBIAN_FRONTEND", "noninteractive")];
        self.pflicht(&["apt-get", "update", "-q"], &umgebung, Self::ZEIT)?;
        let mut argumente = vec!["apt-get", "install", "-y", "-q"];
        argumente.extend_from_slice(Self::PAKETE);
        self.pflicht(&argumente, &umgebung, Self::ZEIT).map(|_| ())
    }

    pub(crate) fn benutzer_fehlen(&self) -> bool {
        Self::BENUTZER.iter().any(|(name, gruppen)| match self.befehl(&["id", "-nG", name], &[], Self::ZEIT) {
            Ok(ausgabe) if ausgabe.code == 0 => !gruppen.iter().all(|gruppe| ausgabe.aus.split_whitespace().any(|vorhanden| vorhanden == *gruppe)),
            _ => true,
        })
    }

    pub(crate) fn benutzer(&self) -> Result<(), String> {
        for (name, _) in Self::BENUTZER {
            if !self.gelingt(&["id", name]) {
                let heim = format!("/srv/{name}");
                self.pflicht(&["useradd", "--system", "--home-dir", &heim, "--create-home", "--shell", "/usr/sbin/nologin", name], &[], Self::ZEIT)?;
            }
        }
        for (name, gruppen) in Self::BENUTZER {
            for gruppe in *gruppen {
                self.pflicht(&["usermod", "-aG", gruppe, name], &[], Self::ZEIT)?;
            }
        }
        Ok(())
    }

    pub(crate) fn kennungen(&self, besitzer: &str, gruppe: &str) -> Option<(u32, u32)> {
        let datenbank = Benutzerdatenbank::unter(&self.wurzel);
        let kennung = Benutzerdatenbank::suchen(&fs::read(&datenbank.passwd).ok()?, besitzer)?;
        let gruppe = Benutzerdatenbank::suchen(&fs::read(&datenbank.group).ok()?, gruppe)?;
        Some((kennung, gruppe))
    }

    pub(crate) fn ordner_falsch(&self) -> bool {
        use std::os::unix::fs::MetadataExt as _;
        Self::ORDNER.iter().any(|(pfad, besitzer, gruppe, modus)| {
            let Some(art) = fs::metadata(self.ort(pfad)).ok().filter(fs::Metadata::is_dir) else { return true };
            self.kennungen(besitzer, gruppe) != Some((art.uid(), art.gid())) || art.mode() & 0o7777 != *modus
        })
    }

    pub(crate) fn ordner(&self) -> Result<(), String> {
        for (pfad, besitzer, gruppe, modus) in Self::ORDNER {
            let ziel = self.ort(pfad);
            let fehler = |grund: io::Error| format!("{pfad}: {grund}");
            fs::create_dir_all(&ziel).map_err(fehler)?;
            let (kennung, gruppe) = self.kennungen(besitzer, gruppe).ok_or_else(|| format!("{pfad}: {besitzer} oder {gruppe} fehlt in der Benutzerdatenbank"))?;
            self.besitzer.uebergeben(&ziel, kennung, gruppe).map_err(fehler)?;
            fs::set_permissions(&ziel, fs::Permissions::from_mode(*modus)).map_err(fehler)?;
        }
        Ok(())
    }

    pub(crate) fn einstellungen_fehlen(&self) -> bool {
        !self.ort(Ort::EINSTELLUNGEN).is_file()
    }

    pub(crate) fn erkennen(route: &str, schnitt: &str) -> Result<Einstellungen, String> {
        let leer = |text: &str| if text.trim().is_empty() { "[]".to_string() } else { text.to_string() };
        let route = JsonLeser::lesen(leer(route).as_bytes()).map_err(|grund| format!("ip route unlesbar: {grund}"))?;
        let erste = match &route {
            JsonWert::Liste(liste) => liste.first(),
            _ => None,
        };
        let adresse = erste
            .and_then(|erste| erste.feld("prefsrc"))
            .filter(|wert| KiKasse::wahr(wert))
            .map(|wert| Projektliste::wort(Some(wert)))
            .ok_or("Keine Standardroute gefunden. Ist der Rechner im Netz?")?;
        let schnitt = JsonLeser::lesen(leer(schnitt).as_bytes()).map_err(|grund| format!("ip addr unlesbar: {grund}"))?;
        let teile = match &schnitt {
            JsonWert::Liste(teile) => teile.as_slice(),
            _ => &[],
        };
        let laenge = teile
            .iter()
            .filter_map(|teil| match teil.feld("addr_info") {
                Some(JsonWert::Liste(eintraege)) => Some(eintraege),
                _ => None,
            })
            .flatten()
            .find(|eintrag| eintrag.feld("local").is_some_and(|lokal| Projektliste::wort(Some(lokal)) == adresse))
            .and_then(|eintrag| eintrag.feld("prefixlen"))
            .map(|laenge| Projektliste::wort(Some(laenge)))
            .ok_or_else(|| format!("Für {adresse} fehlt die Netzlänge"))?;
        let netz = Netz::cidr(&format!("{adresse}/{laenge}")).and_then(|netz| netz.v4_text()).ok_or_else(|| format!("{adresse}/{laenge} ist kein IPv4-Netz"))?;
        let mut einstellungen = Einstellungen::standard();
        einstellungen.mischen(vec![("adresse".into(), JsonWert::Text(adresse)), ("netze".into(), JsonWert::Liste(vec![JsonWert::Text(netz)]))]);
        Ok(einstellungen)
    }

    pub(crate) fn einstellungen_anlegen(&self) -> Result<(), String> {
        let route = self.pflicht(&["ip", "-4", "-j", "route", "show", "default"], &[], Self::KURZ)?;
        let geraet = JsonLeser::lesen(route.trim().as_bytes()).ok().and_then(|route| match route {
            JsonWert::Liste(liste) => liste.first().and_then(|erste| erste.feld("dev")).map(|geraet| Projektliste::wort(Some(geraet))),
            _ => None,
        });
        let schnitt = match geraet {
            Some(geraet) => self.pflicht(&["ip", "-4", "-j", "addr", "show", "dev", &geraet], &[], Self::KURZ)?,
            None => String::new(),
        };
        let einstellungen = Self::erkennen(&route, &schnitt)?;
        let datei = self.ort(Ort::EINSTELLUNGEN);
        JsonSchreiber::DATEI.ablegen_mit(&datei, &einstellungen.json(), Some(Self::DATEIRECHT)).map_err(|fehler| format!("{} ließ sich nicht schreiben: {fehler}", datei.display()))
    }

    pub(crate) fn dateien(wurzel: &Path) -> BTreeMap<PathBuf, PathBuf> {
        let mut dateien = BTreeMap::new();
        let mut offen = vec![wurzel.to_path_buf()];
        while let Some(ordner) = offen.pop() {
            let Ok(eintraege) = fs::read_dir(&ordner) else { continue };
            for pfad in eintraege.flatten().map(|eintrag| eintrag.path()) {
                if pfad.file_name().is_some_and(|name| Self::WEG.iter().any(|weg| name == *weg)) {
                    continue;
                }
                if pfad.is_dir() {
                    offen.push(pfad);
                } else if pfad.is_file()
                    && let Ok(relativ) = pfad.strip_prefix(wurzel)
                {
                    dateien.insert(relativ.to_path_buf(), pfad);
                }
            }
        }
        dateien
    }

    pub(crate) fn code_anders(&self) -> bool {
        let ziel = self.ort(Ort::PROGRAMM);
        if self.code == ziel {
            return false;
        }
        let (neu, alt) = (Self::dateien(&self.code), Self::dateien(&ziel));
        !neu.keys().eq(alt.keys()) || neu.iter().any(|(name, pfad)| fs::read(pfad).ok() != alt.get(name).and_then(|anders| fs::read(anders).ok()))
    }

    pub(crate) fn code_einspielen(&self) -> Result<(), String> {
        let (zwischen, ziel, alt) = (self.ort(Self::ZWISCHEN), self.ort(Ort::PROGRAMM), self.ort(Ort::PROGRAMM_ALT));
        let fehler = |grund: io::Error| grund.to_string();
        let _ = fs::remove_dir_all(&zwischen);
        fs::create_dir_all(&zwischen).map_err(fehler)?;
        let mut ordner: Vec<PathBuf> = vec![zwischen.clone()];
        let dateien = Self::dateien(&self.code);
        for (name, quelle) in &dateien {
            let datei = zwischen.join(name);
            if let Some(eltern) = datei.parent() {
                fs::create_dir_all(eltern).map_err(fehler)?;
                for vorfahr in eltern.ancestors().take_while(|vorfahr| vorfahr.starts_with(&zwischen) && *vorfahr != zwischen) {
                    if !ordner.iter().any(|bekannt| bekannt == vorfahr) {
                        ordner.push(vorfahr.to_path_buf());
                    }
                }
            }
            fs::copy(quelle, &datei).map_err(fehler)?;
            self.besitzer.uebergeben(&datei, 0, 0).map_err(fehler)?;
            fs::set_permissions(&datei, fs::Permissions::from_mode(Self::DATEIRECHT)).map_err(fehler)?;
        }
        for pfad in &ordner {
            self.besitzer.uebergeben(pfad, 0, 0).map_err(fehler)?;
            fs::set_permissions(pfad, fs::Permissions::from_mode(Self::ORDNERRECHT)).map_err(fehler)?;
        }
        let _ = fs::remove_dir_all(&alt);
        if ziel.is_dir() {
            fs::rename(&ziel, &alt).map_err(fehler)?;
        }
        fs::rename(&zwischen, &ziel).map_err(fehler)?;
        Self::log("code", &[("wo", &ziel.to_string_lossy()), ("ergebnis", &format!("{} Dateien eingespielt", dateien.len()))]);
        Ok(())
    }

    pub(crate) fn rust_fehlt(&self) -> bool {
        !Self::RUST.iter().all(|(name, _)| self.ort(&format!("/srv/{name}/.cargo/bin/cargo")).is_file()) || !self.ort("/srv/pruef/.cargo/bin/cargo-miri").is_file()
    }

    pub(crate) fn rust(&self) -> Result<(), String> {
        for (name, profil) in Self::RUST {
            if !self.ort(&format!("/srv/{name}/.cargo/bin/cargo")).is_file() {
                self.als(name, &format!("curl --proto =https --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path --profile {profil}"))?;
            }
        }
        self.als("pruef", "rustup toolchain install nightly --profile minimal --component miri,rust-src && rustup target add wasm32-unknown-unknown").map(|_| ())
    }

    pub(crate) fn uv_fehlt(&self) -> bool {
        !Self::UV.iter().all(|name| self.ort(&format!("/srv/{name}/.local/bin/uv")).is_file())
    }

    pub(crate) fn uv(&self) -> Result<(), String> {
        for name in Self::UV {
            if !self.ort(&format!("/srv/{name}/.local/bin/uv")).is_file() {
                self.als(name, "curl -LsSf https://astral.sh/uv/install.sh | env UV_NO_MODIFY_PATH=1 sh")?;
            }
        }
        Ok(())
    }

    pub(crate) fn node_fehlt(&self) -> bool {
        !self.ort(&format!("{}/pnpm", self.knoten(Ort::PRUEF))).is_file() || !self.ort("/srv/pruef/.local/bin/pyright").is_file()
    }

    pub(crate) fn node(&self) -> Result<(), String> {
        let node = self.werkzeug("node", Self::NODE);
        let pnpm = self.werkzeug("pnpm", Self::PNPM);
        self.als(
            "pruef",
            &format!(
                "curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh | PROFILE=/dev/null bash && . $HOME/.nvm/nvm.sh && nvm install {} && corepack enable && corepack prepare pnpm@{pnpm} --activate",
                node.trim_start_matches('v')
            ),
        )?;
        self.als("pruef", "uv tool install pyright && pnpm dlx playwright@1 install chromium-headless-shell")?;
        let knoten = self.knoten(Ort::PRUEF);
        let programm = format!("{knoten}/pnpm");
        let pfad = format!("{knoten}:/usr/bin:/bin");
        let _ = self.befehl(&[&programm, "dlx", "playwright@1", "install-deps", "chromium"], &[("PATH", &pfad), ("HOME", "/root")], Self::ZEIT);
        Ok(())
    }

    pub(crate) fn claude_fehlt(&self) -> bool {
        !self.ort(Ort::CLAUDE).is_file()
    }

    pub(crate) fn claude(&self) -> Result<(), String> {
        let heim = self.ort(Self::CLAUDE_HEIM);
        let _ = fs::remove_dir_all(&heim);
        std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), Self::PRIVAT).create(&heim).map_err(|fehler| fehler.to_string())?;
        let heimat = heim.to_string_lossy().into_owned();
        let ergebnis = self.pflicht(&["sh", "-c", "curl -fsSL https://claude.ai/install.sh | bash"], &[("HOME", &heimat)], Self::ZEIT).and_then(|_| {
            let programm = fs::canonicalize(heim.join(".local/bin/claude")).map_err(|fehler| format!("Claude Code fehlt nach der Installation: {fehler}"))?;
            let ziel = self.ort(Ort::CLAUDE);
            fs::copy(&programm, &ziel).and_then(|_| fs::set_permissions(&ziel, fs::Permissions::from_mode(Self::PROGRAMMRECHT))).map_err(|fehler| format!("{}: {fehler}", ziel.display()))
        });
        let _ = fs::remove_dir_all(&heim);
        ergebnis
    }

    pub(crate) fn startpaket_fehlt(&self) -> bool {
        !self.ort(Ort::PRUEF).join("claude").join("CLAUDE.md").is_file()
    }

    pub(crate) fn startpaket(&self) -> Result<(), String> {
        let quelle = self.ort(Self::STARTPAKET_QUELLE);
        let _ = fs::remove_dir_all(&quelle);
        let adresse = Projektliste::wort(self.einstellungen().wert("startpaket"));
        let ziel = quelle.to_string_lossy().into_owned();
        let ergebnis = self.pflicht(&["git", "clone", "--quiet", "--depth", "1", &adresse, &ziel], &[], Self::ZEIT).and_then(|_| {
            match Startpaket::mit(quelle.clone(), self.ort(Ort::PRUEF), self.root).einrichten(&mut io::sink())? {
                0 => Ok(()),
                code => Err(format!("Startpaket nicht eingerichtet (Code {code})")),
            }
        });
        let _ = fs::remove_dir_all(&quelle);
        ergebnis
    }

    pub(crate) fn einheitsdateien(&self) -> Vec<PathBuf> {
        let mut dateien: Vec<PathBuf> = fs::read_dir(self.code.join("systemd"))
            .map(|eintraege| {
                eintraege.flatten().map(|eintrag| eintrag.path()).filter(|pfad| pfad.file_name().and_then(OsStr::to_str).is_some_and(|name| !name.starts_with('.') && name.contains('.'))).collect()
            })
            .unwrap_or_default();
        dateien.sort();
        dateien
    }

    pub(crate) fn sperren(&self) -> Vec<(PathBuf, String)> {
        let pfade: Vec<String> = Self::texte(self.einstellungen().wert("gesperrt")).into_iter().map(|pfad| format!("-{pfad}")).collect();
        let inhalt = if pfade.is_empty() { "[Service]\n".to_string() } else { format!("[Service]\nInaccessiblePaths={}\n", pfade.join(" ")) };
        Self::GESCHUETZT.iter().map(|einheit| (self.ort(Self::EINHEITEN).join(format!("{einheit}.d")).join("werft-sperre.conf"), inhalt.clone())).collect()
    }

    pub(crate) fn einheiten_anders(&self) -> bool {
        let ordner = self.ort(Self::EINHEITEN);
        let anders = self.einheitsdateien().iter().any(|datei| datei.file_name().is_none_or(|name| fs::read(ordner.join(name)).ok() != fs::read(datei).ok()));
        if anders || self.sperren().iter().any(|(datei, inhalt)| fs::read_to_string(datei).ok().as_deref() != Some(inhalt.as_str())) {
            return true;
        }
        let mut argumente = vec!["systemctl", "is-enabled"];
        argumente.extend_from_slice(Self::STARTEN);
        let aktiv = self.befehl(&argumente, &[], Self::ZEIT).map(|ausgabe| ausgabe.aus.split_whitespace().map(str::to_string).collect::<Vec<_>>()).unwrap_or_default();
        aktiv != vec!["enabled".to_string(); Self::STARTEN.len()]
    }

    pub(crate) fn einheiten(&self) -> Result<(), String> {
        let ordner = self.ort(Self::EINHEITEN);
        let fehler = |pfad: &Path, grund: io::Error| format!("{}: {grund}", pfad.display());
        for datei in self.einheitsdateien() {
            let Some(name) = datei.file_name() else { continue };
            let ziel = ordner.join(name);
            fs::copy(&datei, &ziel).and_then(|_| fs::set_permissions(&ziel, fs::Permissions::from_mode(Self::DATEIRECHT))).map_err(|grund| fehler(&ziel, grund))?;
        }
        for (datei, inhalt) in self.sperren() {
            if let Some(eltern) = datei.parent()
                && let Err(grund) = std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), Self::ORDNERRECHT).create(eltern)
                && grund.kind() != io::ErrorKind::AlreadyExists
            {
                return Err(fehler(eltern, grund));
            }
            fs::write(&datei, &inhalt).and_then(|()| fs::set_permissions(&datei, fs::Permissions::from_mode(Self::DATEIRECHT))).map_err(|grund| fehler(&datei, grund))?;
        }
        Vorschau::mit(self.wurzel.clone(), &self.einstellungen(), self.programm.to_string_lossy().into_owned(), None, self.prozess.clone(), Https).einrichten()?;
        self.pflicht(&["systemctl", "daemon-reload"], &[], Self::ZEIT)?;
        let mut argumente = vec!["systemctl", "enable", "--now"];
        argumente.extend_from_slice(Self::STARTEN);
        self.pflicht(&argumente, &[], Self::ZEIT).map(|_| ())
    }

    pub(crate) fn firewall_fehlt(&self) -> bool {
        let stand = self.befehl(&["ufw", "status"], &[], Self::ZEIT).map(|ausgabe| ausgabe.aus).unwrap_or_default();
        let netze = Self::texte(self.einstellungen().wert("netze"));
        !stand.contains(Self::AKTIV) || Self::PORTE.iter().any(|port| netze.iter().any(|netz| !stand.lines().any(|zeile| zeile.contains(port) && zeile.contains(netz.as_str()))))
    }

    pub(crate) fn firewall(&self) -> Result<(), String> {
        for netz in Self::texte(self.einstellungen().wert("netze")) {
            for port in Self::PORTE {
                let kommentar = format!("werft {port}");
                self.pflicht(&["ufw", "allow", "from", &netz, "to", "any", "port", port, "proto", "tcp", "comment", &kommentar], &[], Self::ZEIT)?;
            }
        }
        if !self.pflicht(&["ufw", "status"], &[], Self::ZEIT)?.contains(Self::AKTIV) {
            self.pflicht(&["ufw", "--force", "enable"], &[], Self::ZEIT)?;
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct Account {
    pub(crate) id: i64,
    pub(crate) email: String,
    pub(crate) name: String,
    pub(crate) role: String,
    pub(crate) active: bool,
    pub(crate) tenant_id: i64,
    pub(crate) tenant: String,
}

impl Account {
    pub(crate) const COLUMNS: &'static str = "a.id, a.email, a.name, a.role, a.active, a.tenant_id, t.name";

    pub(crate) fn row(row: &rusqlite::Row) -> rusqlite::Result<Self> {
        Ok(Self { id: row.get(0)?, email: row.get(1)?, name: row.get(2)?, role: row.get(3)?, active: row.get::<_, i64>(4)? != 0, tenant_id: row.get(5)?, tenant: row.get(6)? })
    }

    pub(crate) fn find(connection: &Connection, tenant_id: i64, id: i64) -> rusqlite::Result<Option<Self>> {
        connection.query_row(&format!("SELECT {} FROM account a JOIN tenant t ON t.id = a.tenant_id WHERE a.id = ?1 AND a.tenant_id = ?2", Self::COLUMNS), [id, tenant_id], Self::row).optional()
    }

    pub(crate) fn json(&self) -> Value {
        json!({ "id": self.id, "email": self.email, "name": self.name, "role": self.role, "active": self.active, "tenant": { "id": self.tenant_id, "name": self.tenant } })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Field {
    pub(crate) name: &'static str,
    pub(crate) label: &'static str,
    pub(crate) kind: &'static str,
    pub(crate) required: bool,
    pub(crate) min: Option<f64>,
    pub(crate) max: Option<f64>,
    pub(crate) options: &'static [(&'static str, &'static str)],
}

#[allow(dead_code)]
impl Field {
    pub(crate) const fn new(name: &'static str, label: &'static str, kind: &'static str) -> Self {
        Self { name, label, kind, required: false, min: None, max: None, options: &[] }
    }

    pub(crate) const fn required(mut self) -> Self {
        self.required = true;
        self
    }

    pub(crate) const fn min(mut self, value: f64) -> Self {
        self.min = Some(value);
        self
    }

    pub(crate) const fn max(mut self, value: f64) -> Self {
        self.max = Some(value);
        self
    }

    pub(crate) const fn options(mut self, options: &'static [(&'static str, &'static str)]) -> Self {
        self.options = options;
        self
    }
}

impl Field {
    pub(crate) const KINDS: &'static [&'static str] = &["text", "textarea", "email", "int", "number", "bool", "date", "select"];

    pub(crate) fn length(&self) -> Option<f64> {
        match self.kind {
            "text" => Some(200.0),
            "textarea" => Some(5000.0),
            "email" => Some(254.0),
            _ => None,
        }
    }

    pub(crate) fn limit(&self) -> Option<f64> {
        self.max.or_else(|| self.length())
    }

    pub(crate) fn json(&self) -> Value {
        let options: Vec<Value> = self.options.iter().map(|(value, label)| json!({ "value": value, "label": label })).collect();
        json!({ "name": self.name, "label": self.label, "type": self.kind, "required": self.required, "min": Number::clean(self.min), "max": Number::clean(self.limit()), "options": options })
    }

    pub(crate) fn read(&self, value: SqlValue) -> Value {
        match value {
            SqlValue::Integer(number) if self.kind == "bool" => Value::Bool(number != 0),
            SqlValue::Integer(number) => json!(number),
            SqlValue::Real(number) => json!(number),
            SqlValue::Text(text) => Value::String(text),
            SqlValue::Null | SqlValue::Blob(_) => Value::Null,
        }
    }
}

pub(crate) struct Resource {
    pub(crate) name: &'static str,
    pub(crate) label: &'static str,
    pub(crate) plural: &'static str,
    pub(crate) fields: &'static [Field],
}

impl Part for Resource {
    type Level = Tier<3>;
    const NAME: &'static str = "Resource";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Name klein geschrieben und nicht reserviert", holds: |resource| Resource::identifier(resource.name) && !Resource::RESERVED.contains(&resource.name) },
        Rule {
            text: "mindestens ein Feld, Feldnamen eindeutig",
            holds: |resource| !resource.fields.is_empty() && resource.fields.iter().enumerate().all(|(index, field)| resource.fields[..index].iter().all(|other| other.name != field.name)),
        },
        Rule {
            text: "Feldnamen klein geschrieben, nicht id oder tenant_id",
            holds: |resource| resource.fields.iter().all(|field| Resource::identifier(field.name) && field.name != "id" && field.name != "tenant_id"),
        },
        Rule {
            text: "bekannte Feldtypen, Auswahl genau bei select",
            holds: |resource| resource.fields.iter().all(|field| Field::KINDS.contains(&field.kind) && (field.kind == "select") == !field.options.is_empty()),
        },
    ];
}

impl Domain for Resource {}

impl Resource {
    pub(crate) const RESERVED: &'static [&'static str] = &["auth", "users", "health", "echo", "schema"];

    pub(crate) fn identifier(text: &str) -> bool {
        let bytes = text.as_bytes();
        (1..=63).contains(&bytes.len()) && bytes[0].is_ascii_lowercase() && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    }

    pub(crate) fn check(&self) -> Result<(), String> {
        let problems = self.broken();
        if problems.is_empty() {
            return Ok(());
        }
        Err(format!("Ressource '{}' ist ungültig: {}.", self.name, problems.join("; ")))
    }

    pub(crate) fn columns(&self) -> String {
        self.fields.iter().map(|field| format!("\"{}\"", field.name)).collect::<Vec<_>>().join(", ")
    }

    pub(crate) fn json(&self) -> Value {
        json!({ "name": self.name, "label": self.label, "plural": self.plural, "fields": self.fields.iter().map(Field::json).collect::<Vec<_>>() })
    }

    pub(crate) fn item(&self, row: &rusqlite::Row) -> rusqlite::Result<Value> {
        let mut item = Map::new();
        item.insert("id".into(), json!(row.get::<_, i64>(0)?));
        for (index, field) in self.fields.iter().enumerate() {
            item.insert(field.name.into(), field.read(row.get::<_, SqlValue>(index + 1)?));
        }
        Ok(Value::Object(item))
    }

    pub(crate) fn find(&self, connection: &Connection, id: i64, tenant: i64) -> rusqlite::Result<Option<Value>> {
        let sql = format!("SELECT id, {} FROM \"{}\" WHERE id = ?1 AND tenant_id = ?2", self.columns(), self.name);
        connection.query_row(&sql, [id, tenant], |row| self.item(row)).optional()
    }
}

pub(crate) struct Resources;

impl Resources {
    pub(crate) const ALL: &'static [Resource] = &[];

    pub(crate) fn check() -> Result<(), String> {
        let names: Vec<&str> = Self::ALL.iter().map(|resource| resource.name).collect();
        if names.iter().enumerate().any(|(index, name)| names[..index].contains(name)) {
            return Err("Ressourcen-Namen müssen eindeutig sein.".into());
        }
        Self::ALL.iter().try_for_each(Resource::check)
    }
}

impl Input {
    pub(crate) fn values(&mut self, resource: &Resource, partial: bool) -> Vec<(&'static str, SqlValue)> {
        let mut values = Vec::with_capacity(resource.fields.len());
        for field in resource.fields {
            let given = self.body.get(field.name).cloned();
            if given.is_none() && partial {
                continue;
            }
            if let Some(value) = self.value(field, given.as_ref()) {
                values.push((field.name, value));
            }
        }
        values
    }

    pub(crate) fn value(&mut self, field: &Field, value: Option<&Value>) -> Option<SqlValue> {
        if field.kind == "bool" {
            return match value {
                None | Some(Value::Null) => Some(SqlValue::Integer(0)),
                Some(Value::Bool(flag)) => Some(SqlValue::Integer(i64::from(*flag))),
                Some(_) => {
                    self.fail(field.name, "Ja oder Nein erwartet.");
                    None
                }
            };
        }
        let blank = match value {
            None | Some(Value::Null) => true,
            Some(Value::String(text)) => text.trim().is_empty(),
            Some(_) => false,
        };
        if blank {
            if field.required {
                self.fail(field.name, "Pflichtfeld.");
            }
            return Some(SqlValue::Null);
        }
        let value = value?;
        let checked = match field.kind {
            "int" => value.as_i64().filter(|_| !value.is_f64()).ok_or("Ganze Zahl erwartet.".to_string()).and_then(|number| self.bounds(field, number as f64).map(|_| SqlValue::Integer(number))),
            "number" => value
                .as_f64()
                .filter(|number| value.is_number() && number.is_finite())
                .ok_or("Zahl erwartet.".to_string())
                .and_then(|number| self.bounds(field, number).map(|_| SqlValue::Real(number))),
            "date" => value.as_str().filter(|text| Self::date(text)).map(|text| SqlValue::Text(text.to_string())).ok_or("Ungültiges Datum.".to_string()),
            "select" => value.as_str().filter(|text| field.options.iter().any(|(option, _)| option == text)).map(|text| SqlValue::Text(text.to_string())).ok_or("Ungültiger Wert.".to_string()),
            _ => match value.as_str().map(str::trim) {
                None => Err("Text erwartet.".to_string()),
                Some(text) if field.limit().is_some_and(|limit| text.chars().count() as f64 > limit) => Err("Zu lang.".to_string()),
                Some(text) if field.kind == "email" => Self::mail(text).map(SqlValue::Text).ok_or("Bitte gültige E-Mail-Adresse.".to_string()),
                Some(text) => Ok(SqlValue::Text(text.to_string())),
            },
        };
        checked.map_err(|message| self.fail(field.name, &message)).ok()
    }

    pub(crate) fn bounds(&self, field: &Field, number: f64) -> Result<(), String> {
        if let Some(min) = field.min.filter(|min| number < *min) {
            return Err(format!("Mindestens {}.", Number::text(min)));
        }
        if let Some(max) = field.max.filter(|max| number > *max) {
            return Err(format!("Höchstens {}.", Number::text(max)));
        }
        Ok(())
    }

    pub(crate) fn date(text: &str) -> bool {
        let bytes = text.as_bytes();
        if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' || !bytes.iter().enumerate().all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit()) {
            return false;
        }
        let (Ok(year), Ok(month), Ok(day)) = (text[0..4].parse::<u32>(), text[5..7].parse::<u32>(), text[8..10].parse::<u32>()) else {
            return false;
        };
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => 0,
        };
        year >= 1 && (1..=days).contains(&day)
    }
}

parts!(Domain = 3: Account, Field, Resources, Ampel);
