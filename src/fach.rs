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
        if !fs::symlink_metadata(&quelle).is_ok_and(|art| art.is_file()) {
            return Ok((false, false));
        }
        let text = self.regeln_im_repo()?;
        if !Self::gefuellt(&text) {
            return Ok((false, false));
        }
        if let Some(eltern) = regelwerk.parent() {
            fs::create_dir_all(eltern)?;
        }
        let zwischen = regelwerk.with_extension("tmp");
        fs::write(&zwischen, text.as_bytes())?;
        fs::set_permissions(&zwischen, fs::Permissions::from_mode(Self::RECHT))?;
        fs::rename(&zwischen, regelwerk)?;
        Ok((true, true))
    }

    pub(crate) fn regeln_im_repo(&self) -> io::Result<String> {
        Ort::lesen_unter(&self.ordner.join(Self::REGELDATEI), self.ordner.parent().unwrap_or(&self.ordner))
    }

    pub(crate) fn regeln_lesen(&self) -> String {
        Self::text(&self.regelwerk()).or_else(|_| self.regeln_im_repo()).unwrap_or_default()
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
        let liste = Projektliste::oeffnen(&ort(Ort::PROJEKTLISTE));
        Self { kasse: KiKasse::oeffnen_nach(&datei, &andere, kennung, zeit, &liste), liste, console }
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
                .and_then(|bericht| Ort::lesen_unter(&self.orte.berichte.join(Strom::wort(Some(bericht))).join("bericht.md"), &self.orte.berichte).ok())
                .map_or_else(|| "nicht mehr vorhanden".to_owned(), |inhalt| Vorlage::ende(&inhalt, Self::VORHER_BERICHT));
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
        let gelesen = ordner.as_ref().and_then(|ordner| Ort::lesen_unter(&ordner.join("bericht.md"), berichte).ok().map(|text| (ordner, text)));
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
            .and_then(|name| Ort::lesen_unter(&ki.orte.berichte.join(name).join("bericht.md"), &ki.orte.berichte).ok())
            .map_or_else(|| "keiner".to_owned(), |text| Auswertung::ki_teil(&text, Self::KI));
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
        JsonWert::Tafel(self.zustand.frisch(kennung))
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

    pub(crate) fn eingeschaetzt_heilen(&mut self, kennung: &str, mut laufend: JsonWert) {
        if Self::status(&laufend) == "prüft" {
            let zeit = laufend.feld("zeit").and_then(Projektliste::zahl).unwrap_or(0.0);
            if self.zeit() - zeit < Self::HEILEN {
                return;
            }
            laufend.setzen("status", Self::text("eingeschätzt"));
            laufend.setzen("einschaetzung", Auswertung::tafel(vec![("status", Self::text("gescheitert")), ("grund", Self::text("Die Einschätzung wurde unterbrochen."))]));
            self.sichern(kennung, &laufend);
        }
        self.eintragen("auftrag", "Einschätzung hing, der Auftrag wird ohne sie gebaut", kennung);
        self.auftrag_freigeben(&Auswertung::tafel(vec![("projekt", Self::text(kennung)), ("regeln", JsonWert::Wahrheit(true))]));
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
            if let Some(laufend) = laufend.as_ref().filter(|laufend| matches!(Self::status(laufend).as_str(), "prüft" | "eingeschätzt")) {
                self.eingeschaetzt_heilen(&kennung, laufend.clone());
                continue;
            }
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

    pub(crate) fn momentaufnahme(&mut self, projekt: &Projekt, voll: bool, roadmap: bool) {
        let mut lage = self.lage(&projekt.kennung);
        let aufnahme = Momentaufnahme { ordner: self.ki.orte.moment.clone() };
        if let Err(grund) = aufnahme.aufnehmen(&self.ki, &self.tagebuch, projekt, voll, &mut lage) {
            Self::fehler("momentaufnahme", &projekt.kennung, &grund);
        }
        if roadmap {
            self.roadmap_pflegen(projekt, false);
        }
    }

    pub(crate) fn letzter_teil(laufend: Option<&JsonWert>) -> bool {
        let Some(laufend) = laufend else { return true };
        let teile = match laufend.feld("teile") {
            Some(JsonWert::Liste(teile)) => i64::try_from(teile.len()).unwrap_or(i64::MAX),
            _ => 0,
        };
        Momentaufnahme::ganz(laufend.feld("aktuell"), 0) >= teile.saturating_sub(1)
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
            fs::write(&regelwerk, projekt.regeln_im_repo().map_err(fehler)?.as_bytes()).map_err(fehler)?;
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
        self.momentaufnahme(&projekt, true, true);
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
        let gescheitert = if Self::wort(ergebnis.feld("status")) == "gescheitert" { ", Einschätzung gescheitert, es wird trotzdem gebaut" } else { "" };
        self.eintragen("auftrag", &format!("eingeschätzt: Empfehlung {empfehlung}{konflikt}{gescheitert}"), &kennung);
        self.auftrag_freigeben(&Auswertung::tafel(vec![("projekt", Self::text(&kennung)), ("regeln", JsonWert::Wahrheit(true))]));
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
        let stand = match auftrag.feld("ziel") {
            Some(ziel @ JsonWert::Tafel(_)) if KiKasse::wahr(ziel) => {
                let (abschnitt, von) = (Momentaufnahme::ganz(ziel.feld("abschnitt"), 0), Momentaufnahme::ganz(ziel.feld("von"), 0));
                format!(
                    " Das ist Abschnitt {abschnitt} von {von} „{}“ im Endziel „{}“, {}.",
                    Self::feldtext(ziel.feld("titel")),
                    Self::feldtext(ziel.feld("name")),
                    if abschnitt >= von { "das Endziel ist damit erreicht" } else { "das Endziel ist noch nicht erreicht" }
                )
            }
            _ => String::new(),
        };
        let text = format!("{grund}{stand} Veröffentlicht: {}.", if versionen.is_empty() { "nichts".to_owned() } else { versionen.join(", ") });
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
        if !Self::wahr(brief.feld("ok")) && !Self::wahr(brief.feld("auftrag")) {
            let mut eintrag = self.eintrag(&kennung);
            eintrag.setzen("ki_offen", JsonWert::Wahrheit(true));
            self.speichern(&kennung, eintrag);
            return;
        }
        if Self::wahr(brief.feld("ok")) {
            let projekt = self.projekt(&kennung);
            let letzter = Self::letzter_teil(self.auftrag(&kennung).1.as_ref());
            match projekt.holen_mit(&self.ki.git(&projekt.ordner)) {
                Ok(_) => self.momentaufnahme(&projekt, false, letzter),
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
            self.momentaufnahme(projekt, false, true);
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
    pub(crate) const SPANNE: i64 = 30 * 86_400;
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
        let mut von = anfang;
        while von < ende {
            let bis = ende.min(von.saturating_add(Self::SPANNE));
            let (teil, neu) = self.kosten_stueck(von, bis, gruppe)?;
            for (kennung, betrag, anfragen) in teil {
                Self::buchen(&mut summen, kennung, betrag, anfragen);
            }
            if KiKasse::wahr(&neu) {
                stand = neu;
            }
            von = bis;
        }
        Ok((summen, stand))
    }

    pub(crate) fn kosten_stueck(&self, anfang: i64, ende: i64, gruppe: Option<&str>) -> Result<(Vec<Posten>, JsonWert), String> {
        let mut summen = Vec::new();
        let mut stand = JsonWert::Nichts;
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
        let punkte: Vec<String> = Ort::lesen_unter(&bericht.join("chronik.md"), &self.ort(Ort::BERICHTE))
            .map(|text| Fassung::zeilenenden(&text))
            .map(|text| Tagebuch::zeilen(&text).into_iter().filter(|zeile| zeile.starts_with("- ")).map(str::to_string).collect())
            .unwrap_or_default();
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
        let bericht = Log::schwaerzen(bericht);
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
        let aenderung = Ort::lesen_unter(&patch, &self.ort(Ort::BERICHTE)).map(|text| Fassung::zeilenenden(&text)).map_err(|fehler| format!("{} nicht lesbar: {fehler}", patch.display()))?;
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
        let text = Ort::lesen_unter(&berichtdatei, &self.ort(Ort::BERICHTE)).map(|text| Fassung::zeilenenden(&text)).map_err(|fehler| format!("{} nicht lesbar: {fehler}", berichtdatei.display()))?;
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
        ("VAPID-Schlüssel für Eilmeldungen", Self::vapid_fehlt, Self::vapid),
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

    pub(crate) fn vapid_fehlt(&self) -> bool {
        VapidSchluessel::an(&self.ort(Ort::VAPID)).privat().is_none()
    }

    pub(crate) fn vapid(&self) -> Result<(), String> {
        let datei = self.ort(Ort::VAPID);
        let fehler = |grund: io::Error| format!("{}: {grund}", datei.display());
        VapidSchluessel::an(&datei).sicherstellen(Uhr::jetzt()).map_err(fehler)?;
        let (benutzer, gruppe) = self.kennungen("seite", "seite").ok_or("seite fehlt in der Benutzerdatenbank")?;
        for pfad in [datei.clone(), datei.with_extension("lock")].iter().filter(|pfad| pfad.exists()) {
            self.besitzer.uebergeben(pfad, benutzer, gruppe).map_err(fehler)?;
        }
        Ok(())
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

#[cfg_attr(not(test), expect(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ereignis {
    AuftragFertig,
    AuftragGescheitert,
    AuftragAngehalten,
    WarteschlangeAngehalten,
    PruefungRot,
    BudgetFastLeer,
    DienstAusgefallen,
}

#[cfg_attr(not(test), expect(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ausgang {
    Zugestellt,
    Abgelaufen,
    Fehler(String),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Zustellbericht {
    pub(crate) zugestellt: usize,
    pub(crate) abgelaufen: usize,
    pub(crate) fehlgeschlagen: usize,
}

#[cfg_attr(not(test), expect(dead_code))]
pub(crate) struct Eilmeldung {
    pub(crate) ereignis: Ereignis,
    pub(crate) projekt: String,
    pub(crate) text: String,
}

impl Part for Eilmeldung {
    type Level = Tier<3>;
    const NAME: &'static str = "Eilmeldung";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Das Projekt ist höchstens 80 Zeichen lang", holds: |meldung| meldung.projekt.chars().count() <= Eilmeldung::PROJEKT },
        Rule { text: "Der Text ist höchstens 300 Zeichen lang", holds: |meldung| meldung.text.chars().count() <= Eilmeldung::TEXT },
        Rule { text: "Der Text verrät keinen Schlüssel", holds: |meldung| !Log::verraet(&meldung.text) },
        Rule { text: "Die Nutzlast passt in eine Web-Push-Nachricht", holds: |meldung| meldung.nutzlast().len() <= Eilmeldung::NUTZLAST },
    ];
}

impl Domain for Eilmeldung {}

parts!(Domain = 3: Ereignis, Ausgang, Zustellbericht);

#[cfg_attr(not(test), expect(dead_code))]
impl Ereignis {
    pub(crate) const ALLE: [Self; 7] =
        [Self::AuftragFertig, Self::AuftragGescheitert, Self::AuftragAngehalten, Self::WarteschlangeAngehalten, Self::PruefungRot, Self::BudgetFastLeer, Self::DienstAusgefallen];

    pub(crate) fn kennung(self) -> &'static str {
        match self {
            Self::AuftragFertig => "auftrag_fertig",
            Self::AuftragGescheitert => "auftrag_gescheitert",
            Self::AuftragAngehalten => "auftrag_angehalten",
            Self::WarteschlangeAngehalten => "warteschlange_angehalten",
            Self::PruefungRot => "pruefung_rot",
            Self::BudgetFastLeer => "budget_fast_leer",
            Self::DienstAusgefallen => "dienst_ausgefallen",
        }
    }

    pub(crate) fn aus_kennung(kennung: &str) -> Option<Self> {
        Self::ALLE.into_iter().find(|ereignis| ereignis.kennung() == kennung)
    }

    pub(crate) fn aus_auftrag(status: &str) -> Option<Self> {
        match status {
            "fertig" => Some(Self::AuftragFertig),
            "gescheitert" => Some(Self::AuftragGescheitert),
            "angehalten" => Some(Self::AuftragAngehalten),
            _ => None,
        }
    }

    pub(crate) fn titel(self) -> &'static str {
        match self {
            Self::AuftragFertig => "Auftrag fertig",
            Self::AuftragGescheitert => "Auftrag gescheitert",
            Self::AuftragAngehalten => "Auftrag angehalten",
            Self::WarteschlangeAngehalten => "Warteschlange angehalten",
            Self::PruefungRot => "Prüfung rot",
            Self::BudgetFastLeer => "Budget fast leer",
            Self::DienstAusgefallen => "Dienst ausgefallen",
        }
    }

    pub(crate) fn marke(self) -> &'static str {
        match self {
            Self::AuftragFertig => "tada",
            Self::AuftragGescheitert | Self::PruefungRot => "x",
            Self::AuftragAngehalten | Self::WarteschlangeAngehalten => "pause_button",
            Self::BudgetFastLeer => "moneybag",
            Self::DienstAusgefallen => "rotating_light",
        }
    }

    pub(crate) fn dringend(self) -> bool {
        self != Self::AuftragFertig
    }
}

#[cfg_attr(not(test), expect(dead_code))]
impl Eilmeldung {
    pub(crate) const PROJEKT: usize = 80;
    pub(crate) const TEXT: usize = 300;
    pub(crate) const NUTZLAST: usize = 3_000;

    pub(crate) fn neu(ereignis: Ereignis, projekt: &str, text: &str) -> Self {
        let bereinigt = |roh: &str, grenze: usize| -> String { Log::schwaerzen(roh).chars().map(|zeichen| if zeichen.is_control() { ' ' } else { zeichen }).take(grenze).collect() };
        Self { ereignis, projekt: bereinigt(projekt, Self::PROJEKT), text: bereinigt(text, Self::TEXT) }
    }

    pub(crate) fn titel(&self) -> String {
        if self.projekt.is_empty() { format!("Werft: {}", self.ereignis.titel()) } else { format!("Werft: {} {}", self.projekt, self.ereignis.titel().to_lowercase()) }
    }

    pub(crate) fn nutzlast(&self) -> Vec<u8> {
        let text = |wert: &str| JsonWert::Text(wert.to_owned());
        let daten = JsonWert::Tafel(vec![
            ("ereignis".into(), text(self.ereignis.kennung())),
            ("titel".into(), text(&self.titel())),
            ("text".into(), text(&self.text)),
            ("projekt".into(), text(&self.projekt)),
            ("marke".into(), text(self.ereignis.marke())),
        ]);
        JsonSchreiber::ZEILE.text(&daten).into_bytes()
    }
}

#[cfg_attr(not(test), expect(dead_code))]
pub(crate) trait Versender: Domain {
    fn senden(&self, abo: &Abo, meldung: &Eilmeldung) -> Ausgang;
}

#[cfg_attr(not(test), expect(dead_code))]
pub(crate) struct Pushdienst<A: Anfrage = Https> {
    pub(crate) privat: String,
    pub(crate) absender: String,
    pub(crate) anfrage: A,
}

impl<A: Anfrage> Part for Pushdienst<A> {
    type Level = Tier<3>;
    const NAME: &'static str = "Pushdienst";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Der VAPID-Schlüssel ist brauchbar", holds: |dienst| Vapid::oeffentlich(&dienst.privat).is_ok() },
        Rule { text: "Der Absender ist eine https- oder mailto-Adresse", holds: |dienst| dienst.absender.starts_with("https://") || dienst.absender.starts_with("mailto:") },
    ];
}

impl<A: Anfrage> Domain for Pushdienst<A> {}

#[cfg_attr(not(test), expect(dead_code))]
impl<A: Anfrage> Pushdienst<A> {
    pub(crate) const ZEIT: Duration = Duration::from_secs(15);
    pub(crate) const LEBEN: u32 = 86_400;
    pub(crate) const ABGELAUFEN: [u16; 2] = [404, 410];

    pub(crate) fn mit(privat: &str, absender: &str, anfrage: A) -> Self {
        Log::verbergen(privat);
        Self { privat: privat.to_owned(), absender: absender.to_owned(), anfrage }
    }

    pub(crate) fn gesuch(&self, abo: &Abo, meldung: &Eilmeldung) -> Result<Gesuch, String> {
        let fehler = |grund: web_push::WebPushError| grund.to_string();
        let info = web_push::SubscriptionInfo::new(&abo.endpoint, &abo.p256dh, &abo.auth);
        let mut signatur = web_push::VapidSignatureBuilder::from_base64(&self.privat, &info).map_err(fehler)?;
        signatur.add_claim("sub", self.absender.as_str());
        let signatur = signatur.build().map_err(fehler)?;
        let nutzlast = meldung.nutzlast();
        let mut bau = web_push::WebPushMessageBuilder::new(&info);
        bau.set_payload(web_push::ContentEncoding::Aes128Gcm, &nutzlast);
        bau.set_vapid_signature(signatur);
        bau.set_ttl(Self::LEBEN);
        bau.set_urgency(if meldung.ereignis.dringend() { web_push::Urgency::High } else { web_push::Urgency::Normal });
        let nachricht = bau.build().map_err(fehler)?;
        let anfrage = web_push::request_builder::build_request::<Vec<u8>>(nachricht);
        let mut gesuch = Gesuch::neu("POST", anfrage.uri().to_string(), Self::ZEIT);
        for (name, wert) in anfrage.headers() {
            if name.as_str() != "content-length" {
                gesuch = gesuch.mit_kopf(name.as_str(), wert.to_str().map_err(|grund| grund.to_string())?);
            }
        }
        Ok(gesuch.mit_inhalt(anfrage.into_body()))
    }
}

impl<A: Anfrage> Versender for Pushdienst<A> {
    fn senden(&self, abo: &Abo, meldung: &Eilmeldung) -> Ausgang {
        let beginn = Instant::now();
        let ohne_adresse = |text: String| text.replace(&abo.endpoint, &abo.rechner());
        let ausgang = match self.gesuch(abo, meldung) {
            Err(grund) => Ausgang::Fehler(ohne_adresse(grund)),
            Ok(gesuch) if !gesuch.broken().is_empty() => Ausgang::Fehler(gesuch.broken().join("; ")),
            Ok(gesuch) => match self.anfrage.senden(&gesuch) {
                Ok(antwort) if antwort.erfolg() => Ausgang::Zugestellt,
                Ok(antwort) if Self::ABGELAUFEN.contains(&antwort.code) => Ausgang::Abgelaufen,
                Ok(antwort) => Ausgang::Fehler(format!("Push-Stelle antwortete mit Code {}", antwort.code)),
                Err(fehler) => Ausgang::Fehler(ohne_adresse(fehler.to_string())),
            },
        };
        let bericht = match &ausgang {
            Ausgang::Zugestellt => "zugestellt".to_owned(),
            Ausgang::Abgelaufen => "Abo abgelaufen".to_owned(),
            Ausgang::Fehler(grund) => format!("fehlgeschlagen: {grund}"),
        };
        Self::log(
            "senden",
            &[("geraet", &abo.geraet), ("rechner", &abo.rechner()), ("ereignis", meldung.ereignis.kennung()), ("dauer", &format!("{:.1} s", beginn.elapsed().as_secs_f64())), ("ergebnis", &bericht)],
        );
        ausgang
    }
}

#[cfg_attr(not(test), expect(dead_code))]
pub(crate) struct Eilmeldungen<V: Versender> {
    pub(crate) abos: Abos,
    pub(crate) versender: V,
}

impl<V: Versender> Part for Eilmeldungen<V> {
    type Level = Tier<3>;
    const NAME: &'static str = "Eilmeldungen";
    const RULES: &'static [Rule<Self>] = &[Rule { text: "Die Abos sind gültig", holds: |meldungen| meldungen.abos.broken().is_empty() }];
}

impl<V: Versender> Domain for Eilmeldungen<V> {}

#[cfg_attr(not(test), expect(dead_code))]
impl<V: Versender> Eilmeldungen<V> {
    pub(crate) fn neu(abos: Abos, versender: V) -> Self {
        Self { abos, versender }
    }

    pub(crate) fn auftrag(&self, status: &str, projekt: &str, text: &str) -> Option<Zustellbericht> {
        Ereignis::aus_auftrag(status).map(|ereignis| self.melden(ereignis, projekt, text))
    }

    pub(crate) fn melden(&self, ereignis: Ereignis, projekt: &str, text: &str) -> Zustellbericht {
        let meldung = Eilmeldung::neu(ereignis, projekt, text);
        let mut bericht = Zustellbericht::default();
        let mut tot = Vec::new();
        for abo in self.abos.alle() {
            match self.versender.senden(&abo, &meldung) {
                Ausgang::Zugestellt => bericht.zugestellt += 1,
                Ausgang::Abgelaufen => {
                    bericht.abgelaufen += 1;
                    tot.push(abo.geraet);
                }
                Ausgang::Fehler(_) => bericht.fehlgeschlagen += 1,
            }
        }
        if !tot.is_empty()
            && let Err(fehler) = self.abos.entfernen(&tot)
        {
            Self::log("entfernen", &[("ergebnis", &format!("abgelaufene Abos nicht entfernt: {fehler}"))]);
        }
        Self::log(
            "melden",
            &[
                ("ereignis", ereignis.kennung()),
                ("projekt", &meldung.projekt),
                ("zugestellt", &bericht.zugestellt.to_string()),
                ("abgelaufen", &bericht.abgelaufen.to_string()),
                ("fehlgeschlagen", &bericht.fehlgeschlagen.to_string()),
            ],
        );
        bericht
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use crate::fundament::tests::{Kiattrappe, Netzattrappe, ordner};

    pub(crate) mod fach {
        use std::{cell::RefCell, ffi::OsString, fs, os::unix::fs::PermissionsExt, path::Path, time::Duration};

        use crate::{
            Ausgabe, Befehl, Command, Dice, Fehlschlag, Foundation, Git, JsonLeser, JsonSchreiber, JsonWert, Part, Projekt, Projektliste, Prozess, Prozesse, StandardBefehl, Standardpruefung, Tier,
            TomlLeser, Uhr, Werft,
        };

        const STATUS: &[u8] = include_bytes!("../tests/beispiele/status.json");
        const JETZT: f64 = 1_796_807_730.0;

        struct Werkbank {
            aufrufe: RefCell<Vec<Vec<String>>>,
            gruen: bool,
        }

        impl Part for Werkbank {
            type Level = Tier<1>;
            const NAME: &'static str = "Werkbank";
        }

        impl Foundation for Werkbank {}

        impl Prozess for Werkbank {
            fn starten(&self, befehl: &Befehl) -> Result<Ausgabe, Fehlschlag> {
                let teile: Vec<String> = befehl.argumente.iter().map(|teil| teil.to_string_lossy().into_owned()).collect();
                self.aufrufe.borrow_mut().push(teile.clone());
                let hat = |wort: &str| teile.iter().any(|teil| teil == wort);
                if hat("langsam") {
                    return Err(Fehlschlag::Zeit { kopf: befehl.kopf(), wo: befehl.wo(), sekunden: befehl.zeit.as_secs() });
                }
                if hat("fehlt") {
                    return Err(Fehlschlag::Start { kopf: befehl.kopf(), grund: "No such file or directory (os error 2)".into() });
                }
                let code = match () {
                    () if self.gruen => 0,
                    () if hat("clippy") => 1,
                    () if hat("test") => 101,
                    () => 0,
                };
                Ok(Ausgabe { code, aus: "ausgabe\n".into(), fehler: if code == 0 { String::new() } else { "fehler\n".into() } })
            }
        }

        fn werkbank(gruen: bool) -> Standardpruefung<Werkbank> {
            Standardpruefung::mit(Werkbank { aufrufe: RefCell::new(Vec::new()), gruen }, || JETZT)
        }

        fn liste(wurzel: &Path, inhalt: &str) -> Projektliste {
            let datei = wurzel.join("projekte.json");
            fs::write(&datei, inhalt).expect("Projektliste");
            Projektliste::oeffnen(&datei)
        }

        fn projekt(wurzel: &Path, kennung: &str, inhalt: &str) -> Projekt {
            Projekt::aus(&liste(wurzel, inhalt), kennung, &wurzel.join("projekte"), &wurzel.join("regeln"), "/opt/werft/werft".into())
        }

        fn schreiben(datei: &Path, inhalt: &str) {
            if let Some(eltern) = datei.parent() {
                fs::create_dir_all(eltern).expect("Ordner");
            }
            fs::write(datei, inhalt).expect("Datei");
        }

        fn text(wert: &str) -> JsonWert {
            JsonWert::Text(wert.into())
        }

        fn sicht(wert: &JsonWert) -> String {
            JsonSchreiber::ZEILE.text(wert)
        }

        #[test]
        fn toml_leser_liest_ein_volles_manifest() {
            let manifest = concat!(
                "# Kopf\n",
                "[package]\n",
                "name = \"wer\\u00e4ft\" # Name\n",
                "version = '0.1.0'\n",
                "edition = \"2024\"\r\n",
                "authors = [\n  \"A \\\"B\\\"\",\n  'C', # Kommentar\n]\n",
                "description = \"\"\"\nzwei\\\n   zeilen\"\"\"\n",
                "lizenz = '''\nroh \\n'''\n",
                "metadata.docs.rs = { all-features = true, ziele = [\"x\"] }\n",
                "\n[dependencies]\n",
                "serde = { version = \"1\", features = [\"derive\"] }\n",
                "\"quoted.key\" = 1_000\n",
                "hex = 0xff\nokt = 0o17\nbin = 0b101\nneg = -42\nnull = 0\n",
                "komma = 6.25e-1\ngross = 1e3\nunendlich = -inf\n",
                "wahr = true\nfalsch = false\n",
                "datum = 1979-05-27\nzeitpunkt = 1979-05-27 07:32:00Z\nuhr = 07:32:00\n",
                "[[bin]]\nname = \"eins\"\n[[bin]]\nname = \"zwei\"\n[bin.extra]\nfeld = 1\n",
                "[workspace]\nmembers = [\"crates/*\",]\n",
            );
            let wert = TomlLeser::lesen(manifest).expect("gültiges TOML");
            let paket = wert.feld("package").expect("package");
            assert_eq!(sicht(paket.feld("name").expect("name")), "\"weräft\"");
            assert_eq!(sicht(paket.feld("authors").expect("authors")), r#"["A \"B\"", "C"]"#);
            assert_eq!(sicht(paket.feld("description").expect("description")), r#""zweizeilen""#);
            assert_eq!(sicht(paket.feld("lizenz").expect("lizenz")), r#""roh \\n""#);
            assert_eq!(sicht(paket.feld("metadata").expect("metadata")), r#"{"docs": {"rs": {"all-features": true, "ziele": ["x"]}}}"#);
            let abh = wert.feld("dependencies").expect("dependencies");
            assert_eq!(sicht(abh.feld("serde").expect("serde")), r#"{"version": "1", "features": ["derive"]}"#);
            for (name, soll) in [
                ("quoted.key", "1000"),
                ("hex", "255"),
                ("okt", "15"),
                ("bin", "5"),
                ("neg", "-42"),
                ("null", "0"),
                ("komma", "0.625"),
                ("gross", "1000.0"),
                ("unendlich", "-Infinity"),
                ("wahr", "true"),
                ("falsch", "false"),
                ("datum", "\"1979-05-27\""),
                ("zeitpunkt", "\"1979-05-27 07:32:00Z\""),
                ("uhr", "\"07:32:00\""),
            ] {
                assert_eq!(sicht(abh.feld(name).expect(name)), soll, "{name}");
            }
            assert_eq!(sicht(wert.feld("bin").expect("bin")), r#"[{"name": "eins"}, {"name": "zwei", "extra": {"feld": 1}}]"#);
            assert_eq!(sicht(wert.feld("workspace").expect("workspace")), r#"{"members": ["crates/*"]}"#);
        }

        #[test]
        fn toml_leser_weist_kaputtes_zurueck() {
            let tief = format!("a = {}", "[".repeat(TomlLeser::TIEFE + 5));
            for kaputt in [
                "a = 1\na = 2",
                "[a]\n[a]",
                "a = \"offen",
                "a = 'offen",
                "a = \"\"\"offen",
                "a =",
                "= 1",
                "a = 01",
                "a = 1_",
                "a = 1__0",
                "a = .5",
                "a = 5.",
                "a = 0x",
                "a = +0x10",
                "a = 99999999999999999999",
                "a = 1 b = 2",
                "[a",
                "[[a]",
                "a = \"\\q\"",
                "a = \"\\uD800\"",
                "a = \"\\u12\"",
                "a = \"zeile\nneu\"",
                "a = \"\u{7}\"",
                "a = [1 2]",
                "a = {b = 1",
                "a = {b = 1,}",
                "a = wahr",
                "a = 1\na.b = 2",
                "a = [1]\n[[a]]",
                "a = 1\n[a]",
                tief.as_str(),
            ] {
                assert!(TomlLeser::lesen(kaputt).is_err(), "{kaputt:?}");
            }
        }

        #[test]
        fn toml_leser_uebersteht_zufaellige_eingaben() {
            let alphabet: Vec<char> = "[]{}=\"'.,#\\\n\r\t -_+:0123456789abcdefxobnuUtrinf äß\u{0}\u{7f}\u{2028}".chars().collect();
            let mut dice = Dice::new(0x544F_4D4C);
            for runde in 0..Dice::rounds(20_000) {
                let laenge = dice.bis(60) as usize;
                let text: String = (0..laenge).map(|_| alphabet[dice.bis(alphabet.len() as u64) as usize]).collect();
                if let Ok(wert) = TomlLeser::lesen(&text) {
                    assert!(matches!(wert, JsonWert::Tafel(_)), "Runde {runde}: {text:?}");
                }
            }
        }

        fn toml_text(text: &str) -> String {
            let mut aus = String::from("\"");
            for zeichen in text.chars() {
                match zeichen {
                    '"' => aus.push_str("\\\""),
                    '\\' => aus.push_str("\\\\"),
                    zeichen if zeichen.is_control() && zeichen != '\t' => aus.push_str(&format!("\\U{:08X}", u32::from(zeichen))),
                    zeichen => aus.push(zeichen),
                }
            }
            aus.push('"');
            aus
        }

        #[test]
        fn toml_leser_rundreise_mit_zufaelligen_werten() {
            let zeichen: Vec<char> = "ab_-.\"\\'#[]{}= äöü€\n\r\t\u{1}\u{7f}\u{85}😀".chars().collect();
            let mut dice = Dice::new(0x544F_4D32);
            for runde in 0..Dice::rounds(5_000) {
                let name: String = (0..dice.bis(12)).map(|_| zeichen[dice.bis(zeichen.len() as u64) as usize]).collect();
                let zahl = dice.zahl() as i64;
                let wahr = dice.bis(2) == 1;
                let schluessel = format!("k{}", dice.bis(1_000));
                let dokument = format!("[package]\nname = {}\n{} = {zahl}\n\n[workspace]\nmembers = [{}, 'lit']\npublish = {wahr}\n", toml_text(&name), toml_text(&schluessel), toml_text(&name));
                let wert = TomlLeser::lesen(&dokument).unwrap_or_else(|fehler| panic!("Runde {runde}: {fehler} in {dokument:?}"));
                let paket = wert.feld("package").expect("package");
                assert!(matches!(paket.feld("name"), Some(JsonWert::Text(gelesen)) if *gelesen == name), "Runde {runde}");
                assert!(matches!(paket.feld(&schluessel), Some(JsonWert::Ganz(gelesen)) if *gelesen == zahl.to_string()), "Runde {runde}");
                let bereich = wert.feld("workspace").expect("workspace");
                assert_eq!(sicht(bereich.feld("members").expect("members")), sicht(&JsonWert::Liste(vec![text(&name), text("lit")])), "Runde {runde}");
                assert!(matches!(bereich.feld("publish"), Some(JsonWert::Wahrheit(gelesen)) if *gelesen == wahr), "Runde {runde}");
            }
        }

        #[test]
        fn projekt_liest_eintrag_wie_python() {
            let wurzel = super::ordner("fach-projekt");
            let inhalt =
                r#"{"projekte": {"demo": {"titel": "Demo", "budget": "7.5", "github": "o/demo", "gruendung": {"weg": "rust"}}, "werft": {"github": "o/werft", "budget": 3}, "leer": {"github": ""}}}"#;
            let demo = projekt(&wurzel, "demo", inhalt);
            assert_eq!(demo.titel(), "Demo");
            assert_eq!(demo.budget(), 7.5);
            assert_eq!(demo.repo(), Some("o/demo"));
            assert!(!demo.selbst());
            assert_eq!(demo.befehl(), vec![OsString::from("/opt/werft/werft"), OsString::from("standard")]);
            assert_eq!(demo.statusdatei(), wurzel.join("projekte/demo/target/strecke/status.json"));
            assert_eq!(demo.broken(), vec!["Projekt ist gegründet"]);
            fs::create_dir_all(demo.ordner.join(".git")).expect(".git");
            assert!(demo.broken().is_empty());
            schreiben(&demo.ordner.join("tools/pruefung.py"), "");
            assert_eq!(demo.befehl(), ["uv", "run", "--no-project", "python", "tools/pruefung.py", "nightly"].map(OsString::from).to_vec());
            assert_eq!(demo.statusdatei(), wurzel.join("projekte/demo/target/pruefung/status.json"));
            let werft = projekt(&wurzel, "werft", inhalt);
            assert!(werft.selbst());
            assert_eq!((werft.titel(), werft.budget()), ("werft".to_string(), 3.0));
            assert!(werft.broken().is_empty());
            assert_eq!(projekt(&wurzel, "leer", inhalt).repo(), None);
            let fremd = projekt(&wurzel, "fremd", inhalt);
            assert_eq!(fremd.broken(), vec!["Projekt ist in der Strecke angemeldet"]);
            assert_eq!((fremd.titel(), fremd.budget(), fremd.repo()), ("fremd".to_string(), 0.0, None));
            let eigen = projekt(&wurzel, "eigen", r#"{"projekte": {"eigen": {"befehl": ["make", "pruefen"], "status": "aus/status.json", "titel": null}}}"#);
            assert_eq!(eigen.befehl(), vec![OsString::from("make"), OsString::from("pruefen")]);
            assert_eq!(eigen.statusdatei(), wurzel.join("projekte/eigen/aus/status.json"));
            assert_eq!(eigen.titel(), "None");
            assert_eq!(sicht(&eigen.pruefungen()), "{}");
            schreiben(&eigen.statusdatei(), r#"{"checks": {"tests": {"result": "ok"}}}"#);
            assert_eq!(sicht(&eigen.pruefungen()), r#"{"tests": {"result": "ok"}}"#);
            schreiben(&eigen.statusdatei(), "kaputt");
            assert_eq!(sicht(&eigen.pruefungen()), "{}");
        }

        #[test]
        fn projekt_sichert_liest_und_spielt_regeln_ein() {
            let wurzel = super::ordner("fach-regeln");
            let demo = projekt(&wurzel, "demo", r#"{"projekte": {"demo": {}}}"#);
            assert_eq!(demo.regelwerk(), wurzel.join("regeln/demo.md"));
            assert!(!demo.regeln_sichern());
            assert_eq!(demo.regeln_lesen(), "");
            schreiben(&demo.ordner.join("CLAUDE.md"), " \n\t");
            assert!(!demo.regeln_sichern());
            assert!(!demo.regelwerk().exists());
            schreiben(&demo.ordner.join("CLAUDE.md"), "# Regeln\n");
            fs::set_permissions(demo.ordner.join("CLAUDE.md"), fs::Permissions::from_mode(0o600)).expect("Recht");
            assert!(demo.regeln_sichern());
            assert_eq!(fs::read_to_string(demo.regelwerk()).expect("gesichert"), "# Regeln\n");
            assert_eq!(fs::metadata(demo.regelwerk()).expect("Recht").permissions().mode() & 0o777, 0o644);
            assert!(!wurzel.join("regeln/demo.tmp").exists());
            schreiben(&demo.regelwerk(), "# Tower\n\u{fffd}");
            assert!(demo.regeln_sichern());
            assert_eq!(fs::read_to_string(demo.regelwerk()).expect("bleibt"), "# Tower\n\u{fffd}");
            assert_eq!(demo.regeln_lesen(), "# Tower\n\u{fffd}");
            demo.regeln_einspielen().expect("einspielen");
            assert_eq!(fs::read_to_string(demo.ordner.join("CLAUDE.md")).expect("eingespielt"), "# Tower\n\u{fffd}");
            assert_eq!(fs::metadata(demo.ordner.join("CLAUDE.md")).expect("Recht").permissions().mode() & 0o777, 0o644);
            assert!(!demo.ordner.join("CLAUDE.md.neu").exists());
            fs::write(demo.regelwerk(), b"kaputt \xff").expect("roh");
            assert_eq!(demo.regeln_lesen(), "kaputt \u{fffd}");
            fs::remove_file(demo.regelwerk()).expect("weg");
            demo.regeln_einspielen().expect("ohne Regelwerk");
            assert_eq!(demo.regeln_lesen(), "# Tower\n\u{fffd}");
        }

        #[test]
        fn projekt_liest_claude_md_nur_ohne_verweis_und_unterhalb_des_projekts() {
            let wurzel = super::ordner("fach-regeln-verweis");
            let geheim = wurzel.join("geheim");
            schreiben(&geheim, "sk-ant-api03-GEHEIMGEHEIMGEHEIM");
            let demo = projekt(&wurzel, "demo", r#"{"projekte": {"demo": {}}}"#);
            fs::create_dir_all(&demo.ordner).expect("Projekt");
            std::os::unix::fs::symlink(&geheim, demo.ordner.join("CLAUDE.md")).expect("Verweis");
            assert!(fs::read_to_string(demo.ordner.join("CLAUDE.md")).expect("Gegenprobe").contains("GEHEIM"), "gewöhnliches Lesen folgt dem Verweis");
            assert!(!demo.regeln_lesen().contains("GEHEIM"));
            assert_eq!(demo.regeln_lesen(), "");
            assert!(!demo.regeln_sichern(), "ein Verweis wird nie als Regelwerk gesichert");
            assert!(!demo.regelwerk().exists());
            fs::remove_file(demo.ordner.join("CLAUDE.md")).expect("weg");
            fs::remove_dir(&demo.ordner).expect("weg");
            schreiben(&wurzel.join("aussen/CLAUDE.md"), "AUSSEN");
            std::os::unix::fs::symlink(wurzel.join("aussen"), &demo.ordner).expect("Ordnerverweis");
            assert_eq!(fs::read_to_string(demo.ordner.join("CLAUDE.md")).expect("Gegenprobe"), "AUSSEN");
            assert_eq!(demo.regeln_im_repo().expect_err("außerhalb").kind(), std::io::ErrorKind::PermissionDenied);
            assert_eq!(demo.regeln_lesen(), "");
            fs::remove_file(&demo.ordner).expect("weg");
            schreiben(&demo.ordner.join("CLAUDE.md"), "# Eigene\n");
            assert_eq!(demo.regeln_lesen(), "# Eigene\n", "Gegenprobe: eine gewöhnliche Datei wird gelesen");
            assert!(demo.regeln_sichern());
            assert_eq!(fs::read_to_string(demo.regelwerk()).expect("gesichert"), "# Eigene\n");
            fs::remove_dir_all(&wurzel).expect("aufräumen");
        }

        #[test]
        fn projekt_holt_nur_mit_repo_und_spielt_regeln_ein() {
            let wurzel = super::ordner("fach-holen");
            let inhalt = r#"{"projekte": {"demo": {"github": "o/demo"}, "lokal": {}}}"#;
            let demo = projekt(&wurzel, "demo", inhalt);
            schreiben(&demo.ordner.join("CLAUDE.md"), "# Aus dem Repo\n");
            let git = Git::mit(&demo.ordner, None, Git::<Werkbank>::QUELLE, Werkbank { aufrufe: RefCell::new(Vec::new()), gruen: true });
            assert!(demo.holen_mit(&git).expect("geholt"));
            let aufrufe = git.prozess.aufrufe.borrow().clone();
            assert_eq!(aufrufe.first().map(|teile| teile[..3].join(" ")), Some("git clone --quiet".to_string()));
            assert!(aufrufe.iter().any(|teile| teile.contains(&"fetch".to_string())));
            assert_eq!(fs::read_to_string(demo.regelwerk()).expect("gesichert"), "# Aus dem Repo\n");
            let lokal = projekt(&wurzel, "lokal", inhalt);
            let leer = Git::mit(&lokal.ordner, None, Git::<Werkbank>::QUELLE, Werkbank { aufrufe: RefCell::new(Vec::new()), gruen: true });
            assert!(!lokal.holen_mit(&leer).expect("nichts zu holen"));
            assert!(leer.prozess.aufrufe.borrow().is_empty());
            fs::create_dir_all(demo.ordner.join(".git")).expect(".git");
            let wieder = Git::mit(&demo.ordner, None, Git::<Werkbank>::QUELLE, Werkbank { aufrufe: RefCell::new(Vec::new()), gruen: true });
            assert!(demo.holen_mit(&wieder).expect("erneut geholt"));
            let echt = Projekt::neu("werft-test-ohne-eintrag");
            assert_eq!(echt.ordner, Path::new("/srv/pruef/projekte/werft-test-ohne-eintrag"));
            assert_eq!(echt.regelwerk(), Path::new("/srv/pruef/strecke/regeln/werft-test-ohne-eintrag.md"));
            assert!(!echt.holen().expect("ohne Repo nie ins Netz"));
            assert_eq!(wieder.prozess.aufrufe.borrow().first().map(|teile| teile[3].clone()), Some("fetch".to_string()));
        }

        #[test]
        fn projekt_findet_pakete_mit_workspace_mitgliedern() {
            let wurzel = super::ordner("fach-pakete");
            schreiben(&wurzel.join("Cargo.toml"), "[package]\nname = \"wurzel\"\n\n[workspace]\nmembers = [\"crates/*\", \"werkzeug\", \"fehlt\", \"crates/a\"]\n");
            schreiben(&wurzel.join("crates/a/Cargo.toml"), "[package]\nname = \"a\"\n");
            schreiben(&wurzel.join("crates/b/Cargo.toml"), "[package]\nname = \"b\"\npublish = false\n");
            schreiben(&wurzel.join("crates/c/Cargo.toml"), "[package]\nname = \"c\"\npublish = [\"intern\"]\n");
            schreiben(&wurzel.join("crates/leer/datei.txt"), "");
            schreiben(&wurzel.join("werkzeug/Cargo.toml"), "[package]\nversion = \"1\"\n");
            let (pakete, manifeste) = Projekt::pakete(&wurzel).expect("Pakete");
            assert_eq!(pakete, ["wurzel", "a", "c"]);
            assert_eq!(manifeste, ["Cargo.toml", "crates/a/Cargo.toml", "crates/b/Cargo.toml", "crates/c/Cargo.toml", "werkzeug/Cargo.toml"]);
            schreiben(&wurzel.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/[ab]\"]\n");
            assert_eq!(Projekt::pakete(&wurzel).expect("nur Workspace"), (vec!["a".to_string()], vec!["crates/a/Cargo.toml".to_string(), "crates/b/Cargo.toml".to_string()]));
            let aussen = wurzel.join("innen");
            schreiben(&aussen.join("Cargo.toml"), "[workspace]\nmembers = [\"..\"]\n");
            assert!(Projekt::pakete(&aussen).expect_err("außerhalb").contains("außerhalb"));
            schreiben(&wurzel.join("Cargo.toml"), "[package\n");
            assert!(Projekt::pakete(&wurzel).expect_err("kaputt").contains("kein gültiges TOML"));
            assert!(Projekt::pakete(&wurzel.join("gibt-es-nicht")).expect_err("fehlt").contains("nicht lesbar"));
        }

        #[test]
        fn projekt_muster_passen_wie_fnmatch() {
            for (name, muster, soll) in [
                ("abc", "a*c", true),
                ("ac", "a*c", true),
                ("abd", "a*c", false),
                (".hidden", "*", true),
                ("x", "?", true),
                ("xy", "?", false),
                ("b", "[abc]", true),
                ("d", "[!abc]", true),
                ("a", "[!abc]", false),
                ("m", "[a-z]", true),
                ("]", "[]]", true),
                ("[", "[", true),
                ("a-b", "a[-]b", true),
                ("crate-1", "crate-[0-9]", true),
                ("aaaa", "*a*a*a*a*", true),
                ("aaa", "*a*a*a*a*", false),
            ] {
                assert_eq!(Projekt::passt(name, muster), soll, "{name} {muster}");
            }
        }

        #[test]
        fn projekt_muster_ueberstehen_zufaellige_eingaben() {
            let zeichen: Vec<char> = "ab*?[]!-^\\".chars().collect();
            let mut dice = Dice::new(0x474C_4F42);
            for _ in 0..Dice::rounds(20_000) {
                let name: String = (0..dice.bis(8)).map(|_| zeichen[dice.bis(zeichen.len() as u64) as usize]).collect();
                let muster: String = (0..dice.bis(8)).map(|_| zeichen[dice.bis(zeichen.len() as u64) as usize]).collect();
                let treffer = Projekt::passt(&name, &muster);
                if muster.chars().all(|zeichen| !"*?[".contains(zeichen)) {
                    assert_eq!(treffer, name == muster, "{name:?} {muster:?}");
                }
                if muster == "*" {
                    assert!(treffer);
                }
            }
        }

        #[test]
        fn standard_schreibt_status_wie_python() {
            let wurzel = super::ordner("fach-standard");
            schreiben(&wurzel.join("Cargo.toml"), "[package]\nname = \"x\"\n");
            schreiben(&wurzel.join("tests/ordnung.test.mjs"), "");
            schreiben(&wurzel.join("target/strecke/status.json"), r#"{"checks": {"clippy": {"result": "ok", "success_iso": "2026-12-01T08:00"}, "tests": {"result": "fail"}}}"#);
            let pruefung = werkbank(false);
            let mut aus = Vec::new();
            assert_eq!(pruefung.ausfuehren(&wurzel, &mut aus).expect("Lauf"), 1);
            assert_eq!(fs::read(wurzel.join("target/strecke/status.json")).expect("Status"), STATUS);
            let logs = wurzel.join("target/strecke/logs");
            let erwartet = format!(
                "- format: grün\n- clippy: rot → {}\n$ cargo clippy --workspace --all-targets -- -D warnings\nausgabe\nfehler\n- tests: rot → {}\n$ cargo test --workspace\nausgabe\nfehler\n- ordnung: grün\n",
                logs.join("clippy.log").display(),
                logs.join("tests.log").display()
            );
            assert_eq!(String::from_utf8(aus).expect("UTF-8"), erwartet);
            assert_eq!(fs::read_to_string(logs.join("format.log")).expect("Log"), "$ cargo fmt --all -- --check\nausgabe\n");
            assert_eq!(fs::read_to_string(logs.join("clippy.log")).expect("Log"), "$ cargo clippy --workspace --all-targets -- -D warnings\nausgabe\nfehler\n");
            let aufrufe = pruefung.prozess.aufrufe.borrow().clone();
            assert_eq!(aufrufe.len(), 4);
            let mut aus = Vec::new();
            assert_eq!(werkbank(true).ausfuehren(&wurzel, &mut aus).expect("grün"), 0);
            let status = JsonLeser::lesen(&fs::read(wurzel.join("target/strecke/status.json")).expect("Status")).expect("JSON");
            for name in ["format", "clippy", "tests", "ordnung"] {
                let eintrag = status.feld("checks").and_then(|checks| checks.feld(name)).expect(name);
                assert_eq!(sicht(eintrag), r#"{"result": "ok", "success_iso": "2026-12-09T10:15", "next_due": "jeder Lauf"}"#);
            }
            assert_eq!(String::from_utf8(aus).expect("UTF-8"), "- format: grün\n- clippy: grün\n- tests: grün\n- ordnung: grün\n");
        }

        #[test]
        fn standard_ohne_bekannte_sprache_ist_rot() {
            let wurzel = super::ordner("fach-leer");
            let mut aus = Vec::new();
            assert_eq!(werkbank(true).ausfuehren(&wurzel, &mut aus).expect("Lauf"), 2);
            assert_eq!(String::from_utf8(aus).expect("UTF-8"), "- prüfung: rot (für diese Projektsprache kennt die Werft noch keine Prüfung)\n");
            assert!(!wurzel.join("target").exists());
        }

        #[test]
        fn standard_waehlt_schritte_je_sprache() {
            let wurzel = super::ordner("fach-schritte");
            schreiben(&wurzel.join("pyproject.toml"), "");
            for datei in ["b.js", "a/x.js", "a.js", "node_modules/y.js", "target/z.js", "tief/.git/w.js", "tests/helfer.py"] {
                schreiben(&wurzel.join(datei), "");
            }
            let anzeigen = |schritte: Vec<(&'static str, Vec<Vec<OsString>>)>| -> Vec<(String, Vec<String>)> {
                schritte
                    .into_iter()
                    .map(|(name, befehle)| (name.to_string(), befehle.iter().map(|teile| teile.iter().map(|teil| teil.to_string_lossy().into_owned()).collect::<Vec<_>>().join(" ")).collect()))
                    .collect()
            };
            let schritte = anzeigen(Standardpruefung::<Werkbank>::schritte(&wurzel));
            let erwartet: Vec<(String, Vec<String>)> = vec![
                ("syntax".into(), vec![r"python3 -m compileall -q -x (^|/)(\.venv|node_modules|target|\.git)(/|$) .".into()]),
                ("javascript".into(), vec!["node --check a/x.js".into(), "node --check a.js".into(), "node --check b.js".into()]),
            ];
            assert_eq!(schritte, erwartet);
            schreiben(&wurzel.join("tests/test_kern.py"), "");
            schreiben(&wurzel.join("Cargo.toml"), "");
            let namen: Vec<String> = anzeigen(Standardpruefung::<Werkbank>::schritte(&wurzel)).into_iter().map(|(name, _)| name).collect();
            assert_eq!(namen, ["format", "clippy", "tests", "syntax", "tests", "javascript"]);
        }

        #[test]
        fn standard_meldet_zeitlimit_und_startfehler_wie_python() {
            let pruefung = werkbank(true);
            let ordner = Path::new("/tmp");
            let befehl = |teile: &[&str]| teile.iter().map(OsString::from).collect::<Vec<_>>();
            assert_eq!(pruefung.schritt(&[befehl(&["eins"]), befehl(&["langsam"])], ordner, &[]), (-1, "Zeitlimit von einer Stunde überschritten.".to_string()));
            assert_eq!(pruefung.schritt(&[befehl(&["fehlt", "x"])], ordner, &[]), (-2, "fehlt ließ sich nicht starten: No such file or directory (os error 2)".to_string()));
            assert_eq!(pruefung.schritt(&[befehl(&["a"]), befehl(&["b", "c"])], ordner, &[]), (0, "$ a\nausgabe\n\n$ b c\nausgabe\n".to_string()));
            let umgebung: Vec<(OsString, OsString)> = std::env::vars_os().collect();
            let echt = Standardpruefung::mit(Prozesse, Uhr::jetzt);
            let (code, text) = echt.schritt(&[befehl(&["sh", "-c", "echo hi; echo weh >&2; exit 3"])], ordner, &umgebung);
            assert_eq!((code, text.as_str()), (3, "$ sh -c echo hi; echo weh >&2; exit 3\nhi\nweh\n"));
            let (code, text) = echt.schritt(&[befehl(&["/gibt/es/nicht"])], ordner, &umgebung);
            assert_eq!(code, -2);
            assert!(text.starts_with("/gibt/es/nicht ließ sich nicht starten: "), "{text}");
            let kurz = Standardpruefung { prozess: Prozesse, uhr: Uhr::jetzt, zeit: Duration::from_millis(50) };
            assert_eq!(kurz.schritt(&[befehl(&["sleep", "5"])], ordner, &umgebung).0, -1);
        }

        #[test]
        fn standard_zeigt_die_letzten_vierzig_zeilen_wie_python() {
            let text: String = (1..=50).map(|zahl| format!("z{zahl}\r\n")).collect();
            let ende = Standardpruefung::<Werkbank>::ende(&format!("\u{1f} {text}\u{2028}"));
            assert_eq!(ende.lines().count(), 40);
            assert!(ende.starts_with("z11\n") && ende.ends_with("z50"), "{ende}");
            assert_eq!(Standardpruefung::<Werkbank>::ende(" \n "), "");
        }

        #[test]
        fn status_rundreise_mit_python_beispiel() {
            let wert = JsonLeser::lesen(STATUS).expect("Beispiel");
            assert_eq!(JsonSchreiber::DATEI.text(&wert).as_bytes(), STATUS);
            let tests = wert.feld("checks").and_then(|checks| checks.feld("tests")).expect("tests");
            assert!(matches!(tests.feld("success_iso"), Some(JsonWert::Nichts)));
        }

        #[test]
        fn status_eigenschaft_schreiben_und_lesen_bleibt_gleich() {
            let zeichen: Vec<char> = "abc_-\"\\/ äöüß€\n\t\u{1}\u{7f}\u{2028}😀".chars().collect();
            let mut dice = Dice::new(0x5354_4154);
            let pruefung = werkbank(true);
            for runde in 0..Dice::rounds(2_000) {
                let mut checks = Vec::new();
                for _ in 0..dice.bis(6) {
                    let name: String = (0..dice.bis(10)).map(|_| zeichen[dice.bis(zeichen.len() as u64) as usize]).collect();
                    let alt = if dice.bis(2) == 0 { None } else { Some(JsonWert::Tafel(vec![("success_iso".into(), text(&name))])) };
                    if checks.iter().any(|(vorhanden, _): &(String, JsonWert)| *vorhanden == name) {
                        continue;
                    }
                    checks.push((name, pruefung.eintrag(dice.bis(2) == 0, alt.as_ref())));
                }
                let status = JsonWert::Tafel(vec![("checks".into(), JsonWert::Tafel(checks))]);
                let geschrieben = JsonSchreiber::DATEI.text(&status);
                let gelesen = JsonLeser::lesen(geschrieben.as_bytes()).unwrap_or_else(|fehler| panic!("Runde {runde}: {fehler}"));
                assert_eq!(JsonSchreiber::DATEI.text(&gelesen), geschrieben, "Runde {runde}");
            }
        }

        #[test]
        fn uhr_minute_wie_pythons_strftime() {
            assert_eq!(Uhr::minute(JETZT), "2026-12-09T10:15");
            assert_eq!(Uhr::minute(1_782_907_200.0), "2026-07-01T14:00");
            assert_eq!(Uhr::minute(f64::NAN), "1970-01-01T01:00");
            assert!(Uhr::minute(f64::MAX).starts_with("10000-01-01T00:59"), "{}", Uhr::minute(f64::MAX));
            assert!(Uhr::minute(f64::MIN).starts_with("0001-01-01T01:00"), "{}", Uhr::minute(f64::MIN));
        }

        #[test]
        fn werft_register_fuehrt_unterbefehle_aus() {
            assert!(Werft.broken().is_empty());
            assert!(Werft::REGISTER.iter().all(|(name, _)| Command::named(name) && name.starts_with("werft.")));
            for verb in ["admin", "einstellungen", "briefe", "standard"] {
                assert!(Werft::suchen(verb).is_some(), "{verb}");
            }
            assert!(Werft::suchen("server").is_none());
            assert!(Werft::ausfuehren(&[], &mut Vec::new()).is_none());
            assert!(Werft::ausfuehren(&["unbekannt".into()], &mut Vec::new()).is_none());
            let mut aus = Vec::new();
            assert_eq!(Werft::ausfuehren(&["einstellungen".into(), "/gibt/es/nicht.json".into()], &mut aus).expect("Befehl"), Ok(0));
            assert!(String::from_utf8(aus).expect("UTF-8").starts_with("{\n"));
            assert_eq!(Werft::ausfuehren(&["standard".into(), "x".into()], &mut Vec::new()).expect("Befehl"), Err(StandardBefehl::USAGE.to_string()));
            let leer = super::ordner("fach-briefe");
            let mut aus = Vec::new();
            assert_eq!(Werft::ausfuehren(&["briefe".into(), leer.to_string_lossy().into_owned()], &mut aus).expect("Befehl"), Ok(0));
            assert_eq!(String::from_utf8(aus).expect("UTF-8"), format!("Keine Briefe in {}\n", leer.display()));
        }

        mod moment {
            use std::{cell::RefCell, fs, path::Path, rc::Rc};

            use super::super::{Kiattrappe, ordner};
            use crate::{
                Ausgabe, Auswertung, Befehl, Chronist, Dice, Fehlschlag, Foundation, JsonLeser, JsonSchreiber, JsonWert, Kassenlage, KiHilfe, KiKasse, Kiorte, Momentaufnahme, Part, Projekt,
                Projektliste, Prozess, Roadmap, Tagebuch, Tier, Zeilenvergleich, Zustand,
            };

            const JETZT: f64 = 1_796_807_730.5;
            const FAELLE: &[u8] = include_bytes!("../tests/beispiele/ki-moment/faelle.json");
            const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
            const SHB: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
            const SCHLUESSEL: &str = "sk-ant-api03-MomentAttrappe0123456789";
            const REGELN: &str = "# Regeln\n\n- Immer testen.\n";
            const BILD: &str = concat!(
                "Sicher.\n<moment>{\"kurz\": \"Ein Chat.\", \"kann\": [\"Senden\", \"Lesen\"], \"teile\": [{\"name\": \"Kern\", \"was\": \"Logik\"}, ",
                "{\"name\": \"Seite\", \"was\": \"Oberfläche\"}], \"stand\": \"Läuft.\", \"offen\": [\"Gruppen\"]}</moment>"
            );
            const BILD2: &str = "<moment>{\"kurz\": \"Ein Chat mit Gruppen.\", \"kann\": [\"Senden\"], \"teile\": [], \"stand\": \"Besser.\", \"offen\": []}</moment>";
            const PLAN: &str = concat!(
                "<roadmap>{\"einschaetzung\": \"Gut.\", \"reife\": \"77\", \"staerken\": [\"Klar\"], \"schwaechen\": [\"Wenig Tests\"], ",
                "\"gabelungen\": [{\"titel\": \"Gruppen\", \"weg\": \"Mehr\", \"dafuer\": \"Nutzen\", \"dagegen\": \"Aufwand\", \"auftrag\": \"Baue es.\"}, ",
                "{\"titel\": \"Tests\", \"weg\": \"Absichern\", \"dafuer\": \"Ruhe\", \"dagegen\": \"Zeit\", \"auftrag\": \"Teste es.\"}], ",
                "\"naechste\": [\"Testen\", \"Gruppen\"]}</roadmap>"
            );
            const DATEIEN: [(&str, &str); 9] = [
                ("Cargo.toml", "[package]\nname = \"chat\"\nversion = \"0.3.1\"\nedition = \"2024\"\n"),
                (
                    "src/main.rs",
                    "fn main() {}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn eins() {}\n\n    #[tokio::test]\n    async fn zwei() {}\n}\n\nunsafe fn roh() {}\nfn x() { unsafe { } }\n",
                ),
                ("app.js", "it(\"x\", () => {});\nconst a = 1;\n"),
                ("styles.css", "a { color: red; }\n"),
                ("README.md", "# Chat\n\nText.\n"),
                ("CHANGELOG.md", "# Changelog\n\n## 0.3.1 (2026-12-01)\n\n- Neu: Nachrichten.\n- Repariert: Senden.\n\n## [0.3.0] - 2026-11-20\n\n- Erste Fassung.\n"),
                ("target/x.rs", "fn nein() {}\n"),
                (".versteckt/y.rs", "fn nein() {}\n"),
                ("node_modules/z.js", "it('nein', () => {});\n"),
            ];

            type Gitantworten = Vec<(Vec<String>, String)>;

            #[derive(Clone)]
            struct Gitattrappe {
                antworten: Rc<RefCell<Gitantworten>>,
            }

            impl Part for Gitattrappe {
                type Level = Tier<1>;
                const NAME: &'static str = "Gitattrappe";
            }

            impl Foundation for Gitattrappe {}

            impl Prozess for Gitattrappe {
                fn starten(&self, befehl: &Befehl) -> Result<Ausgabe, Fehlschlag> {
                    let argumente: Vec<String> = befehl.argumente.iter().skip(3).map(|teil| teil.to_string_lossy().into_owned()).collect();
                    match self.antworten.borrow().iter().find(|(schluessel, _)| *schluessel == argumente) {
                        Some((_, aus)) => Ok(Ausgabe { code: 0, aus: aus.clone(), fehler: String::new() }),
                        None => Ok(Ausgabe { code: 128, aus: String::new(), fehler: format!("unbekannt: {argumente:?}") }),
                    }
                }
            }

            impl Gitattrappe {
                fn setzen(&self, argumente: &[&str], aus: &str) {
                    let schluessel: Vec<String> = argumente.iter().map(|teil| (*teil).to_owned()).collect();
                    let mut antworten = self.antworten.borrow_mut();
                    antworten.retain(|(bekannt, _)| *bekannt != schluessel);
                    antworten.push((schluessel, aus.to_owned()));
                }
            }

            struct Aufbau {
                wurzel: std::path::PathBuf,
                hilfe: KiHilfe<Kiattrappe, Gitattrappe>,
                projekt: Projekt,
                lage: Kassenlage,
                git: Gitattrappe,
                tagebuch: Tagebuch,
                moment: Momentaufnahme,
                roadmap: Roadmap,
            }

            fn aufbau(name: &str, antworten: &[(&str, f64)], mit_schluessel: bool) -> Aufbau {
                let wurzel = ordner(name);
                let projektordner = wurzel.join("projekte/chat");
                for (datei, inhalt) in DATEIEN {
                    fs::create_dir_all(projektordner.join(datei).parent().expect("Ordner")).expect("Ordner");
                    fs::write(projektordner.join(datei), inhalt).expect("Datei");
                }
                fs::create_dir_all(wurzel.join("regeln")).expect("Regeln");
                fs::write(wurzel.join("regeln/chat.md"), REGELN).expect("Regelwerk");
                if mit_schluessel {
                    fs::create_dir_all(wurzel.join(".config/pruef")).expect("Schlüsselordner");
                    fs::write(wurzel.join(".config/pruef/anthropic-key"), format!("{SCHLUESSEL}\n")).expect("Schlüssel");
                }
                fs::write(
                    wurzel.join("zustand.json"),
                    "{\"chat\": {\"erledigt\": [{\"id\": 3, \"text\": \"Erster Auftrag\", \"status\": \"fertig\"}, {\"id\": 4, \"text\": \"Zweiter\", \"status\": \"verworfen\"}, {\"id\": 5, \"text\": \"Dritter\", \"status\": \"fertig\"}]}}",
                )
                .expect("Zustand");
                let liste = Projektliste {
                    datei: std::path::PathBuf::new(),
                    defekt: false,
                    daten: JsonLeser::lesen(b"{\"projekte\": {\"chat\": {\"titel\": \"Chat\", \"budget\": 1000}}, \"chat_budget\": 1000.0}").expect("Liste"),
                };
                let projekt = Projekt::aus(&liste, "chat", &wurzel.join("projekte"), &wurzel.join("regeln"), std::path::PathBuf::from("/x"));
                let git = Gitattrappe { antworten: Rc::new(RefCell::new(Vec::new())) };
                git.setzen(&["log", "-1", "--format=%H%x1f%h%x1f%ct%x1f%s"], &format!("{SHA}\x1faaaaaaa\x1f1796800000\x1fChat 0.3.1: Nachrichten (#7)"));
                git.setzen(&["rev-list", "--count", "HEAD"], "42");
                git.setzen(&["ls-files", "CHANGELOG.md"], "CHANGELOG.md");
                git.setzen(&["diff", "--name-only", &format!("{SHA}..HEAD")], "src/main.rs\nCargo.lock\nCHANGELOG.md\nsub/uv.lock\n");
                git.setzen(&["diff", "--no-color", "--unified=2", &format!("{SHA}..HEAD"), "--", "src/main.rs"], "diff --git a/src/main.rs b/src/main.rs\n+fn neu() {}");
                let hilfe = KiHilfe::mit(Kiattrappe::mit(antworten), wurzel.join(".config/pruef/anthropic-key"), wurzel.join("anthropic-sperre.json"), || JETZT)
                    .mit_werkstatt(git.clone(), Kiorte::unter(&wurzel));
                let lage = Kassenlage { kasse: KiKasse::oeffnen(&wurzel.join("ki-kasse.json"), &[], "chat", JETZT as i64), liste, console: JsonWert::Text("keine Abfrage".into()) };
                let tagebuch = Tagebuch { ziel: Some(wurzel.join("tagebuch.jsonl")), quellen: vec![wurzel.join("tagebuch.jsonl")] };
                let moment = Momentaufnahme { ordner: wurzel.join("strecke/moment") };
                let roadmap = Roadmap { ordner: wurzel.join("strecke/roadmap") };
                Aufbau { wurzel, hilfe, projekt, lage, git, tagebuch, moment, roadmap }
            }

            fn beispiel(name: &str) -> String {
                fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/beispiele/ki-moment").join(name)).expect("Beispiel")
            }

            fn json(text: &str) -> JsonWert {
                JsonLeser::lesen(text.as_bytes()).expect("JSON")
            }

            fn zeile(wert: &JsonWert) -> String {
                JsonSchreiber::ZEILE.text(wert)
            }

            fn feld(wert: &JsonWert, name: &str) -> String {
                match wert.feld(name) {
                    Some(JsonWert::Text(text)) => text.clone(),
                    anders => format!("{anders:?}"),
                }
            }

            fn tabelle(wert: &JsonWert) -> &[JsonWert] {
                match wert {
                    JsonWert::Liste(eintraege) => eintraege,
                    _ => &[],
                }
            }

            fn gelesen(a: &Aufbau, datei: &str) -> String {
                fs::read_to_string(a.wurzel.join("strecke").join(datei)).expect("Datei")
            }

            #[test]
            fn momentaufnahme_liest_einmal_alles_danach_nur_neues_byte_fuer_byte_wie_python() {
                let mut a = aufbau("moment-kette", &[(BILD, 0.1234), (PLAN, 0.0456), (BILD2, 0.5), (BILD, 0.25), ("# Changelog\n\n## 0.3.2\n\n- Neu.\n", 0.01), ("- Eins.\n- Zwei.", 0.01)], true);
                a.moment.aufnehmen(&a.hilfe, &a.tagebuch, &a.projekt, false, &mut a.lage).expect("voll");
                assert_eq!(gelesen(&a, "moment/chat.json"), beispiel("moment-voll.json"), "erstes Mal: alles gelesen");
                assert_eq!(a.hilfe.ki.fragen().len(), 1);
                let gelesene_datei = gelesen(&a, "moment/chat.json");
                a.moment.aufnehmen(&a.hilfe, &a.tagebuch, &a.projekt, false, &mut a.lage).expect("unverändert");
                assert_eq!(a.hilfe.ki.fragen().len(), 1, "gleicher Stand: keine KI");
                assert_eq!(gelesen(&a, "moment/chat.json"), gelesene_datei);
                let verlauf = a.moment.verlaufdatei("chat");
                fs::write(
                    &verlauf,
                    concat!(
                        "{\"art\": \"start\", \"text\": \"Sonnet beginnt\"}\n{\"art\": \"tut\", \"text\": \"liest /srv/pruef/ki/chat-1/src/main.rs\"}\nkein Json\n",
                        "{\"art\": \"tut\", \"text\": \"liest /srv/pruef/projekte/chat/README.md\"}\n{\"art\": \"tut\", \"text\": \"liest /srv/pruef/projekte/chat/README.md\"}\n{\"art\": \"tut\", \"text\": \"sucht x\"}\n"
                    ),
                )
                .expect("Verlauf");
                let daten = Momentaufnahme::lesen(&a.moment.ordner, "chat");
                let mit = |paare: Vec<(&str, JsonWert)>| Momentaufnahme::mit(&daten, paare);
                let fortschritte = JsonWert::Liste(vec![
                    a.moment
                        .fortschritt(
                            "chat",
                            &mit(vec![("status", Auswertung::wort("läuft")), ("phase", Auswertung::wort("lesen")), ("beginn", JsonWert::Komma(JETZT - 61.5)), ("gesamt", Momentaufnahme::zahl(4))]),
                            JETZT,
                        )
                        .unwrap_or(JsonWert::Nichts),
                    a.moment.fortschritt("chat", &mit(vec![("status", Auswertung::wort("läuft")), ("phase", Auswertung::wort("holen"))]), JETZT).unwrap_or(JsonWert::Nichts),
                    a.moment.fortschritt("chat", &daten, JETZT).unwrap_or(JsonWert::Nichts),
                ]);
                assert_eq!(zeile(&fortschritte), zeile(&json(&beispiel("moment-fortschritt.json"))));
                fs::remove_file(&verlauf).expect("Verlauf weg");
                let zustand = Zustand::oeffnen(&a.wurzel.join("zustand.json"));
                a.roadmap.pflegen(&a.hilfe, &a.tagebuch, &zustand, &a.projekt, false, &mut a.lage).expect("Roadmap");
                assert_eq!(gelesen(&a, "roadmap/chat.json"), beispiel("roadmap.json"));
                assert_eq!(gelesen(&a, "roadmap/chat.md"), beispiel("roadmap.md"));
                a.roadmap.pflegen(&a.hilfe, &a.tagebuch, &zustand, &a.projekt, false, &mut a.lage).expect("Roadmap unverändert");
                assert_eq!(a.hilfe.ki.fragen().len(), 2, "gleiche Basis: keine zweite Einschätzung");
                assert_eq!(a.moment.ueberblick("chat"), beispiel("ueberblick.txt"));
                assert_eq!(a.roadmap.kurz("chat"), beispiel("kurz.txt"));
                a.git.setzen(&["log", "-1", "--format=%H%x1f%h%x1f%ct%x1f%s"], &format!("{SHB}\x1fbbbbbbb\x1f1796900000\x1fChat 0.3.2: Neu"));
                a.moment.aufnehmen(&a.hilfe, &a.tagebuch, &a.projekt, false, &mut a.lage).expect("Nachtrag");
                assert_eq!(gelesen(&a, "moment/chat.json"), beispiel("moment-nachtrag.json"), "danach nur Neues");
                fs::write(a.wurzel.join("regeln/chat.md"), "# Regeln\n\n- Immer testen.\n- Nie raten.\n").expect("neue Regeln");
                a.git.setzen(&["diff", "--name-only", &format!("{SHB}..HEAD")], "");
                a.moment.aufnehmen(&a.hilfe, &a.tagebuch, &a.projekt, false, &mut a.lage).expect("Regeln");
                assert_eq!(gelesen(&a, "moment/chat.json"), beispiel("moment-regeln.json"));
                assert_eq!(gelesen(&a, "moment/chat-regeln.md"), beispiel("moment-regeln.md"));
                a.git.setzen(&["log", "-300", "--format=%cs %s"], "2026-12-02 Chat 0.3.2: Neu\n2026-12-01 Chat 0.3.1: Alt");
                let anfang = Chronist::anfang(&a.hilfe, &a.projekt, &mut a.lage).expect("Anfang");
                let punkte = Chronist::eintrag(&a.hilfe, &a.projekt, "Titel", "diff --git a/a.rs b/a.rs\n", "Bericht", &mut a.lage);
                let chronik = JsonWert::Liste(vec![JsonWert::Text(anfang), Momentaufnahme::textliste(punkte)]);
                assert_eq!(zeile(&chronik), zeile(&json(&beispiel("chronist.json"))));
                let erwartet = json(&beispiel("aufrufe.json"));
                let (fragen, rechte) = (a.hilfe.ki.fragen(), a.hilfe.ki.rechte());
                assert_eq!(fragen.len(), tabelle(&erwartet).len(), "gleiche Zahl KI-Aufrufe wie Python");
                for (stelle, soll) in tabelle(&erwartet).iter().enumerate() {
                    let (modell, runden, auftrag, schluessel) = &fragen[stelle];
                    assert_eq!((modell.as_str(), runden.as_str(), auftrag.as_str()), (feld(soll, "modell").as_str(), feld(soll, "runden").as_str(), feld(soll, "auftrag").as_str()), "Aufruf {stelle}");
                    assert_eq!((rechte[stelle].1.as_str(), rechte[stelle].2.as_str()), (feld(soll, "werkzeuge").as_str(), feld(soll, "verboten").as_str()), "Rechte {stelle}");
                    assert_eq!(schluessel, SCHLUESSEL);
                }
                let erwartet = json(&beispiel("tagebuch.json"));
                let eintraege: Vec<(String, String, String)> = a.tagebuch.lesen(0, None).iter().map(|eintrag| (feld(eintrag, "art"), feld(eintrag, "text"), feld(eintrag, "projekt"))).collect();
                let soll: Vec<(String, String, String)> = tabelle(&erwartet)
                    .iter()
                    .map(|eintrag| match eintrag {
                        JsonWert::Liste(teile) => (feld_text(&teile[0]), feld_text(&teile[1]), feld_text(&teile[2])),
                        _ => unreachable!(),
                    })
                    .collect();
                assert_eq!(eintraege, soll);
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            fn feld_text(wert: &JsonWert) -> String {
                match wert {
                    JsonWert::Text(text) => text.clone(),
                    anders => format!("{anders:?}"),
                }
            }

            #[test]
            fn ohne_schluessel_und_bei_fehlschlag_wartet_oder_scheitert_die_aufnahme_ohne_ki() {
                let mut a = aufbau("moment-wartet", &[], false);
                a.moment.aufnehmen(&a.hilfe, &a.tagebuch, &a.projekt, false, &mut a.lage).expect("wartet");
                let daten = Momentaufnahme::lesen(&a.moment.ordner, "chat");
                assert_eq!((feld(&daten, "status"), feld(&daten, "grund")), ("wartet".to_owned(), "auf dem Tower fehlt der API-Schlüssel".to_owned()));
                assert!(a.hilfe.ki.fragen().is_empty(), "ohne Schlüssel kein KI-Aufruf");
                a.moment.vormerken("chat", "holen", "voll", JETZT).expect("vormerken");
                let daten = Momentaufnahme::lesen(&a.moment.ordner, "chat");
                assert_eq!(
                    zeile(&Auswertung::tafel(["status", "phase", "modus", "beginn", "gesamt", "grund"].iter().map(|name| (*name, daten.feld(name).cloned().unwrap_or(JsonWert::Nichts))).collect())),
                    "{\"status\": \"läuft\", \"phase\": \"holen\", \"modus\": \"voll\", \"beginn\": 1796807730.5, \"gesamt\": 1, \"grund\": null}"
                );
                a.roadmap.pflegen(&a.hilfe, &a.tagebuch, &Zustand::oeffnen(&a.wurzel.join("zustand.json")), &a.projekt, true, &mut a.lage).expect("ohne Aufnahme nichts zu tun");
                assert!(!a.wurzel.join("strecke/roadmap/chat.json").exists(), "ohne Momentaufnahme keine Roadmap");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
                let mut b = aufbau("moment-gescheitert", &[("kein Block", 0.25), ("kein Plan", 0.5)], true);
                b.moment.aufnehmen(&b.hilfe, &b.tagebuch, &b.projekt, false, &mut b.lage).expect("gescheitert");
                let daten = Momentaufnahme::lesen(&b.moment.ordner, "chat");
                assert_eq!((feld(&daten, "status"), feld(&daten, "grund")), ("gescheitert".to_owned(), "Die KI hat keine Aufnahme geliefert.".to_owned()));
                assert!(daten.feld("bild").is_none() && daten.feld("fakten").is_some());
                assert_eq!(b.tagebuch.lesen(0, None).iter().map(|eintrag| feld(eintrag, "text")).collect::<Vec<_>>(), ["Momentaufnahme ist nicht gelungen"]);
                assert!((b.lage.kasse.monat_kosten(Some("chat")) - 0.25).abs() < 1e-9, "auch ein gescheiterter Versuch kostet");
                let mut daten = Momentaufnahme::lesen(&b.moment.ordner, "chat");
                daten.setzen("bild", json("{\"kurz\": \"K\"}"));
                b.moment.merken("chat", &daten).expect("merken");
                b.roadmap.pflegen(&b.hilfe, &b.tagebuch, &Zustand::oeffnen(&b.wurzel.join("zustand.json")), &b.projekt, false, &mut b.lage).expect("Roadmap");
                let plan = Momentaufnahme::lesen(&b.roadmap.ordner, "chat");
                assert_eq!((feld(&plan, "status"), feld(&plan, "grund")), ("gescheitert".to_owned(), "Die KI hat keine Roadmap geliefert.".to_owned()));
                assert_eq!(fs::read_to_string(b.wurzel.join("strecke/roadmap/chat.md")).expect("Markdown"), "# Roadmap\n\nNoch keine Einschätzung.\n");
                fs::remove_dir_all(&b.wurzel).expect("aufräumen");
            }

            fn paar(wert: &JsonWert, stelle: usize) -> Option<&JsonWert> {
                match wert {
                    JsonWert::Liste(teile) => teile.get(stelle),
                    _ => None,
                }
            }

            fn text(wert: Option<&JsonWert>) -> Option<String> {
                match wert {
                    Some(JsonWert::Text(text)) => Some(text.clone()),
                    _ => None,
                }
            }

            #[test]
            fn leser_und_zaehler_stimmen_mit_den_python_faellen_ueberein() {
                let faelle = JsonLeser::lesen(FAELLE).expect("Fälle");
                let gruppe = |name: &str| tabelle(faelle.feld(name).expect("Gruppe")).to_vec();
                for fall in gruppe("version") {
                    let eingabe = text(paar(&fall, 0)).expect("Eingabe");
                    let ist = Momentaufnahme::versionszeile(Momentaufnahme::glatt(&eingabe)).map(|(version, rest)| (version, crate::Vorlage::anfang(&Momentaufnahme::ohne_nummer(&rest), 220)));
                    let soll = paar(&fall, 1).and_then(|treffer| Some((text(paar(treffer, 0))?, text(paar(treffer, 1))?)));
                    assert_eq!(ist, soll, "VERSION {eingabe:?}");
                }
                for fall in gruppe("abschnitt") {
                    let eingabe = text(paar(&fall, 0)).expect("Eingabe");
                    let ist = Momentaufnahme::abschnitt(Momentaufnahme::glatt(&eingabe))
                        .map(|version| (version.unwrap_or_else(|| Momentaufnahme::erste_version(&eingabe)), Momentaufnahme::erstes_datum(&eingabe)));
                    let soll = paar(&fall, 1).and_then(|treffer| Some((text(paar(treffer, 0))?, text(paar(treffer, 1))?)));
                    assert_eq!(ist, soll, "ABSCHNITT {eingabe:?}");
                }
                for fall in gruppe("ohne") {
                    let eingabe = text(paar(&fall, 0)).expect("Eingabe");
                    assert_eq!(Some(Momentaufnahme::ohne_nummer(&eingabe)), text(paar(&fall, 1)), "Nummer {eingabe:?}");
                }
                for fall in gruppe("pfad") {
                    let eingabe = text(paar(&fall, 0)).expect("Eingabe");
                    assert_eq!(Some(Momentaufnahme::entfernen_pfad(&eingabe)), text(paar(&fall, 1)), "Pfad {eingabe:?}");
                }
                for (name, zaehler) in [("tests", Momentaufnahme::tests as fn(&str) -> usize), ("unsicher", Momentaufnahme::unsicher)] {
                    for fall in gruppe(name) {
                        let eingabe = text(paar(&fall, 0)).expect("Eingabe");
                        let normal = eingabe.replace("\r\n", "\n").replace('\r', "\n");
                        let soll = Momentaufnahme::ganz(paar(&fall, 1), -1);
                        assert_eq!(zaehler(&normal) as i64, soll, "{name} {eingabe:?}");
                    }
                }
                for fall in gruppe("diff") {
                    let (alt, neu) = (text(paar(&fall, 0)).expect("alt"), text(paar(&fall, 1)).expect("neu"));
                    assert_eq!(Some(Zeilenvergleich::unterschied(&alt, &neu, "vorher", "jetzt", 1)), text(paar(&fall, 2)), "Diff {alt:?} {neu:?}");
                }
                for fall in gruppe("moment") {
                    let eingabe = text(paar(&fall, 0)).expect("Eingabe");
                    let soll = paar(&fall, 1).map_or_else(|| "null".to_owned(), zeile);
                    assert_eq!(Momentaufnahme::saeubern(&eingabe).map_or_else(|| "null".to_owned(), |bild| zeile(&bild)), soll, "Aufnahme {eingabe:?}");
                }
                for fall in gruppe("roadmap") {
                    let eingabe = text(paar(&fall, 0)).expect("Eingabe");
                    let soll = paar(&fall, 1).map_or_else(|| "null".to_owned(), zeile);
                    assert_eq!(Roadmap::saeubern(&eingabe).map_or_else(|| "null".to_owned(), |plan| zeile(&plan)), soll, "Roadmap {eingabe:?}");
                }
                for fall in gruppe("markdown") {
                    let daten = match paar(&fall, 0) {
                        Some(JsonWert::Tafel(plan)) => Auswertung::tafel(vec![("plan", JsonWert::Tafel(plan.clone()))]),
                        _ => JsonWert::Tafel(Vec::new()),
                    };
                    assert_eq!(Some(Roadmap::markdown(&daten)), text(paar(&fall, 1)));
                }
            }

            #[test]
            fn pakete_erben_die_version_des_arbeitsbereichs_und_kennen_private_pakete() {
                let wurzel = ordner("moment-pakete");
                for (datei, inhalt) in [
                    ("Cargo.toml", "[workspace]\nmembers = [\"a\", \"b\", \"c\"]\n[workspace.package]\nversion = \"1.2.3\"\n"),
                    ("a/Cargo.toml", "[package]\nname = \"a\"\nversion.workspace = true\n"),
                    ("b/Cargo.toml", "[package]\nname = \"b\"\nversion = \"0.1.0\"\npublish = false\n"),
                    ("c/Cargo.toml", "[lib]\n"),
                ] {
                    fs::create_dir_all(wurzel.join(datei).parent().expect("Ordner")).expect("Ordner");
                    fs::write(wurzel.join(datei), inhalt).expect("Datei");
                }
                assert_eq!(zeile(&Momentaufnahme::pakete(&wurzel)), "[{\"name\": \"a\", \"version\": \"1.2.3\", \"privat\": false}, {\"name\": \"b\", \"version\": \"0.1.0\", \"privat\": true}]");
                fs::write(wurzel.join("Cargo.toml"), "kaputt [").expect("kaputt");
                assert_eq!(zeile(&Momentaufnahme::pakete(&wurzel)), "[]", "unlesbares Manifest ergibt keine Pakete");
                fs::remove_file(wurzel.join("Cargo.toml")).expect("weg");
                assert_eq!(zeile(&Momentaufnahme::pakete(&wurzel)), "[]", "fehlendes Manifest ergibt keine Pakete");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn chronik_ohne_changelog_im_repo_liest_die_versionen_aus_der_geschichte() {
                let a = aufbau("moment-chronik", &[], true);
                a.git.setzen(&["ls-files", "CHANGELOG.md"], "");
                a.git.setzen(&["log", "-200", "--format=%cs%x1f%s"], "2026-12-02\x1fChat 0.3.2: Neu (#9)\n2026-12-01\x1fnur ein Betreff\n2026-11-30\x1fChat v0.3.1: Alt");
                let chronik = Momentaufnahme::chronik(&a.hilfe, &a.projekt.ordner);
                assert_eq!(
                    zeile(&chronik),
                    "{\"im_repo\": false, \"eintraege\": [{\"version\": \"0.3.2\", \"datum\": \"2026-12-02\", \"punkte\": [\"Neu\"]}, {\"version\": \"0.3.1\", \"datum\": \"2026-11-30\", \"punkte\": [\"Alt\"]}]}"
                );
                a.git.setzen(&["ls-files", "CHANGELOG.md"], "CHANGELOG.md");
                let mut viele = String::from("# Changelog\n");
                for nummer in 0..15 {
                    viele.push_str(&format!("\n## 1.0.{nummer} (2026-01-{:02})\n\n- a\n- b\n- c\n- d\n- e\n- f\n- g\n- {}\n", nummer + 1, "ü".repeat(300)));
                }
                fs::write(a.projekt.ordner.join("CHANGELOG.md"), viele).expect("Changelog");
                let chronik = Momentaufnahme::chronik(&a.hilfe, &a.projekt.ordner);
                let eintraege = tabelle(chronik.feld("eintraege").expect("Einträge"));
                assert_eq!(eintraege.len(), 12, "höchstens 12 Versionen");
                assert_eq!(tabelle(eintraege[0].feld("punkte").expect("Punkte")).len(), 6, "höchstens 6 Punkte");
                a.git.setzen(&["rev-list", "--count", "HEAD"], "keine Zahl");
                assert_eq!(zeile(&Momentaufnahme::geschichte(&a.hilfe, &a.projekt.ordner)), "{}", "Git-Fehler ergeben eine leere Tafel");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn leser_der_dateien_und_saeubern_halten_zufall_und_grenzen_aus() {
                const TEILE: [&str; 22] = [
                    "{",
                    "}",
                    "[",
                    "]",
                    "\"",
                    ":",
                    ",",
                    "null",
                    "\"bild\"",
                    "\"plan\"",
                    "\"kurz\"",
                    "<moment>",
                    "</moment>",
                    "<roadmap>",
                    "</roadmap>",
                    "\"einschaetzung\"",
                    "\"reife\"",
                    "9",
                    "-1e999",
                    "NaN",
                    "ü",
                    "\\u00",
                ];
                let wurzel = ordner("moment-fuzz");
                let mut wuerfel = Dice::new(0x4d4f_4d45);
                let moment = Momentaufnahme { ordner: wurzel.join("moment") };
                let roadmap = Roadmap { ordner: wurzel.join("roadmap") };
                fs::create_dir_all(&moment.ordner).expect("Ordner");
                for runde in 0..Dice::rounds(300) {
                    let inhalt: String = (0..wuerfel.bis(30)).map(|_| TEILE[wuerfel.bis(TEILE.len() as u64) as usize]).collect();
                    fs::write(moment.ordner.join("x.json"), inhalt.as_bytes()).expect("Datei");
                    let gelesen = Momentaufnahme::lesen(&moment.ordner, "x");
                    assert!(matches!(gelesen, JsonWert::Tafel(_)), "Runde {runde}: lesen liefert immer eine Tafel");
                    let _ = (moment.ueberblick("x"), roadmap.kurz("x"), Roadmap::markdown(&gelesen), moment.fortschritt("x", &gelesen, JETZT));
                    if let Some(bild) = Momentaufnahme::saeubern(&inhalt) {
                        assert!(laenge(&bild, "kurz") <= 300 && tabelle(bild.feld("teile").expect("teile")).len() <= 6, "Runde {runde}: Grenzen der Aufnahme");
                    }
                    if let Some(plan) = Roadmap::saeubern(&inhalt) {
                        let reife = Momentaufnahme::ganz(plan.feld("reife"), -1);
                        assert!((0..=100).contains(&reife) && tabelle(plan.feld("gabelungen").expect("Gabelungen")).len() <= 3, "Runde {runde}: Grenzen der Roadmap");
                    }
                    let (alt, neu): (String, String) = (
                        (0..wuerfel.bis(8)).map(|_| ["a\n", "b\n", "\n", "c"][wuerfel.bis(4) as usize]).collect(),
                        (0..wuerfel.bis(8)).map(|_| ["a\n", "b\n", "\n", "c"][wuerfel.bis(4) as usize]).collect(),
                    );
                    assert_eq!(Zeilenvergleich::unterschied(&alt, &alt, "v", "j", 1), "", "gleicher Text: kein Unterschied");
                    let _ = (
                        Zeilenvergleich::unterschied(&alt, &neu, "v", "j", 1),
                        Momentaufnahme::tests(&inhalt),
                        Momentaufnahme::unsicher(&inhalt),
                        Momentaufnahme::entfernen_pfad(&inhalt),
                        Momentaufnahme::versionszeile(&inhalt),
                        Momentaufnahme::abschnitt(&inhalt),
                    );
                }
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            fn laenge(wert: &JsonWert, name: &str) -> usize {
                feld(wert, name).chars().count()
            }
        }

        mod ki {
            use std::{
                cell::RefCell,
                ffi::OsString,
                fs,
                os::unix::fs::PermissionsExt as _,
                path::{Path, PathBuf},
                time::Duration,
            };

            use crate::{
                Anweisungen, Ausgabe, Befehl, Claude, Console, ConsoleBefehl, Fehlschlag, Foundation, Ki, KiAntwort, KiFrage, KiHilfe, KiKasse, Modelltafel, Part, Prozess, Tier, Warteschlange, Werft,
                fundament::tests::{Kiattrappe, Netzattrappe, fundament::mitschreiben},
            };

            const ANTWORTEN: &[u8] = include_bytes!("../tests/beispiele/console-antworten.json");
            const CONSOLE: &[u8] = include_bytes!("../tests/beispiele/console.json");
            const JETZT: f64 = 1_796_807_730.25;
            const SCHLUESSEL: &str = "sk-ant-api03-KiAttrappe0123456789abcdef";

            fn python_aufgaben() -> Vec<(String, String)> {
                let quelle = include_str!("../strecke/strecke.py");
                let start = quelle.find("    AUFGABEN = {").expect("AUFGABEN in strecke.py");
                let ende = start + quelle[start..].find('}').expect("Ende der AUFGABEN");
                let texte: Vec<String> = quelle[start..ende].split('"').skip(1).step_by(2).map(str::to_owned).collect();
                texte.chunks(2).map(|paar| (paar[0].clone(), paar[1].clone())).collect()
            }

            #[test]
            fn modelltafel_ist_wortgleich_mit_python() {
                let python = python_aufgaben();
                assert_eq!(python.len(), 14, "Python baut über die Leiter und hat keine Aufgabe bauen");
                assert_eq!(Modelltafel::AUFGABEN.len(), 15, "Rust hat zusätzlich genau die Aufgabe bauen");
                let rust: Vec<(String, String)> =
                    Modelltafel::AUFGABEN.iter().filter(|(aufgabe, _)| *aufgabe != "bauen").map(|(aufgabe, modell)| ((*aufgabe).to_owned(), (*modell).to_owned())).collect();
                assert_eq!(rust, python);
                for (aufgabe, modell) in &python {
                    assert_eq!(Modelltafel::fuer(aufgabe).as_deref(), Ok(modell.as_str()));
                    assert!(Modelltafel::MODELLE.contains(&modell.as_str()));
                }
                assert_eq!(Modelltafel::fuer("sichten"), Ok("haiku"), "Haiku klein");
                assert_eq!(Modelltafel::fuer("gespraech"), Ok("sonnet"), "Sonnet mittel");
                assert_eq!(Modelltafel::fuer("bauen"), Ok("opus"), "Opus bauen");
                assert_eq!(Modelltafel::fuer("raten"), Err("Jede Aufgabe hat ein festes Modell: raten".into()));
                assert_eq!(Modelltafel { aufgabe: "Bauen".into() }.broken(), ["Jede Aufgabe hat ein festes Modell"]);
                assert!(Modelltafel { aufgabe: "nacharbeit".into() }.broken().is_empty());
            }

            #[test]
            fn kifrage_prueft_modell_runden_und_auftrag() {
                let frage = KiFrage::neu("bauen", "100", "Bau den Teil.", "/tmp").expect("Frage");
                assert_eq!(frage.modell, "opus");
                assert!(frage.broken().is_empty());
                assert!(KiFrage::neu("unbekannt", "100", "x", "/tmp").is_err());
                for (runden, auftrag, gebrochen) in [
                    ("0", "x", vec!["Die Rundenzahl ist eine ganze Zahl größer als null"]),
                    ("zehn", "x", vec!["Die Rundenzahl ist eine ganze Zahl größer als null"]),
                    ("-3", " \n", vec!["Die Rundenzahl ist eine ganze Zahl größer als null", "Der Auftrag ist nicht leer"]),
                ] {
                    assert_eq!(KiFrage::neu("sichten", runden, auftrag, "/tmp").expect("Frage").broken(), gebrochen);
                }
                let mut fremd = KiFrage::neu("sichten", "1", "x", "/tmp").expect("Frage");
                fremd.modell = "gpt";
                assert_eq!(fremd.broken(), ["Das Modell steht in der Modelltafel"]);
            }

            #[test]
            fn feste_orte_wie_python() {
                assert_eq!(Anweisungen::neu().datei, Path::new("/srv/seite/anweisungen.json"));
                assert_eq!(Warteschlange::neu().datei, Path::new("/srv/pruef/strecke/warteschlange.json"));
                assert_eq!(Claude::neu().programm, Path::new("/usr/local/lib/strecke/claude"));
                let ort = crate::Ort::aus(Some("/srv/pruef".into()), None, PathBuf::from("/opt/strecke")).expect("Ort");
                let hilfe = KiHilfe::neu(&ort);
                assert_eq!(hilfe.sperre, Path::new("/srv/pruef/strecke/anthropic-sperre.json"), "Ort.ANTHROPIC_SPERRE");
                assert_eq!(hilfe.schluessel, Path::new("/srv/pruef/.config/pruef/anthropic-key"), "Ort.SCHLUESSEL");
                assert_eq!(hilfe.ki.programm, Path::new("/usr/local/lib/strecke/claude"));
            }

            fn ueber_ki(ki: &impl Ki, frage: &KiFrage) -> KiAntwort {
                ki.fragen(frage, SCHLUESSEL)
            }

            #[test]
            fn attrappe_liefert_feste_antworten_der_reihe_nach() {
                let ki = Kiattrappe::mit(&[("erste", 0.25), ("zweite", 1.5)]);
                let frage = |aufgabe: &str| KiFrage::neu(aufgabe, "3", format!("Frage für {aufgabe}"), "/tmp").expect("Frage");
                let fragen = |ki: &Kiattrappe, aufgabe: &str| ueber_ki(ki, &frage(aufgabe));
                assert_eq!(fragen(&ki, "sichten"), KiAntwort { text: "erste".into(), kosten: 0.25, gescheitert: false, limit: None });
                assert_eq!(fragen(&ki, "bauen"), KiAntwort { text: "zweite".into(), kosten: 1.5, gescheitert: false, limit: None });
                assert!(fragen(&ki, "moment").gescheitert, "ohne vorbereitete Antwort gescheitert, nie ein echter Aufruf");
                let modelle: Vec<String> = ki.fragen().into_iter().map(|(modell, _, auftrag, _)| format!("{modell}:{auftrag}")).collect();
                assert_eq!(modelle, ["haiku:Frage für sichten", "opus:Frage für bauen", "sonnet:Frage für moment"]);
            }

            type Kiaufruf = (Vec<String>, Vec<(String, String)>, Option<PathBuf>, Duration);

            struct Kiprozess {
                antwort: Result<(i32, String), &'static str>,
                aufrufe: RefCell<Vec<Kiaufruf>>,
            }

            impl Part for Kiprozess {
                type Level = Tier<1>;
                const NAME: &'static str = "Kiprozess";
            }

            impl Foundation for Kiprozess {}

            impl Prozess for Kiprozess {
                fn starten(&self, befehl: &Befehl) -> Result<Ausgabe, Fehlschlag> {
                    let text = |teil: &OsString| teil.to_string_lossy().into_owned();
                    let umgebung = befehl.umgebung.iter().flatten().map(|(name, wert)| (text(name), text(wert))).collect();
                    self.aufrufe.borrow_mut().push((befehl.argumente.iter().map(text).collect(), umgebung, befehl.ordner.clone(), befehl.zeit));
                    match &self.antwort {
                        Ok((code, aus)) => Ok(Ausgabe { code: *code, aus: aus.clone(), fehler: String::new() }),
                        Err("zeit") => Err(Fehlschlag::Zeit { kopf: befehl.kopf(), wo: befehl.wo(), sekunden: befehl.zeit.as_secs() }),
                        Err(grund) => Err(Fehlschlag::Start { kopf: befehl.kopf(), grund: (*grund).to_owned() }),
                    }
                }
            }

            fn claude(antwort: Result<(i32, String), &'static str>) -> Claude<Kiprozess> {
                Claude::mit(PathBuf::from("/usr/local/lib/strecke/claude"), Kiprozess { antwort, aufrufe: RefCell::new(Vec::new()) })
            }

            const STROM: &str = concat!(
                "{\"type\": \"system\", \"subtype\": \"init\"}\n",
                "kein JSON\n",
                "{\"type\": \"assistant\", \"message\": {\"content\": [{\"type\": \"text\", \"text\": \"denke\"}]}}\n",
                "{\"type\": \"result\", \"subtype\": \"success\", \"is_error\": false, \"result\": \"Fertig.\\nERGEBNIS: GRÜN\", \"total_cost_usd\": 1.2345}\n"
            );

            #[test]
            fn claude_ruft_mit_denselben_rechten_wie_python_und_liest_den_strom() {
                let ordner = crate::fundament::tests::ordner("ki-claude");
                fs::write(ordner.join("Cargo.toml"), "[package]\nname = \"x\"\n").expect("Cargo.toml");
                let ki = claude(Ok((0, STROM.into())));
                let frage = KiFrage::neu("bauen", "100", "Bau den Teil.", &ordner).expect("Frage").mit_werkzeugen("Read,Edit", "Bash(git push:*)");
                let (antwort, protokoll) = mitschreiben(|| ki.fragen(&frage, SCHLUESSEL));
                assert_eq!(antwort, KiAntwort { text: "Fertig.\nERGEBNIS: GRÜN".into(), kosten: 1.2345, gescheitert: false, limit: None });
                let aufrufe = ki.prozess.aufrufe.borrow();
                let (argumente, umgebung, wo, zeit) = &aufrufe[0];
                let vorspann = crate::Sprache::vorspann(&ordner);
                assert!(vorspann.starts_with("Projektsprache: Rust."), "{vorspann}");
                let erwartet = [
                    "/usr/local/lib/strecke/claude",
                    "-p",
                    &format!("{vorspann}Bau den Teil."),
                    "--model",
                    "opus",
                    "--max-turns",
                    "100",
                    "--output-format",
                    "stream-json",
                    "--verbose",
                    "--allowedTools",
                    "Read,Edit",
                    "--disallowedTools",
                    "Bash(git push:*)",
                ];
                assert_eq!(argumente, &erwartet);
                assert_eq!(wo.as_deref(), Some(ordner.as_path()));
                assert_eq!(*zeit, Duration::from_secs(45 * 60));
                let wert = |name: &str| umgebung.iter().filter(|(eigen, _)| eigen == name).map(|(_, wert)| wert.as_str()).collect::<Vec<_>>();
                assert_eq!(wert("ANTHROPIC_API_KEY"), [SCHLUESSEL]);
                assert_eq!(wert("DISABLE_AUTOUPDATER"), ["1"]);
                assert_eq!(wert("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"), ["1"]);
                assert!(!argumente.iter().any(|teil| teil.contains(SCHLUESSEL)), "Schlüssel nur in der Umgebung");
                assert!(!protokoll.contains(SCHLUESSEL), "kein Schlüssel im Protokoll: {protokoll}");
                assert!(protokoll.contains("fragen") && protokoll.contains("kosten=1.2345 $") && protokoll.contains("modell=opus") && protokoll.contains("dauer="), "{protokoll}");
                let ohne = claude(Ok((0, STROM.into())));
                let frage = KiFrage::neu("sichten", "1", "Sortiere.", &ordner).expect("Frage");
                let umgebung = [(OsString::from("ANTHROPIC_API_KEY"), OsString::from("alt")), (OsString::from("PATH"), OsString::from("/bin"))];
                let befehl = ohne.befehl(&frage, SCHLUESSEL, umgebung);
                let teile: Vec<String> = befehl.argumente.iter().map(|teil| teil.to_string_lossy().into_owned()).collect();
                assert!(!teile.iter().any(|teil| teil.ends_with("Tools")), "ohne Werkzeuge keine Schalter wie Python: {teile:?}");
                let paare: Vec<(String, String)> = befehl.umgebung.iter().flatten().map(|(name, wert)| (name.to_string_lossy().into_owned(), wert.to_string_lossy().into_owned())).collect();
                assert_eq!(paare.iter().filter(|(name, _)| name == "ANTHROPIC_API_KEY").count(), 1, "Schlüssel ersetzt wie dict(os.environ, …)");
                assert!(paare.contains(&("PATH".into(), "/bin".into())));
                fs::remove_dir_all(&ordner).expect("aufräumen");
            }

            #[test]
            fn claude_meldet_grenzen_und_fehler_wie_python() {
                let frage = KiFrage::neu("reparatur", "40", "Repariere.", "/tmp").expect("Frage");
                let rundenlimit = "{\"type\": \"result\", \"subtype\": \"error_max_turns\", \"is_error\": true, \"total_cost_usd\": 0.5}\n";
                let antwort = claude(Ok((1, rundenlimit.into()))).fragen(&frage, SCHLUESSEL);
                assert_eq!(
                    antwort.text,
                    "sonnet hat das Rundenlimit von 40 Schritten erreicht, bevor die Arbeit fertig war. Die Änderungen bis dahin sind gesichert, der nächste Versuch macht dort weiter."
                );
                assert!(antwort.gescheitert && antwort.kosten == 0.5);
                let leer = claude(Ok((3, "Müll\n".into()))).fragen(&frage, SCHLUESSEL);
                assert_eq!(leer, KiAntwort { text: "Keine Antwort (Claude Code endete mit Code 3).".into(), kosten: 0.0, gescheitert: true, limit: None });
                let zeit = claude(Err("zeit")).fragen(&frage, SCHLUESSEL);
                assert_eq!(zeit.text, "sonnet hat das Zeitlimit von 45 Minuten überschritten. Alles, was die KI gestartet hatte, wurde beendet. Ihre Änderungen bis dahin bleiben erhalten.");
                assert!(zeit.gescheitert);
                let start = claude(Err("No such file or directory (os error 2)")).fragen(&frage, SCHLUESSEL);
                assert_eq!(start.text, "Claude Code ließ sich nicht starten: No such file or directory (os error 2)");
                let fehler = claude(Ok((0, "{\"type\": \"result\", \"is_error\": true, \"result\": \"usage limit reached\"}".into()))).fragen(&frage, SCHLUESSEL);
                assert!(fehler.gescheitert && fehler.text == "usage limit reached", "is_error zählt auch bei Code 0");
                let mut kaputt = KiFrage::neu("reparatur", "40", "Repariere.", "/tmp").expect("Frage");
                kaputt.runden = "0".into();
                let gesperrt = claude(Ok((0, STROM.into())));
                assert!(gesperrt.fragen(&kaputt, SCHLUESSEL).text.starts_with("Auftrag an die KI abgelehnt: Die Rundenzahl"));
                assert!(gesperrt.prozess.aufrufe.borrow().is_empty(), "gebrochene Frage startet nichts");
            }

            const JETZT_HILFE: f64 = 1_796_807_730.5;

            fn hilfe(wurzel: &Path, antwort: Result<(i32, String), &'static str>) -> KiHilfe<Claude<Kiprozess>> {
                KiHilfe::mit(claude(antwort), wurzel.join(".config/pruef/anthropic-key"), wurzel.join("anthropic-sperre.json"), || JETZT_HILFE)
            }

            fn kasse(wurzel: &Path) -> KiKasse {
                KiKasse::oeffnen(&wurzel.join("ki-kasse.json"), &[], "beispiel", JETZT_HILFE as i64)
            }

            fn zeilen(datei: &Path) -> Vec<crate::JsonWert> {
                fs::read_to_string(datei).unwrap_or_default().lines().map(|zeile| crate::JsonLeser::lesen(zeile.as_bytes()).expect("JSON-Zeile")).collect()
            }

            fn feld(eintrag: &crate::JsonWert, name: &str) -> String {
                match eintrag.feld(name) {
                    Some(crate::JsonWert::Text(text)) => text.clone(),
                    anders => format!("{anders:?}"),
                }
            }

            #[test]
            fn kihilfe_ruft_claude_wie_python_auf() {
                let python = include_str!("../strecke/strecke.py");
                for stelle in [
                    "umgebung = dict(os.environ, ANTHROPIC_API_KEY=schluessel, DISABLE_AUTOUPDATER=\"1\",\n                        CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=\"1\")",
                    "befehl = [str(Ort.CLAUDE), \"-p\", Sprache.vorspann(ordner) + auftrag, \"--model\", modell, \"--max-turns\", runden,\n                  \"--output-format\", \"stream-json\", \"--verbose\"] \\\n            + ([\"--allowedTools\", werkzeuge] if werkzeuge else []) \\\n            + ([\"--disallowedTools\", verboten] if verboten else [])",
                    "ZEIT = 45 * 60",
                    "start_new_session=True",
                    "os.killpg(prozess.pid, 15)\n            time.sleep(2)\n            os.killpg(prozess.pid, 9)",
                ] {
                    assert!(python.contains(stelle), "Python hat sich geändert: {stelle}");
                }
                assert_eq!((crate::Prozesse::GNADENFRIST, crate::Prozesse::ABWARTEN, crate::Prozesse::NACHLESEN), (Duration::from_secs(2), Duration::from_secs(10), Duration::from_secs(15)));
                let wurzel = crate::fundament::tests::ordner("ki-hilfe-aufruf");
                fs::write(wurzel.join("Cargo.toml"), "[package]\nname = \"x\"\n").expect("Cargo.toml");
                let verlauf = wurzel.join("bericht/verlauf.jsonl");
                fs::create_dir_all(verlauf.parent().expect("Ordner")).expect("Ordner");
                let strom = format!(
                    "{STROM}{}\n",
                    "{\"type\": \"assistant\", \"message\": {\"content\": [{\"type\": \"tool_use\", \"name\": \"Read\", \"input\": {\"file_path\": \"/srv/pruef/ki/werft-1/src/main.rs\"}}, {\"type\": \"tool_use\", \"name\": \"TodoWrite\", \"input\": {\"todos\": [{\"content\": \"eins\"}, {\"content\": \"zwei\"}]}}]}}"
                );
                let ki = hilfe(&wurzel, Ok((0, strom)));
                let mut kasse = kasse(&wurzel);
                let frage = KiFrage::neu("bauen", "100", "Bau den Teil.", &wurzel).expect("Frage").mit_werkzeugen(crate::KiHilfe::<Claude>::WERKZEUGE, "Bash(git push:*)").mit_verlauf(&verlauf);
                let (antwort, protokoll) = mitschreiben(|| ki.fragen(&frage, SCHLUESSEL, &mut kasse, true));
                assert_eq!(antwort, KiAntwort { text: "Fertig.\nERGEBNIS: GRÜN".into(), kosten: 1.2345, gescheitert: false, limit: None });
                let aufrufe = ki.ki.prozess.aufrufe.borrow();
                let (argumente, umgebung, wo, zeit) = &aufrufe[0];
                let vorspann = crate::Sprache::vorspann(&wurzel);
                let erwartet = [
                    "/usr/local/lib/strecke/claude",
                    "-p",
                    &format!("{vorspann}Bau den Teil."),
                    "--model",
                    "opus",
                    "--max-turns",
                    "100",
                    "--output-format",
                    "stream-json",
                    "--verbose",
                    "--allowedTools",
                    "Read,Edit,Write,Glob,Grep,Bash(cargo:*),Bash(uv:*),Bash(python3:*),Bash(node:*),Bash(pnpm:*)",
                    "--disallowedTools",
                    "Bash(git push:*)",
                ];
                assert_eq!(argumente, &erwartet);
                assert!(python.contains("WERKZEUGE = \"Read,Edit,Write,Glob,Grep,Bash(cargo:*),Bash(uv:*),Bash(python3:*),Bash(node:*),Bash(pnpm:*)\""));
                assert_eq!((wo.as_deref(), *zeit), (Some(wurzel.as_path()), Duration::from_secs(45 * 60)));
                let wert = |name: &str| umgebung.iter().filter(|(eigen, _)| eigen == name).map(|(_, wert)| wert.as_str()).collect::<Vec<_>>();
                assert_eq!((wert("ANTHROPIC_API_KEY"), wert("DISABLE_AUTOUPDATER"), wert("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")), (vec![SCHLUESSEL], vec!["1"], vec!["1"]));
                assert!((kasse.monat_kosten(Some("beispiel")) - 1.2345).abs() < 1e-9, "Kosten in KiKasse gebucht");
                assert!((kasse.heute_reparaturen() - 1.0).abs() < 1e-9, "als Reparatur gebucht");
                assert!(!protokoll.contains(SCHLUESSEL), "kein Schlüssel im Protokoll: {protokoll}");
                assert!(
                    protokoll.contains("KiHilfe fragen")
                        && protokoll.contains("modell=opus")
                        && protokoll.contains("kosten=1.2345 $")
                        && protokoll.contains("kasse=gebucht")
                        && protokoll.contains("dauer=")
                        && protokoll.contains("ergebnis=fertig"),
                    "{protokoll}"
                );
                let roh = crate::Log::roh("KiHilfe", "fragen", &[("wo", SCHLUESSEL)]);
                assert!(!roh.broken().is_empty(), "Gegenprobe: ungereinigter Eintrag mit Schlüssel bricht die Regel");
                let strom = zeilen(&wurzel.join("bericht/strom.jsonl"));
                assert_eq!(strom.len(), 5, "jede Zeile im Rohprotokoll");
                assert_eq!(strom[1].feld("ereignis").and_then(|ereignis| ereignis.feld("roh")), Some(&crate::JsonWert::Text("kein JSON".into())));
                let notizen: Vec<(String, String)> = zeilen(&verlauf).iter().map(|eintrag| (feld(eintrag, "art"), feld(eintrag, "text"))).collect();
                let erwartet: Vec<(String, String)> = [("start", "Opus beginnt"), ("denkt", "denke"), ("tut", "liest src/main.rs"), ("tut", "plant: eins; zwei"), ("ende", "Opus ist fertig (1.23 $)")]
                    .iter()
                    .map(|(art, text)| ((*art).to_owned(), (*text).to_owned()))
                    .collect();
                assert_eq!(notizen, erwartet);
                assert!(zeilen(&verlauf).iter().all(|eintrag| feld(eintrag, "modell") == "opus"));
                drop(aufrufe);
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn kihilfe_meldet_grenzen_wortgleich_und_bucht_trotzdem() {
                let wurzel = crate::fundament::tests::ordner("ki-hilfe-grenzen");
                let verlauf = wurzel.join("verlauf.jsonl");
                let frage = KiFrage::neu("reparatur", "40", "Repariere.", &wurzel).expect("Frage").mit_verlauf(&verlauf);
                let mut kasse = kasse(&wurzel);
                let zeit = hilfe(&wurzel, Err("zeit")).fragen(&frage, SCHLUESSEL, &mut kasse, false);
                assert_eq!(zeit.text, "sonnet hat das Zeitlimit von 45 Minuten überschritten. Alles, was die KI gestartet hatte, wurde beendet. Ihre Änderungen bis dahin bleiben erhalten.");
                assert!(zeit.gescheitert && zeit.limit.is_none());
                assert_eq!(zeilen(&verlauf).iter().map(|eintrag| feld(eintrag, "text")).collect::<Vec<_>>(), ["Sonnet beginnt", "Sonnet ist fertig (0.00 $), Zeitlimit erreicht"]);
                let runden = "{\"type\": \"result\", \"subtype\": \"error_max_turns\", \"is_error\": true, \"total_cost_usd\": 0.5}\n";
                let antwort = hilfe(&wurzel, Ok((1, runden.into()))).fragen(&frage, SCHLUESSEL, &mut kasse, false);
                assert_eq!(
                    antwort.text,
                    "sonnet hat das Rundenlimit von 40 Schritten erreicht, bevor die Arbeit fertig war. Die Änderungen bis dahin sind gesichert, der nächste Versuch macht dort weiter."
                );
                assert!((kasse.monat_kosten(Some("beispiel")) - 0.5).abs() < 1e-9, "auch gescheiterte Läufe buchen ihre Kosten");
                assert!(kasse.heute_reparaturen().abs() < 1e-9, "ohne Reparatur keine Reparatur gezählt");
                fs::remove_file(&verlauf).expect("Verlauf");
                let start = hilfe(&wurzel, Err("No such file or directory (os error 2)")).fragen(&frage, SCHLUESSEL, &mut kasse, false);
                assert_eq!(start, KiAntwort { text: "Claude Code ließ sich nicht starten: No such file or directory (os error 2)".into(), kosten: 0.0, gescheitert: true, limit: None });
                assert!(!verlauf.exists(), "ohne Start kein Eintrag im Verlauf wie Python");
                assert!(!wurzel.join("anthropic-sperre.json").exists());
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn kihilfe_sperrt_anthropic_einen_tag_mit_gegenprobe() {
                let wurzel = crate::fundament::tests::ordner("ki-hilfe-sperre");
                let frage = KiFrage::neu("sichten", "2", "Sortiere.", &wurzel).expect("Frage");
                let mut kasse = kasse(&wurzel);
                let erlaubt = "{\"type\": \"result\", \"is_error\": false, \"result\": \"Über das usage limit reden wir später.\"}\n";
                let ruhig = hilfe(&wurzel, Ok((0, erlaubt.into())));
                assert!(ruhig.fragen(&frage, SCHLUESSEL, &mut kasse, false).limit.is_none());
                assert!(!wurzel.join("anthropic-sperre.json").exists(), "Gegenprobe: ohne Fehler keine Sperre wie Python");
                assert_eq!(ruhig.anthropic_gesperrt(), None);
                let abgelehnt = "{\"type\": \"result\", \"is_error\": true, \"result\": \"Your credit balance is too low to access the Anthropic API.\"}\n";
                let ki = hilfe(&wurzel, Ok((1, abgelehnt.into())));
                let (antwort, protokoll) = mitschreiben(|| ki.fragen(&frage, SCHLUESSEL, &mut kasse, false));
                assert_eq!(antwort.limit.as_deref(), Some("Your credit balance is too low to access the Anthropic API."));
                let sperre = wurzel.join("anthropic-sperre.json");
                assert_eq!(fs::read_to_string(&sperre).expect("Sperre"), "{\"bis\": 1796894130.5, \"meldung\": \"Your credit balance is too low to access the Anthropic API.\"}");
                assert_eq!(fs::metadata(&sperre).expect("Recht").permissions().mode() & 0o777, 0o644);
                assert!(!wurzel.join("anthropic-sperre.tmp").exists());
                let bis = crate::Uhr::text(JETZT_HILFE + 86_400.0);
                assert!(
                    protokoll.contains("KiHilfe anthropic_gesperrt") && protokoll.contains("ergebnis=Anthropic lehnt ab, das Limit in der Claude Console ist erreicht: Your credit balance"),
                    "{protokoll}"
                );
                assert_eq!(
                    ki.anthropic_sperren("Your credit balance is too low to access the Anthropic API."),
                    format!(
                        "Anthropic lehnt ab, das Limit in der Claude Console ist erreicht: Your credit balance is too low to access the Anthropic API. Die Werft pausiert und versucht es jeden Tag einmal neu, nächster Versuch {bis}."
                    )
                );
                assert_eq!(ki.anthropic_gesperrt(), Some(format!("Das Limit in der Claude Console ist erreicht. Die Werft versucht es jeden Tag einmal neu, nächster Versuch {bis}.")));
                let morgen = KiHilfe::mit(claude(Err("zeit")), wurzel.join("schluessel"), sperre.clone(), || JETZT_HILFE + 86_400.0);
                assert_eq!(morgen.anthropic_gesperrt(), None, "nach einem Tag neuer Versuch");
                for kaputt in ["", "[]", "{\"bis\": \"x\"}", "{\"bis\": null}"] {
                    fs::write(&sperre, kaputt).expect("Sperre");
                    assert_eq!(ki.anthropic_gesperrt(), None, "{kaputt:?}");
                }
                let lang = "usage limit ".repeat(80);
                ki.anthropic_sperren(&lang);
                let gelesen = crate::JsonLeser::lesen(&fs::read(&sperre).expect("Sperre")).expect("JSON");
                assert_eq!(feld(&gelesen, "meldung").chars().count(), 500, "Meldung auf 500 Zeichen gekürzt");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn kihilfe_nimmt_schluessel_des_projekts_vor_dem_allgemeinen() {
                let wurzel = crate::fundament::tests::ordner("ki-hilfe-schluessel");
                let ki = hilfe(&wurzel, Err("zeit"));
                assert_eq!(ki.schluessel(Some("chat")), None);
                fs::create_dir_all(wurzel.join(".config/pruef/projekte/chat")).expect("Ordner");
                fs::write(wurzel.join(".config/pruef/anthropic-key"), " allgemein\n").expect("Schlüssel");
                assert_eq!(ki.schluessel(Some("chat")).as_deref(), Some("allgemein"));
                assert_eq!(ki.schluessel(None).as_deref(), Some("allgemein"));
                fs::write(wurzel.join(".config/pruef/projekte/chat/anthropic-key"), "eigen\n").expect("Schlüssel");
                assert_eq!(ki.schluessel(Some("chat")).as_deref(), Some("eigen"));
                assert_eq!(ki.schluessel(Some("anderes")).as_deref(), Some("allgemein"));
                assert_eq!(ki.schluessel(None).as_deref(), Some("allgemein"));
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn kihilfe_hindernis_ohne_regelwerk_sperre_und_kasse() {
                let wurzel = crate::fundament::tests::ordner("ki-hilfe-hindernis");
                let liste = crate::Projektliste {
                    datei: PathBuf::new(),
                    defekt: false,
                    daten: crate::JsonLeser::lesen(b"{\"projekte\": {\"chat\": {\"titel\": \"Chat\", \"budget\": 50}}, \"chat_budget\": 10.0}").expect("Liste"),
                };
                let projekt = crate::Projekt::aus(&liste, "chat", &wurzel.join("projekte"), &wurzel.join("regeln"), PathBuf::from("/x"));
                let ki = hilfe(&wurzel, Err("zeit"));
                let kasse = KiKasse::oeffnen(&wurzel.join("ki-kasse.json"), &[], "chat", JETZT_HILFE as i64);
                let ruhig = crate::JsonWert::Text("keine Abfrage".into());
                assert_eq!(
                    ki.hindernis(&projekt, &kasse, &liste, &ruhig).as_deref(),
                    Some("Für Chat gibt es kein Regelwerk (CLAUDE.md auf dem Tower). Ohne Regeln arbeitet die KI nicht. Lege es in der Karte Regeln an, danach geht es von selbst weiter.")
                );
                fs::create_dir_all(wurzel.join("regeln")).expect("Regeln");
                fs::write(wurzel.join("regeln/chat.md"), "# Regeln\n\n- Immer testen.\n").expect("Regelwerk");
                assert_eq!(ki.hindernis(&projekt, &kasse, &liste, &ruhig), None);
                ki.anthropic_sperren("usage limit");
                assert!(ki.hindernis(&projekt, &kasse, &liste, &ruhig).is_some_and(|grund| grund.starts_with("Das Limit in der Claude Console ist erreicht.")));
                fs::remove_file(wurzel.join("anthropic-sperre.json")).expect("Sperre");
                let teuer = crate::JsonLeser::lesen(b"{\"monat\": \"2026-12\", \"tower\": {\"kosten\": 500.0}}").expect("Console");
                let erwartet = kasse.sperre(&liste, &teuer, true);
                assert!(erwartet.is_some());
                assert_eq!(ki.hindernis(&projekt, &kasse, &liste, &teuer), erwartet, "danach die Grenzen der KiKasse wie kasse.sperre()");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn anweisungen_schreiben_wie_python() {
                let wurzel = crate::fundament::tests::ordner("ki-anweisungen");
                let datei = wurzel.join("anweisungen.json");
                let anweisungen = Anweisungen::oeffnen(&datei);
                assert!(anweisungen.alle().is_empty() && anweisungen.als_text().is_empty());
                let eintrag = anweisungen.hinzufuegen("  Immer auf Deutsch antworten. \u{1c}", JETZT).expect("hinzufügen");
                assert_eq!(crate::JsonSchreiber::ZEILE.text(&eintrag), "{\"id\": \"d4db2b7e38\", \"text\": \"Immer auf Deutsch antworten.\", \"zeit\": 1796807730.25}");
                assert_eq!(fs::read_to_string(&datei).expect("Datei"), "[\n {\n  \"id\": \"d4db2b7e38\",\n  \"text\": \"Immer auf Deutsch antworten.\",\n  \"zeit\": 1796807730.25\n }\n]");
                assert_eq!(anweisungen.als_text(), "Feste Anweisungen des Nutzers, immer einhalten:\n- Immer auf Deutsch antworten.");
                assert_eq!(anweisungen.hinzufuegen(" a ", JETZT), Err("Die Anweisung ist 3 bis 500 Zeichen lang".into()));
                assert!(anweisungen.hinzufuegen("abc", JETZT).is_ok(), "3 Zeichen erlaubt");
                assert!(anweisungen.hinzufuegen(&"ü".repeat(500), JETZT + 1.0).is_ok(), "500 Zeichen erlaubt");
                assert!(anweisungen.hinzufuegen(&"ü".repeat(501), JETZT).is_err(), "501 Zeichen zu lang");
                for stelle in 3..30 {
                    anweisungen.hinzufuegen(&format!("Regel {stelle}"), JETZT + f64::from(stelle)).expect("bis 30");
                }
                assert_eq!(anweisungen.alle().len(), 30);
                assert_eq!(anweisungen.hinzufuegen("Regel 31", JETZT), Err("Es gibt höchstens 30 Anweisungen".into()));
                assert_eq!(anweisungen.pruefen("x"), ["Die Anweisung ist 3 bis 500 Zeichen lang", "Es gibt höchstens 30 Anweisungen"]);
                assert_eq!(anweisungen.entfernen("gibt-es-nicht").expect("entfernen"), None);
                let entfernt = anweisungen.entfernen("d4db2b7e38").expect("entfernen").expect("Eintrag");
                assert_eq!(entfernt, eintrag);
                assert_eq!(anweisungen.alle().len(), 29);
                assert!(!anweisungen.als_text().contains("Deutsch"));
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn warteschlange_schreibt_wie_python_mit_sperre_und_grenze() {
                let wurzel = crate::fundament::tests::ordner("ki-warteschlange");
                let datei = wurzel.join("warteschlange.json");
                let schlange = Warteschlange::oeffnen(&datei);
                let auftrag = |text: &str| crate::JsonLeser::lesen(format!("{{\"projekt\": \"werft\", \"text\": \"{text}\", \"sofort\": false, \"zeit\": 1796807730.5}}").as_bytes()).expect("Auftrag");
                assert_eq!(schlange.anhaengen("werft", auftrag("Grüße – Auftrag")).expect("anhängen"), 1);
                assert_eq!(schlange.aendern("x", |liste| liste.len()).expect("ändern"), 0);
                let python = "{\n \"werft\": [\n  {\n   \"projekt\": \"werft\",\n   \"text\": \"Grüße – Auftrag\",\n   \"sofort\": false,\n   \"zeit\": 1796807730.5\n  }\n ],\n \"x\": []\n}";
                assert_eq!(fs::read_to_string(&datei).expect("Datei"), python);
                let mut namen: Vec<String> = fs::read_dir(&wurzel).expect("Ordner").map(|eintrag| eintrag.expect("Eintrag").file_name().to_string_lossy().into_owned()).collect();
                namen.sort();
                assert_eq!(namen, ["warteschlange.json", "warteschlange.lock"], "Sperrdatei wie Python, keine Zwischendatei");
                for platz in 2..=Warteschlange::GRENZE {
                    assert_eq!(schlange.anhaengen("werft", auftrag(&format!("Auftrag {platz}"))).expect("anhängen"), platz);
                }
                assert_eq!(schlange.anhaengen("werft", auftrag("zu viel")).expect("anhängen"), 0, "voll bei 20 wie Lauf.WARTESCHLANGE");
                assert_eq!(schlange.projekt("werft").len(), 20);
                let erster = schlange.nehmen("werft").expect("nehmen").expect("Auftrag");
                assert_eq!(erster, auftrag("Grüße – Auftrag"), "vorn heraus wie liste.pop(0)");
                assert_eq!(schlange.projekt("werft").len(), 19);
                assert_eq!(schlange.nehmen("leer").expect("nehmen"), None);
                assert_eq!(schlange.projekt("leer"), Vec::new());
                assert_eq!(schlange.lesen().iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(), ["werft", "x", "leer"]);
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            fn console_antworten() -> Vec<Result<crate::Antwort, crate::Netzfehler>> {
                let crate::JsonWert::Liste(seiten) = crate::JsonLeser::lesen(ANTWORTEN).expect("Antworten") else { panic!("Liste") };
                seiten.iter().map(|seite| Netzattrappe::antwort(200, crate::JsonSchreiber::ZEILE.text(seite).as_bytes())).collect()
            }

            fn console_in(wurzel: &Path) -> Result<i32, String> {
                let wurzel = wurzel.to_path_buf();
                ConsoleBefehl::abfragen(&wurzel.clone(), move |schluessel| Console::mit(schluessel, wurzel, Netzattrappe::mit(console_antworten()), || JETZT))
            }

            #[test]
            fn werft_console_schreibt_console_json_wie_python() {
                assert!(Werft.broken().is_empty());
                assert!(Werft::suchen("console").is_some());
                assert_eq!(Werft::ausfuehren(&["console".into(), "x".into()], &mut Vec::new()).expect("Befehl"), Err(ConsoleBefehl::USAGE.to_string()));
                let wurzel = crate::fundament::tests::ordner("ki-console");
                let (code, protokoll) = mitschreiben(|| console_in(&wurzel));
                assert_eq!(code, Ok(0), "ohne Admin-Schlüssel übersprungen wie Python");
                assert!(!wurzel.join("srv/auftrag/console.json").exists());
                assert!(protokoll.contains("kein Admin-Schlüssel im Tresor"), "{protokoll}");
                let tresor = wurzel.join("srv/freigabe/.config/freigabe");
                fs::create_dir_all(&tresor).expect("Tresor");
                fs::create_dir_all(wurzel.join("srv/auftrag")).expect("Auftrag");
                fs::write(wurzel.join("srv/auftrag/tresor.json"), r#"{"_:anthropic-key": {"hinweis": "sk-ant-api03-Werft012345|0123456789abcdefXYZ"}}"#).expect("Stand");
                fs::write(tresor.join("admin-key"), "  sk-ant-admin01-Console0123456789abcdef\n").expect("Schlüssel");
                let (code, protokoll) = mitschreiben(|| console_in(&wurzel));
                assert_eq!(code, Ok(0));
                assert_eq!(String::from_utf8_lossy(&fs::read(wurzel.join("srv/auftrag/console.json")).expect("console.json")), String::from_utf8_lossy(CONSOLE));
                assert!(!protokoll.contains("Console0123456789abcdef"), "kein Schlüssel im Protokoll: {protokoll}");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            type Hilfe = KiHilfe<Claude, crate::Prozesse>;

            fn python_text(klasse: &str, name: &str) -> String {
                let gesamt = include_str!("../strecke/strecke.py");
                let anfang = gesamt.find(&format!("\nclass {klasse}(")).unwrap_or_else(|| panic!("{klasse} fehlt in strecke.py"));
                let quelle = &gesamt[anfang..anfang + 1 + gesamt[anfang + 1..].find("\nclass ").unwrap_or(gesamt.len() - anfang - 1)];
                let kopf = format!("\n    {name} = ");
                let start = quelle.find(&kopf).unwrap_or_else(|| panic!("{name} fehlt in {klasse}")) + kopf.len();
                let mut zeichen = quelle[start..].chars().peekable();
                let mut text = String::new();
                if zeichen.peek() == Some(&'(') {
                    zeichen.next();
                }
                loop {
                    while zeichen.peek().is_some_and(|zeichen| zeichen.is_whitespace()) {
                        zeichen.next();
                    }
                    if zeichen.peek() != Some(&'"') {
                        break;
                    }
                    zeichen.next();
                    while let Some(eins) = zeichen.next() {
                        match eins {
                            '"' => break,
                            '\\' => match zeichen.next() {
                                Some('n') => text.push('\n'),
                                Some(anders) => text.push(anders),
                                None => break,
                            },
                            anders => text.push(anders),
                        }
                    }
                }
                text
            }

            #[test]
            fn prompts_sind_zeichen_fuer_zeichen_wie_python() {
                for (name, rust) in [
                    ("SICHTEN", Hilfe::SICHTEN),
                    ("REPARIEREN", Hilfe::REPARIEREN),
                    ("VORHER", Hilfe::VORHER),
                    ("NACHARBEIT", Hilfe::NACHARBEIT),
                    ("PLANEN", Hilfe::PLANEN),
                    ("BAUEN", Hilfe::BAUEN),
                    ("NOCHMAL", Hilfe::NOCHMAL),
                    ("NEU_ANFANGEN", Hilfe::NEU_ANFANGEN),
                    ("WEITERMACHEN", Hilfe::WEITERMACHEN),
                    ("REGELN", Hilfe::REGELN),
                    ("EINTRAG", crate::Chronist::EINTRAG),
                    (
                        "ANFANG",
                        "Schreibe den CHANGELOG.md eines Softwareprojekts aus seiner Git-Geschichte. Commits, neueste zuerst, je Zeile Datum und Betreff:\n{log}\n\nJede Version erkennst du an \"Name x.y.z:\" im Betreff. Schreibe je Version einen Abschnitt \"## x.y.z (JJJJ-MM-TT)\" mit 1 bis 4 Zeilen, die mit \"- \" beginnen, neueste Version oben. Commits ohne Version gehören zur nächsthöheren Version darüber; gibt es keine, kommen sie unter \"## Unveröffentlicht\" ganz oben. Erste Zeile genau \"# Changelog\". Kurze, klare Sätze auf Deutsch für Nutzer des Projekts. Antworte nur mit dem Markdown.",
                    ),
                    ("WERKZEUGE", Hilfe::WERKZEUGE),
                    ("BAURUNDEN", Hilfe::BAURUNDEN),
                    ("LESEN", Hilfe::LESEN),
                    ("OHNE_WERKZEUGE", crate::Chronist::OHNE_WERKZEUGE),
                ] {
                    let klasse = if ["EINTRAG", "ANFANG"].contains(&name) {
                        "Chronist"
                    } else if name == "OHNE_WERKZEUGE" {
                        "RegelHelfer"
                    } else {
                        "KiHilfe"
                    };
                    let python = python_text(klasse, name);
                    assert!(python.len() > 2, "{name} gelesen");
                    assert_eq!(rust, python, "{name} weicht von strecke/strecke.py ab");
                }
                let python = include_str!("../strecke/strecke.py");
                for stelle in [
                    "    TEILE = 8\n",
                    "    GROESSE = 60000\n",
                    "    PRUEFZEIT = 90 * 60\n",
                    "Modelltafel.fuer(\"sichten\"), \"2\", auftrag, Ort.STRECKE",
                    "self.fragen(modell, \"40\", self.auftrag(bericht, \"\", projekt.kennung), kopie",
                    "self.fragen(stark, \"40\"",
                    "Modelltafel.fuer(\"planen\"), \"30\"",
                    "Modelltafel.fuer(\"regeln\"), \"30\"",
                    "Modelltafel.fuer(\"nacharbeit\"), \"40\"",
                    "Modelltafel.fuer(\"chronik\"), \"1\", auftrag, Ort.HEIM",
                    "[:self.TEILE]",
                    "grund=grund[-3000:]",
                    "antwort[-1500:]",
                    "[-4000:]",
                    "[-8000:]",
                    "antwort[-3000:]",
                    "r\"^TITEL:\\s*(.+)$\"",
                    "r\"→ (/srv/pruef/\\S+\\.log)\"",
                    ".splitlines()[-30:]",
                    "shutil.ignore_patterns(\"target\", \"node_modules\")",
                ] {
                    assert!(python.contains(stelle), "Python hat sich geändert: {stelle}");
                }
                assert_eq!((Hilfe::TEILE, Hilfe::GROESSE, Hilfe::PRUEFZEIT), (8, 60_000, Duration::from_secs(5400)));
                assert_eq!((Hilfe::RUNDEN_SICHTEN, Hilfe::RUNDEN_REPARATUR, Hilfe::RUNDEN_PLANEN, Hilfe::RUNDEN_REGELN, Hilfe::RUNDEN_CHRONIK), ("2", "40", "30", "30", "1"));
            }

            #[test]
            fn vorlage_fuellt_wie_pythons_format() {
                assert_eq!(crate::Vorlage::fuellen("{{\"a\": {a}}} {b}", &[("a", "1"), ("b", "{x}")]), "{\"a\": 1} {x}");
                assert_eq!(
                    crate::Vorlage::fuellen(Hilfe::NOCHMAL, &[("versuche", "3"), ("grund", "rot"), ("weiter", "los")]),
                    "\n\nDieser Teil wurde schon 3-mal versucht und ist nicht grün geworden. Letzter Stand und Grund:\n\nrot\n\nlos"
                );
                let sichten = crate::Vorlage::fuellen(Hilfe::SICHTEN, &[("bericht", "B")]);
                assert!(sichten.contains("Zeile JSON: {\"art\": \"code\" oder \"umgebung\"") && sichten.ends_with("ist nie schwer.\n\nBericht:\nB"), "{sichten}");
                assert_eq!(crate::Vorlage::ende("äöü", 2), "öü");
                assert_eq!(crate::Vorlage::anfang("äöü", 2), "äö");
            }

            type Werkstattaufruf = Vec<String>;

            #[derive(Clone)]
            struct Kiwerkstatt {
                aufrufe: std::rc::Rc<RefCell<Vec<Werkstattaufruf>>>,
                unterschied: String,
                pruefung: Result<(i32, String), &'static str>,
            }

            impl Part for Kiwerkstatt {
                type Level = Tier<1>;
                const NAME: &'static str = "Kiwerkstatt";
            }

            impl Foundation for Kiwerkstatt {}

            impl Prozess for Kiwerkstatt {
                fn starten(&self, befehl: &Befehl) -> Result<Ausgabe, Fehlschlag> {
                    let mut teile: Vec<String> = befehl.argumente.iter().map(|teil| teil.to_string_lossy().into_owned()).collect();
                    let ausgabe = |code: i32, aus: String| Ok(Ausgabe { code, aus, fehler: String::new() });
                    if teile.first().is_some_and(|programm| programm == "git") {
                        self.aufrufe.borrow_mut().push(teile.clone());
                        return ausgabe(0, if teile.iter().any(|teil| teil == "diff") { self.unterschied.clone() } else { String::new() });
                    }
                    let ordner = befehl.ordner.clone().unwrap_or_default();
                    teile.push(format!("status={}", ordner.join("target/strecke/status.json").is_file()));
                    teile.push(format!("ausgelassen={}", !ordner.join("node_modules").exists() && !ordner.join("target/alt.o").exists()));
                    teile.push(format!("zeit={}", befehl.zeit.as_secs()));
                    self.aufrufe.borrow_mut().push(teile);
                    match &self.pruefung {
                        Ok((code, aus)) => Ok(Ausgabe { code: *code, aus: aus.clone(), fehler: "\nWarnung\n".into() }),
                        Err("zeit") => Err(Fehlschlag::Zeit { kopf: befehl.kopf(), wo: befehl.wo(), sekunden: befehl.zeit.as_secs() }),
                        Err(grund) => Err(Fehlschlag::Start { kopf: befehl.kopf(), grund: (*grund).to_owned() }),
                    }
                }
            }

            struct Aufbau {
                wurzel: PathBuf,
                hilfe: KiHilfe<Kiattrappe, Kiwerkstatt>,
                projekt: crate::Projekt,
                lage: crate::Kassenlage,
                aufrufe: std::rc::Rc<RefCell<Vec<Werkstattaufruf>>>,
            }

            fn aufbau(name: &str, antworten: &[(&str, f64)], unterschied: &str, pruefung: Result<(i32, String), &'static str>) -> Aufbau {
                let wurzel = crate::fundament::tests::ordner(name);
                let ordner = wurzel.join("projekte/chat");
                for (datei, inhalt) in
                    [("src/main.rs", "fn main() {}\n"), ("target/alt.o", "alt"), ("target/strecke/status.json", "{}"), ("node_modules/x.js", "x"), ("Cargo.toml", "[package]\nname = \"chat\"\n")]
                {
                    fs::create_dir_all(ordner.join(datei).parent().expect("Ordner")).expect("Ordner");
                    fs::write(ordner.join(datei), inhalt).expect("Datei");
                }
                std::os::unix::fs::symlink("src/main.rs", ordner.join("verweis")).expect("Verweis");
                fs::create_dir_all(wurzel.join("regeln")).expect("Regeln");
                fs::write(wurzel.join("regeln/chat.md"), "# Regeln\n\n- Immer testen.\n").expect("Regelwerk");
                fs::create_dir_all(wurzel.join(".config/pruef")).expect("Schlüsselordner");
                fs::write(wurzel.join(".config/pruef/anthropic-key"), format!("{SCHLUESSEL}\n")).expect("Schlüssel");
                let liste = crate::Projektliste {
                    datei: PathBuf::new(),
                    defekt: false,
                    daten: crate::JsonLeser::lesen(b"{\"projekte\": {\"chat\": {\"titel\": \"Chat\", \"budget\": 1000, \"befehl\": [\"pruefe\", \"alles\"]}}, \"chat_budget\": 1000.0}")
                        .expect("Liste"),
                };
                let projekt = crate::Projekt::aus(&liste, "chat", &wurzel.join("projekte"), &wurzel.join("regeln"), PathBuf::from("/x"));
                let aufrufe = std::rc::Rc::new(RefCell::new(Vec::new()));
                let werkstatt = Kiwerkstatt { aufrufe: std::rc::Rc::clone(&aufrufe), unterschied: unterschied.into(), pruefung };
                let hilfe = KiHilfe::mit(Kiattrappe::mit(antworten), wurzel.join(".config/pruef/anthropic-key"), wurzel.join("anthropic-sperre.json"), || JETZT_HILFE)
                    .mit_werkstatt(werkstatt, crate::Kiorte::unter(&wurzel));
                let lage = crate::Kassenlage { kasse: KiKasse::oeffnen(&wurzel.join("ki-kasse.json"), &[], "chat", JETZT_HILFE as i64), liste, console: crate::JsonWert::Text("keine Abfrage".into()) };
                Aufbau { wurzel, hilfe, projekt, lage, aufrufe }
            }

            fn umfeld(wurzel: &Path) -> String {
                Anweisungen::oeffnen(&wurzel.join("anweisungen.json")).hinzufuegen("Immer testen.", JETZT).expect("Anweisung");
                fs::create_dir_all(wurzel.join("strecke/moment")).expect("Moment");
                fs::create_dir_all(wurzel.join("strecke/roadmap")).expect("Roadmap");
                fs::write(
                    wurzel.join("strecke/moment/chat.json"),
                    "{\"bild\": {\"kurz\": \"Ein Chat.\", \"teile\": [{\"name\": \"Kern\", \"was\": \"Logik\"}], \"stand\": \"läuft\", \"offen\": []}, \"fakten\": {\"git\": {\"sha\": \"abc123\"}}}",
                )
                .expect("Moment");
                fs::write(wurzel.join("strecke/roadmap/chat.json"), "{\"plan\": {\"einschaetzung\": \"Gut.\", \"gabelungen\": [{\"titel\": \"A\"}, {\"titel\": \"B\"}], \"naechste\": [\"Testen\"]}}")
                    .expect("Roadmap");
                concat!(
                    "\n\nFeste Anweisungen des Nutzers, immer einhalten:\n- Immer testen.",
                    "\n\nÜberblick über das Projekt (Momentaufnahme, Code-Stand abc123): Ein Chat.\nBausteine:\n- Kern: Logik\nStand: läuft\nOffen:\n- nichts\n",
                    "Nutze diesen Überblick, statt das ganze Projekt zu erkunden. Lies nur, was du für die Aufgabe brauchst.",
                    "\n\nRoadmap: Gut.\nMögliche Richtungen: A; B\nNächste Schritte:\n- Testen"
                )
                .into()
            }

            fn notizen(datei: &Path) -> Vec<(String, String, String)> {
                zeilen(datei).iter().map(|eintrag| (feld(eintrag, "modell"), feld(eintrag, "art"), feld(eintrag, "text"))).collect()
            }

            #[test]
            fn bauen_gruen_prueft_nach_schreibt_patch_chronik_und_bericht() {
                let mut a = aufbau(
                    "ki-bauen-gruen",
                    &[("Gebaut.\nTITEL:  Neuer Teil \nERGEBNIS: GRÜN", 1.5), ("Punkte:\n- Neu ist X.\n- Repariert ist Y.", 0.01)],
                    "diff --git a/src/main.rs b/src/main.rs\n+neu\n",
                    Ok((0, "alles grün\n".into())),
                );
                let mitgeben = umfeld(&a.wurzel);
                assert_eq!(a.hilfe.mitgeben("chat"), mitgeben, "Anweisungen, Überblick und Roadmap wie Python");
                let teil = crate::Bauteil { auftrag: "Gesamt".into(), teil: "Teil eins".into(), versuche: 0, grund: String::new(), vorher: String::new(), modell: "opus" };
                let (ergebnis, protokoll) = mitschreiben(|| a.hilfe.bauen(&a.projekt, &teil, &mut a.lage));
                let stempel = crate::Uhr::stempel(JETZT_HILFE as i64);
                let name = format!("chat-{stempel}");
                let nachpruefung = "alles grün\n\nWarnung";
                assert_eq!(
                    ergebnis,
                    Ok(crate::Kiergebnis::Fertig {
                        abschluss: crate::Abschluss { name: name.clone(), gruen: true, nachpruefung: nachpruefung.into(), patch: true, titel: "Neuer Teil".into() },
                        grund: nachpruefung.into()
                    })
                );
                let fragen = a.hilfe.ki.fragen();
                let erwartet = Hilfe::BAUEN.replace("{auftrag}", "Gesamt").replace("{teil}", "Teil eins").replace("{anweisungen}", &mitgeben).replace("{vorher}", "");
                assert_eq!(fragen[0], ("opus".into(), "100".into(), erwartet, SCHLUESSEL.into()));
                assert_eq!((fragen[1].0.as_str(), fragen[1].1.as_str()), ("haiku", "1"), "Chronik mit Haiku in einer Runde");
                assert_eq!(
                    fragen[1].2,
                    crate::Chronist::EINTRAG.replace("{titel}", "Neuer Teil").replace("{dateien}", "src/main.rs").replace("{bericht}", "Gebaut.\nTITEL:  Neuer Teil \nERGEBNIS: GRÜN")
                );
                let kopie = a.wurzel.join("ki").join(&name);
                let aufrufe = a.aufrufe.borrow().clone();
                let k = kopie.to_string_lossy().into_owned();
                assert_eq!(
                    aufrufe,
                    vec![
                        vec!["pruefe".to_owned(), "alles".into(), "status=true".into(), "ausgelassen=true".into(), "zeit=5400".into()],
                        vec!["git".into(), "-C".into(), k.clone(), "add".into(), "-A".into()],
                        vec!["git".into(), "-C".into(), k, "diff".into(), "--cached".into(), "--binary".into(), "HEAD".into()],
                    ]
                );
                assert!(!kopie.exists(), "Arbeitskopie danach entfernt");
                let ziel = a.wurzel.join("berichte").join(&name);
                assert_eq!(fs::read_to_string(ziel.join("reparatur.patch")).expect("Patch"), "diff --git a/src/main.rs b/src/main.rs\n+neu\n");
                assert_eq!(fs::read_to_string(ziel.join("chronik.md")).expect("Chronik"), "- Neu ist X.\n- Repariert ist Y.\n");
                assert_eq!(
                    fs::read_to_string(ziel.join("bericht.md")).expect("Bericht"),
                    format!(
                        "# Chat {stempel}\n\n## Prüfung\n\nTeil des Auftrags:\n\nTeil eins\n\n## KI\n\n### Opus baut (1.50 $)\n\nGebaut.\nTITEL:  Neuer Teil \nERGEBNIS: GRÜN\n\n### Tower prüft nach (Miri und Fuzz inklusive): grün (Code 0)\n\n{nachpruefung}\n"
                    )
                );
                let tower: Vec<(String, String, String)> = notizen(&ziel.join("verlauf.jsonl"));
                assert_eq!(tower, vec![("tower".into(), "tut".into(), "prüft selbst nach: Format, Clippy, Tests, Miri, Fuzz".into()), ("tower".into(), "ende".into(), "Nachprüfung grün".into())]);
                assert!((a.lage.kasse.monat_kosten(Some("chat")) - 1.51).abs() < 1e-9, "Bauen und Chronik gebucht");
                assert!((a.lage.kasse.heute_reparaturen() - 1.0).abs() < 1e-9, "nur Bauen zählt als Reparatur");
                assert!(protokoll.contains("KiHilfe bauen") && protokoll.contains("projekt=chat") && protokoll.contains("dauer=") && protokoll.contains("kosten=1.5000 $"), "{protokoll}");
                assert!(!protokoll.contains(SCHLUESSEL), "kein Schlüssel im Protokoll");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn bauen_macht_beim_vorigen_versuch_weiter_und_meldet_rot() {
                let mut a = aufbau("ki-bauen-weiter", &[("Leider nicht fertig.\nERGEBNIS: ROT", 0.5)], "", Ok((0, String::new())));
                fs::create_dir_all(a.wurzel.join("berichte/chat-alt")).expect("Bericht");
                fs::write(a.wurzel.join("berichte/chat-alt/reparatur.patch"), "diff\n").expect("Patch");
                let teil = crate::Bauteil {
                    auftrag: "Gesamt".into(),
                    teil: "\n  Erste Zeile des Teils\nzweite".into(),
                    versuche: 2,
                    grund: format!("{}Ende", "x".repeat(4000)),
                    vorher: "chat-alt".into(),
                    modell: "opus",
                };
                let ergebnis = a.hilfe.bauen(&a.projekt, &teil, &mut a.lage).expect("Ergebnis");
                let crate::Kiergebnis::Fertig { abschluss, grund } = ergebnis else { panic!("fertig erwartet") };
                assert!(!abschluss.gruen && !abschluss.patch && abschluss.nachpruefung.is_empty());
                assert_eq!(abschluss.titel, "Erste Zeile des Teils", "ohne TITEL die erste Zeile des Teils");
                assert_eq!(grund, "Leider nicht fertig.\nERGEBNIS: ROT");
                let auftrag = &a.hilfe.ki.fragen()[0].2;
                let vorher = Hilfe::NOCHMAL.replace("{versuche}", "2").replace("{grund}", &format!("{}Ende", "x".repeat(2996))).replace("{weiter}", Hilfe::WEITERMACHEN);
                assert!(auftrag.ends_with(&vorher), "WEITERMACHEN nach eingespieltem Versuch, Grund auf 3000 Zeichen");
                let flicken = a.wurzel.join("berichte/chat-alt/reparatur.patch").to_string_lossy().into_owned();
                assert!(a.aufrufe.borrow()[0].ends_with(&["apply".into(), "--whitespace=nowarn".into(), flicken]));
                assert!(a.aufrufe.borrow().iter().all(|aufruf| aufruf[0] == "git"), "ohne GRÜN keine Nachprüfung");
                let ziel = a.wurzel.join("berichte").join(format!("chat-{}", crate::Uhr::stempel(JETZT_HILFE as i64)));
                assert_eq!(notizen(&ziel.join("verlauf.jsonl"))[0], ("tower".into(), "tut".into(), "spielt den vorigen Versuch chat-alt ein und macht dort weiter".into()));
                assert!(fs::read_to_string(ziel.join("bericht.md")).expect("Bericht").contains("### Keine Änderung für GitHub\n\nDie KI hat nichts an Dateien geändert"));
                assert!(!ziel.join("reparatur.patch").exists());
                let ohne = crate::Bauteil { vorher: "gibt-es-nicht".into(), ..teil };
                let mut b = aufbau("ki-bauen-neu", &[("x", 0.0)], "", Ok((0, String::new())));
                b.hilfe.bauen(&b.projekt, &ohne, &mut b.lage).expect("Ergebnis");
                assert!(b.hilfe.ki.fragen()[0].2.contains(Hilfe::NEU_ANFANGEN), "Gegenprobe: ohne Flicken neu anfangen");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
                fs::remove_dir_all(&b.wurzel).expect("aufräumen");
            }

            #[test]
            fn nachpruefen_meldet_zeit_und_startfehler_wie_python() {
                for (pruefung, erwartet) in [
                    (Err("zeit"), (-1, "Zeitlimit der Nachprüfung von 90 Minuten überschritten.".to_owned())),
                    (Err("kein Programm"), (-2, "Teststeuerung ließ sich nicht starten: kein Programm".to_owned())),
                    (Ok((3, format!("{}Schluss", "y".repeat(5000)))), (3, format!("{}Schluss\nWarnung", "y".repeat(3985)))),
                ] {
                    let a = aufbau("ki-nachpruefen", &[], "", pruefung);
                    assert_eq!(a.hilfe.nachpruefen(&a.projekt, &a.projekt.ordner), erwartet);
                    fs::remove_dir_all(&a.wurzel).expect("aufräumen");
                }
            }

            #[test]
            fn kopieren_laesst_target_und_node_modules_aus_und_holt_den_zweig() {
                let a = aufbau("ki-kopieren", &[], "", Ok((0, String::new())));
                let kopie = a.hilfe.kopieren(&a.projekt, "20261209-120000", Some("tower/0.2.0")).expect("Kopie");
                assert_eq!(kopie, a.wurzel.join("ki/chat-20261209-120000"));
                assert_eq!(fs::read_to_string(kopie.join("src/main.rs")).expect("Datei"), "fn main() {}\n");
                assert_eq!(fs::read_link(kopie.join("verweis")).expect("Verweis"), Path::new("src/main.rs"), "Verweise bleiben Verweise wie symlinks=True");
                assert!(!kopie.join("target").exists() && !kopie.join("node_modules").exists());
                let k = kopie.to_string_lossy().into_owned();
                let befehle: Vec<String> = a.aufrufe.borrow().iter().map(|aufruf| aufruf[3..].join(" ")).collect();
                assert_eq!(befehle, ["fetch --quiet origin tower/0.2.0", "reset --quiet --hard FETCH_HEAD", "clean -fdq"]);
                assert!(a.aufrufe.borrow().iter().all(|aufruf| aufruf[2] == k));
                assert!(a.hilfe.kopieren(&a.projekt, "20261209-120000", None).is_err(), "vorhandene Kopie wird nie überschrieben wie copytree");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn helfen_sichtet_repariert_und_gibt_an_opus_weiter() {
                let mut a = aufbau(
                    "ki-helfen",
                    &[("Urteil: {\"art\": \"code\", \"schwer\": false, \"grund\": \"Test rot.\"}", 0.002), ("Nicht geschafft.", 0.3), ("Jetzt ja.\nERGEBNIS: ROT", 0.7)],
                    "",
                    Ok((0, String::new())),
                );
                let log = a.wurzel.join("logs/tests.log");
                fs::create_dir_all(log.parent().expect("Ordner")).expect("Logs");
                fs::write(&log, (1..=40).map(|zeile| format!("Zeile {zeile}\n")).collect::<String>()).expect("Log");
                let bericht = format!("rot: tests → {} und nochmal → {}.", log.to_string_lossy(), log.to_string_lossy());
                let ergebnis = a.hilfe.helfen(&a.projekt, &bericht, &mut a.lage).expect("Ergebnis");
                assert!(matches!(&ergebnis, crate::Kiergebnis::Fertig { abschluss, .. } if !abschluss.gruen && abschluss.titel == "Test rot."), "{ergebnis:?}");
                let fragen = a.hilfe.ki.fragen();
                let modelle: Vec<(&str, &str)> = fragen.iter().map(|(modell, runden, _, _)| (modell.as_str(), runden.as_str())).collect();
                assert_eq!(modelle, [("haiku", "2"), ("sonnet", "40"), ("opus", "40")]);
                let zeilen: String = (11..=40).map(|zeile| format!("Zeile {zeile}")).collect::<Vec<_>>().join("\n");
                assert_eq!(
                    fragen[0].2,
                    format!("{}\n\nLetzte Zeilen der roten Protokolle:\n--- tests.log\n{zeilen}", Hilfe::SICHTEN.replace("{{", "{").replace("}}", "}").replace("{bericht}", &bericht))
                );
                let reparatur = Hilfe::REPARIEREN.replace("{bericht}", &bericht).replace("{anweisungen}", "");
                assert_eq!(fragen[1].2, reparatur.replace("{vorher}", ""));
                assert_eq!(fragen[2].2, reparatur.replace("{vorher}", &Hilfe::VORHER.replace("{antwort}", "Nicht geschafft.")));
                let ziel = a.wurzel.join("berichte").join(format!("chat-{}", crate::Uhr::stempel(JETZT_HILFE as i64)));
                let bericht_md = fs::read_to_string(ziel.join("bericht.md")).expect("Bericht");
                assert!(
                    bericht_md.contains("### Haiku sichtet (0.002 $)\n\ncode, normal: Test rot.\n\n### Sonnet repariert (0.30 $)\n\nNicht geschafft.\n\n### Opus übernimmt (0.70 $)\n\nJetzt ja."),
                    "{bericht_md}"
                );
                assert_eq!(notizen(&ziel.join("verlauf.jsonl"))[0], ("haiku".into(), "denkt".into(), "Sichtung: code, normal. Test rot.".into()));
                assert!((a.lage.kasse.heute_reparaturen() - 2.0).abs() < 1e-9 && (a.lage.kasse.monat_kosten(Some("chat")) - 1.002).abs() < 1e-9);
                let mut b = aufbau("ki-helfen-umgebung", &[("{\"art\": \"umgebung\", \"schwer\": true, \"grund\": \"Platte voll.\"}", 0.001)], "", Ok((0, String::new())));
                let umgebung = b.hilfe.helfen(&b.projekt, "rot", &mut b.lage).expect("Ergebnis");
                assert_eq!(umgebung, crate::Kiergebnis::Umgebung { name: format!("chat-{}", crate::Uhr::stempel(JETZT_HILFE as i64)), grund: "Platte voll.".into() });
                assert_eq!(b.hilfe.ki.fragen().len(), 1, "Umgebung: keine Reparatur");
                assert!(!b.wurzel.join("ki").exists(), "Umgebung: keine Arbeitskopie");
                let mut c = aufbau("ki-helfen-schwer", &[("kaputt", 0.0), ("ERGEBNIS: GRÜN", 0.1)], "", Ok((1, "rot".into())));
                let miri = c.wurzel.join("miri.log");
                fs::write(&miri, "error: Undefined Behavior: dangling pointer\n").expect("Log");
                c.hilfe.helfen(&c.projekt, &format!("Miri rot → {}", miri.to_string_lossy()), &mut c.lage).expect("Ergebnis");
                let schwer: Vec<String> = c.hilfe.ki.fragen().iter().map(|frage| frage.0.clone()).collect();
                assert_eq!(schwer, ["haiku", "opus"], "kaputte Sichtung ist Code; schwer geht sofort an Opus, kein zweiter Versuch");
                for aufbau in [a, b, c] {
                    fs::remove_dir_all(&aufbau.wurzel).expect("aufräumen");
                }
            }

            #[test]
            fn hindernisse_und_fehlender_schluessel_starten_keine_ki() {
                let mut a = aufbau("ki-hindernis", &[("x", 1.0)], "", Ok((0, String::new())));
                fs::remove_file(a.wurzel.join("regeln/chat.md")).expect("Regelwerk");
                let teil = crate::Bauteil { auftrag: "a".into(), teil: "b".into(), versuche: 0, grund: String::new(), vorher: String::new(), modell: "opus" };
                let ergebnis = a.hilfe.bauen(&a.projekt, &teil, &mut a.lage).expect("Ergebnis");
                assert!(matches!(&ergebnis, crate::Kiergebnis::Aufgeschoben { grund } if grund.starts_with("Für Chat gibt es kein Regelwerk")), "{ergebnis:?}");
                assert_eq!(a.hilfe.planen(&a.projekt, "x", &mut a.lage).expect("Plan"), ergebnis);
                fs::remove_file(a.wurzel.join(".config/pruef/anthropic-key")).expect("Schlüssel");
                assert_eq!(a.hilfe.helfen(&a.projekt, "rot", &mut a.lage), Ok(crate::Kiergebnis::OhneSchluessel));
                assert_eq!(a.hilfe.regeln(&a.projekt, "", &mut a.lage), Ok(crate::Kiergebnis::OhneSchluessel));
                assert!(a.hilfe.ki.fragen().is_empty(), "keine KI ohne Regelwerk oder Schlüssel");
                assert!(!a.wurzel.join("berichte").exists());
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn planen_liest_die_letzte_json_zeile_mit_grenzen() {
                let teile: Vec<String> = (1..=10).map(|zahl| format!("\"Teil {zahl}\"")).collect();
                let antwort =
                    format!("Plan:\n```\n{{\"teile\": [{}, \"  \", \"{}\"], \"weggelassen\": [\"npm – nicht erlaubt\", \"{}\"]}}\n```\n", teile.join(", "), "z".repeat(2000), "w".repeat(400));
                let mut a = aufbau("ki-planen", &[(&antwort, 0.4)], "", Ok((0, String::new())));
                let ergebnis = a.hilfe.planen(&a.projekt, "Mach es besser", &mut a.lage).expect("Plan");
                let crate::Kiergebnis::Plan { teile, weggelassen, antwort: rest } = ergebnis else { panic!("Plan erwartet") };
                assert_eq!(teile, (1..=8).map(|zahl| format!("Teil {zahl}")).collect::<Vec<_>>(), "höchstens 8 Teile");
                assert_eq!(weggelassen, ["npm – nicht erlaubt".to_owned(), "w".repeat(300)]);
                assert_eq!(rest, antwort, "kürzer als 3000 Zeichen: ganz");
                let (modell, runden, auftrag, _) = a.hilfe.ki.fragen()[0].clone();
                assert_eq!((modell.as_str(), runden.as_str()), ("opus", "30"));
                assert_eq!(auftrag, Hilfe::PLANEN.replace("{{", "{").replace("}}", "}").replace("{auftrag}", "Mach es besser").replace("{grenze}", "8"));
                assert!(a.wurzel.join("berichte").join(format!("chat-{}-plan/verlauf.jsonl", crate::Uhr::stempel(JETZT_HILFE as i64))).parent().is_some_and(Path::is_dir));
                assert_eq!(Hilfe::plan("kein JSON\n[1, 2]\n"), (Vec::new(), Vec::new()), "letzte JSON-Zeile ohne Tafel: leerer Plan");
                assert_eq!(Hilfe::plan("{\"teile\": [\"a\"]}\nERGEBNIS: GRÜN"), (vec!["a".to_owned()], Vec::new()), "von unten die erste lesbare Zeile");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn regeln_liefern_vorschlag_scheitern_und_warten_wie_python() {
                let neu = format!("# Regeln\n\n## Bauen\n\n- {}\n", "Immer cargo test ausführen. ".repeat(3));
                let antwort = format!("<aenderungen>\n- Bauen ergänzt\n* Testen\n•  Achtung: x\n\n</aenderungen>\n<claude>\n{neu}\n</claude>");
                let mut a = aufbau("ki-regeln", &[(&antwort, 0.126), ("<claude>zu kurz</claude>", 0.05)], "", Ok((0, String::new())));
                let ergebnis = a.hilfe.regeln(&a.projekt, "", &mut a.lage).expect("Regeln");
                assert_eq!(ergebnis, crate::Kiergebnis::Vorschlag { aenderungen: vec!["Bauen ergänzt".into(), "Testen".into(), "Achtung: x".into()], text: format!("{}\n", neu.trim()), kosten: 0.13 });
                let (modell, runden, auftrag, _) = a.hilfe.ki.fragen()[0].clone();
                assert_eq!((modell.as_str(), runden.as_str()), ("sonnet", "30"));
                let heute = crate::Uhr::tagtext(crate::Uhr::ortstag(JETZT_HILFE as i64));
                assert_eq!(auftrag, Hilfe::REGELN.replace("{alt}", "# Regeln\n\n- Immer testen.\n").replace("{hinweis}", "kein besonderer Hinweis").replace("{heute}", &heute));
                assert_eq!(a.hilfe.regeln(&a.projekt, "Neu", &mut a.lage).expect("Regeln"), crate::Kiergebnis::Gescheitert { grund: "Die KI hat keine neue Fassung geliefert.".into(), kosten: 0.05 });
                assert!(a.hilfe.ki.fragen()[1].2.contains("Hinweis des Nutzers: Neu\n"));
                fs::remove_file(a.wurzel.join("regeln/chat.md")).expect("Regelwerk");
                a.hilfe.regeln(&a.projekt, "", &mut a.lage).expect("Regeln");
                assert!(a.hilfe.ki.fragen()[2].2.contains("<alt>\n(es gibt noch keine CLAUDE.md)\n</alt>"), "die Regel-KI arbeitet auch ohne Regelwerk");
                a.lage.console = crate::JsonLeser::lesen(b"{\"monat\": \"2026-12\", \"tower\": {\"kosten\": 9000.0}}").expect("Console");
                assert!(matches!(a.hilfe.regeln(&a.projekt, "", &mut a.lage), Ok(crate::Kiergebnis::Wartet { .. })), "Kassengrenze: warten");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn nacharbeiten_holt_den_zweig_und_nennt_die_gruende() {
                let mut a = aufbau("ki-nacharbeit", &[("Verbessert.\nERGEBNIS: GRÜN", 2.0)], "diff --git a/x b/x\n", Ok((0, "grün".into())));
                fs::create_dir_all(a.wurzel.join("berichte/chat-alt")).expect("Bericht");
                fs::write(a.wurzel.join("berichte/chat-alt/bericht.md"), "Alter Bericht").expect("Bericht");
                let stand = crate::JsonLeser::lesen(
                    "{\"version\": \"0.3.0\", \"zweig\": \"tower/0.3.0\", \"bericht\": \"chat-alt\", \"titel\": \"Neu\", \"ablehnungen\": [{\"grund\": \"zu groß\"}, {\"grund\": \"\"}, {}]}"
                        .as_bytes(),
                )
                .expect("Stand");
                let kaputt = crate::JsonLeser::lesen(b"{\"version\": \"1\"}").expect("Stand");
                assert_eq!(a.hilfe.nacharbeiten(&a.projekt, &kaputt, &mut a.lage), Err("Stand der Nacharbeit ohne ablehnungen".into()));
                let ergebnis = a.hilfe.nacharbeiten(&a.projekt, &stand, &mut a.lage).expect("Nacharbeit");
                assert!(matches!(&ergebnis, crate::Kiergebnis::Fertig { abschluss, .. } if abschluss.gruen && abschluss.titel == "Neu"), "{ergebnis:?}");
                let gruende = "- zu groß\n- kein Grund genannt\n- kein Grund genannt";
                let (modell, runden, auftrag, _) = a.hilfe.ki.fragen()[0].clone();
                assert_eq!((modell.as_str(), runden.as_str()), ("opus", "40"));
                assert_eq!(auftrag, Hilfe::NACHARBEIT.replace("{version}", "0.3.0").replace("{gruende}", gruende).replace("{vorher}", "Alter Bericht").replace("{anweisungen}", ""));
                assert!(a.aufrufe.borrow()[0].ends_with(&["fetch".into(), "--quiet".into(), "origin".into(), "tower/0.3.0".into()]));
                let ziel = a.wurzel.join("berichte").join(format!("chat-{}", crate::Uhr::stempel(JETZT_HILFE as i64)));
                assert!(
                    fs::read_to_string(ziel.join("bericht.md"))
                        .expect("Bericht")
                        .contains(&format!("## Prüfung\n\nNacharbeit an Version 0.3.0\n\n## KI\n\n### Opus arbeitet nach Ablehnung weiter (2.00 $)\n\nGründe des Nutzers:\n{gruende}"))
                );
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            type Paare = &'static [(&'static str, &'static str)];

            type Musterfall = (&'static str, Option<&'static str>, &'static str, Paare, &'static str, Paare, &'static str);

            const MUSTER_FAELLE: &[Musterfall] = &[
                ("ANWEISUNG: Immer testen.", Some("Immer testen."), "", &[], "ANWEISUNG: Immer testen.", &[], "ANWEISUNG: Immer testen."),
                ("Hallo\nANWEISUNG: a\n\nrest", Some("a"), "Hallo\n\nrest", &[], "Hallo\nANWEISUNG: a\n\nrest", &[], "Hallo\nANWEISUNG: a\n\nrest"),
                ("\n\n  ANWEISUNG:   x  \nnext", Some("x"), "\nnext", &[], "\n\n  ANWEISUNG:   x  \nnext", &[], "\n\n  ANWEISUNG:   x  \nnext"),
                ("ANWEISUNG:", None, "ANWEISUNG:", &[], "ANWEISUNG:", &[], "ANWEISUNG:"),
                ("ANWEISUNG:   ", Some(" "), "", &[], "ANWEISUNG:   ", &[], "ANWEISUNG:   "),
                ("ANWEISUNG:\nfoo", Some("foo"), "", &[], "ANWEISUNG:\nfoo", &[], "ANWEISUNG:\nfoo"),
                ("ANWEISUNG: a\r\nb", Some("a"), "\nb", &[], "ANWEISUNG: a\r\nb", &[], "ANWEISUNG: a\r\nb"),
                ("ANWEISUNG: a\n\n\n b", Some("a"), "\n b", &[], "ANWEISUNG: a\n\n\n b", &[], "ANWEISUNG: a\n\n\n b"),
                (
                    "AKTION: pruefen chat\nAKTION: reparieren a-b\n  AKTION:   pruefen   chat  \nAKTION: Pruefen x\nAKTION: pruefen",
                    None,
                    "AKTION: pruefen chat\nAKTION: reparieren a-b\n  AKTION:   pruefen   chat  \nAKTION: Pruefen x\nAKTION: pruefen",
                    &[("pruefen", "chat"), ("reparieren", "a-b"), ("pruefen", "chat")],
                    "\n\n\nAKTION: Pruefen x\nAKTION: pruefen",
                    &[],
                    "AKTION: pruefen chat\nAKTION: reparieren a-b\n  AKTION:   pruefen   chat  \nAKTION: Pruefen x\nAKTION: pruefen",
                ),
                ("text AKTION: pruefen chat", None, "text AKTION: pruefen chat", &[], "text AKTION: pruefen chat", &[], "text AKTION: pruefen chat"),
                ("AKTION: pruefen\nchat", None, "AKTION: pruefen\nchat", &[("pruefen", "chat")], "", &[], "AKTION: pruefen\nchat"),
                (
                    "BAUSTEIN: Muss | Immer testen.\nBAUSTEIN: verboten|Nie raten\nBAUSTEIN: Foo | x\nBAUSTEIN: Muss |",
                    None,
                    "BAUSTEIN: Muss | Immer testen.\nBAUSTEIN: verboten|Nie raten\nBAUSTEIN: Foo | x\nBAUSTEIN: Muss |",
                    &[],
                    "BAUSTEIN: Muss | Immer testen.\nBAUSTEIN: verboten|Nie raten\nBAUSTEIN: Foo | x\nBAUSTEIN: Muss |",
                    &[("Muss", "Immer testen."), ("verboten", "Nie raten"), ("Foo", "x")],
                    "\n\n\nBAUSTEIN: Muss |",
                ),
                ("BAUSTEIN: a | b | c", None, "BAUSTEIN: a | b | c", &[], "BAUSTEIN: a | b | c", &[("a", "b | c")], ""),
                ("BAUSTEIN:\n Muss \n | x", None, "BAUSTEIN:\n Muss \n | x", &[], "BAUSTEIN:\n Muss \n | x", &[("Muss", "x")], ""),
                (
                    "BAUSTEIN: Muss | a\nBAUSTEIN: Muss | b\n\n\nBAUSTEIN:  | c",
                    None,
                    "BAUSTEIN: Muss | a\nBAUSTEIN: Muss | b\n\n\nBAUSTEIN:  | c",
                    &[],
                    "BAUSTEIN: Muss | a\nBAUSTEIN: Muss | b\n\n\nBAUSTEIN:  | c",
                    &[("Muss", "a"), ("Muss", "b"), (" ", "c")],
                    "\n",
                ),
                ("x\u{a0}ANWEISUNG: y", None, "x\u{a0}ANWEISUNG: y", &[], "x\u{a0}ANWEISUNG: y", &[], "x\u{a0}ANWEISUNG: y"),
                ("\u{2003}ANWEISUNG:\u{3000}z\u{2028}", Some("z"), "", &[], "\u{2003}ANWEISUNG:\u{3000}z\u{2028}", &[], "\u{2003}ANWEISUNG:\u{3000}z\u{2028}"),
                ("ANWEISUNG: ä\u{85}\nANWEISUNG: zwei", Some("ä"), "\n", &[], "ANWEISUNG: ä\u{85}\nANWEISUNG: zwei", &[], "ANWEISUNG: ä\u{85}\nANWEISUNG: zwei"),
                ("ANWEISUNG: eins\u{1c}\nANWEISUNG: zwei \u{1f}", Some("eins"), "\n", &[], "ANWEISUNG: eins\u{1c}\nANWEISUNG: zwei \u{1f}", &[], "ANWEISUNG: eins\u{1c}\nANWEISUNG: zwei \u{1f}"),
                ("", None, "", &[], "", &[], ""),
                ("\n", None, "\n", &[], "\n", &[], "\n"),
                ("ANWEISUNG: a AKTION: pruefen x", Some("a AKTION: pruefen x"), "", &[], "ANWEISUNG: a AKTION: pruefen x", &[], "ANWEISUNG: a AKTION: pruefen x"),
                (
                    "Text\nAKTION: reparieren chat\nANWEISUNG: Immer x.\nBAUSTEIN: Projekt | Ein Chat.\nSchluss",
                    Some("Immer x."),
                    "Text\nAKTION: reparieren chat\n\nBAUSTEIN: Projekt | Ein Chat.\nSchluss",
                    &[("reparieren", "chat")],
                    "Text\n\nANWEISUNG: Immer x.\nBAUSTEIN: Projekt | Ein Chat.\nSchluss",
                    &[("Projekt", "Ein Chat.")],
                    "Text\nAKTION: reparieren chat\nANWEISUNG: Immer x.\n\nSchluss",
                ),
            ];

            const GLEICH_FAELLE: &[(&str, &str)] = &[
                ("**Foo_ `Bar`  baz", "foo bar baz"),
                ("Immer Tests schreiben.", "immer tests schreiben."),
                ("  Kein\t`unsafe`\u{a0}außerhalb. ", "kein unsafe außerhalb."),
                ("ÄÖÜ ß İ", "äöü ß i̇"),
                ("", ""),
                ("_*`", ""),
                ("a\u{1c}b\u{2003}c", "a b c"),
                ("Nur\nZeile\r\nzwei", "nur zeile zwei"),
            ];

            const TAGEBUCH_VORHER: &str = "{\"zeit\": 1796800000.0, \"art\": \"lauf\", \"projekt\": \"chat\", \"text\": \"Lauf gestartet\"}\n{\"zeit\": 1796800100.0, \"art\": \"du\", \"projekt\": \"\", \"text\": \"alt\"}\n{\"zeit\": 1796800200.0, \"art\": \"antwort\", \"projekt\": \"\", \"text\": \"alte Antwort\"}\n{\"zeit\": 1796800300.0, \"art\": \"neu\", \"projekt\": \"\", \"text\": \"neues Gespräch\"}\n{\"zeit\": 1796800400.0, \"art\": \"du\", \"projekt\": \"\", \"text\": \"Hallo\"}\n{\"zeit\": 1796800500.0, \"art\": \"antwort\", \"projekt\": \"chat\", \"text\": \"Hallo zurück\"}\n{\"zeit\": 1796800600.0, \"art\": \"ki\", \"projekt\": \"chat\", \"text\": \"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\"}\n{\"zeit\": 1796800700.0, \"art\": \"freigabe\", \"projekt\": \"\", \"text\": \"frei ä\"}\n";

            const BERICHT_NEU: &str = "# Chat 20261208-101500\n\n## Prüfung\n\nrot\n\n## KI\n\nBericht Text\n";
            const BERICHT_ALT: &str = "# Chat 20261207-090000\n\n## KI\n\nAlt\n";

            const LETZTER_BERICHT: (&str, &str) = ("chat-20261208-101500", "## KI\n\nBericht Text\n");

            const G_FRAGE: &str = "  Wie läuft es?\nUnd \"jetzt\"?  ";
            const G_LAGE: &str = "Lage: chat ist grün.";
            const G_ANTWORT: &str =
                "Das läuft.\nANWEISUNG: Immer testen.\nAKTION: pruefen chat\nAKTION: pruefen chat\nAKTION: reparieren unbekannt\nAKTION: loeschen chat\nAKTION: reparieren chat\nSchluss.";

            const G_AUFTRAG: &str = "Du bist die KI der Prüfstrecke auf dem Tower des Nutzers und sprichst mit ihm über die Statusseite.\n\nSo arbeitet der Tower: Alle 2 Stunden holt er jedes Projekt frisch von GitHub und prüft es mit seiner eigenen Teststeuerung (Format, Clippy, Tests, Miri, Fuzzing). Bei neuem Rot sichtet Haiku, Sonnet repariert in einer Kopie unter /srv/pruef/ki, Opus übernimmt schwere oder unfertige Fälle. Ist eine Reparatur grün, legt ein festes Programm (der Briefträger) einen Pull Request mit neuer Version an. Sind die GitHub-Checks grün, veröffentlicht er vollautomatisch, nie eine KI. Grenzen setzt nur das Budget, das auf der Seite steht, es gibt keine Tagesgrenze für Reparaturen. Kosten werden erst gebucht, wenn ein KI-Schritt fertig ist, laufende Arbeit kostet also schon, steht aber noch nicht in der Kasse.\n\nRegeln für deine Antwort:\n- Antworte direkt auf die Frage. Sprich nicht über dich selbst und nicht darüber, was du darfst.\n- Nutze nur Fakten aus den Daten unten oder aus Dateien, die du liest. Weißt du etwas nicht sicher, sag das ehrlich und rate nicht.\n- \"Läuft gerade\" ist die Wahrheit über laufende Arbeit. Ist dort etwas, arbeitet der Tower gerade.\n- Für Details lies Dateien: Berichte unter /srv/pruef/berichte/<name>/bericht.md und reparatur.patch, Protokolle unter /srv/pruef/projekte/<projekt>/target/pruefung/logs/, laufende Arbeit unter /srv/pruef/ki/<kopie>. Lies nur, was du für die Antwort brauchst.\n- Deutsch, sehr einfache kurze Sätze, wie für ein Kind erklärt. Höchstens 8 Sätze, außer der Nutzer will ausdrücklich mehr. Uhrzeiten wie in den Daten (Berliner Zeit).\n- Wenn der Nutzer eine dauerhafte Regel für die KI wünscht, schreibe als eigene Zeile genau \"ANWEISUNG: <die Regel in einem klaren Satz>\". Sonst schreibe diese Zeile nie.\n- Du kannst zwei Aktionen vorschlagen. Sie laufen erst, wenn der Nutzer auf den Knopf darunter klickt. Schreibe dafür eine eigene Zeile genau \"AKTION: pruefen <projekt>\" (Prüfung sofort starten statt bis zur nächsten geraden Stunde zu warten) oder \"AKTION: reparieren <projekt>\" (die KI repariert beim nächsten Rot sofort, auch wenn sie den Fehler schon kennt; startet dafür auch die Prüfung). <projekt> ist die Kennung aus der Lage, zum Beispiel meinprojekt. Schlage eine Aktion nur vor, wenn sie dem Nutzer wirklich hilft oder er danach fragt, und sag in einem Satz, was sie kostet oder wie lange sie dauert. Veröffentlichen kannst du nie vorschlagen, das geht nur über die Freigabe-Kachel.\n\nFeste Anweisungen des Nutzers, immer einhalten:\n- Immer testen.\n\nJetzt ist es 09.12. 10:15.\n\nLäuft gerade:\n- Prüfung chat (seit 10:00)\n\nLage:\nLage: chat ist grün.\n\nLetzter KI-Bericht (chat-20261208-101500):\n## KI\n\nBericht Text\n\n\nTagebuch (alt nach neu):\n09.12. 08:06 lauf [chat]: Lauf gestartet\n09.12. 08:16 ki [chat]: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n09.12. 08:18 freigabe: frei ä\n\nBisheriges Gespräch:\n09.12. 08:13 du: Hallo\n09.12. 08:15 antwort [chat]: Hallo zurück\n\nNeue Nachricht des Nutzers:\nWie läuft es?\nUnd \"jetzt\"?";
            const G_ERGEBNIS: &str = "{\"antwort\": \"Das läuft.\\n\\n\\n\\n\\n\\nSchluss.\", \"vorschlag\": \"Immer testen.\", \"aktionen\": [{\"art\": \"pruefen\", \"projekt\": \"chat\", \"text\": \"Prüfung jetzt starten: Chat\"}, {\"art\": \"reparieren\", \"projekt\": \"chat\", \"text\": \"KI jetzt reparieren lassen: Chat\"}], \"kosten\": 0.1234}";
            const G_TAGEBUCH: &str = "{\"zeit\": 1796807730.5, \"art\": \"du\", \"projekt\": \"\", \"text\": \"Wie läuft es?\\nUnd \\\"jetzt\\\"?\"}\n{\"zeit\": 1796807730.5, \"art\": \"antwort\", \"projekt\": \"\", \"text\": \"Das läuft.\\n\\n\\n\\n\\n\\nSchluss.\"}\n";

            const G_RECHTE: (&str, &str, &str) = ("sonnet", "Read,Glob,Grep", "Bash,Edit,Write,MultiEdit,NotebookEdit,WebFetch,WebSearch,Task");

            const R_REGELN: &str = "# Regeln\n\n- Immer testen.\n";
            const R_ANTWORT: &str = "Gern.\nBAUSTEIN: muss | Immer die Tests laufen lassen.\nBAUSTEIN: Foo | falsch\nBAUSTEIN: Wächter | tests/ordnung.test.mjs prüft die Kette.\nBAUSTEIN: Verboten | xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\nBAUSTEIN: Befehle | Befehl 0\nBAUSTEIN: Befehle | Befehl 1\nBAUSTEIN: Befehle | Befehl 2\nBAUSTEIN: Befehle | Befehl 3\nBAUSTEIN: Befehle | Befehl 4\nBAUSTEIN: Befehle | Befehl 5\nBAUSTEIN: Befehle | Befehl 6\nBAUSTEIN: Befehle | Befehl 7\nBAUSTEIN: Befehle | Befehl 8\nOk.";

            const R_AUFTRAG: &str = "Du hilfst einem Menschen ohne Programmierkenntnisse, die CLAUDE.md seines Projekts Chat zu pflegen. Die CLAUDE.md ist das Regelwerk für jede KI, die an diesem Projekt arbeitet. Sie besteht aus genau diesen Kästen:\n- Projekt: Was das Projekt ist und wofür es da ist\n- Muss: Was jede KI immer tun muss\n- Verboten: Was nie passieren darf\n- Befehle: Wie man baut, testet und prüft\n- Wächter: Welcher Test welche Regel prüft\n\nJede Regel ist eine kurze, klare Anweisung in einem Satz, auf Deutsch, ohne Füllwörter. Muss-Regeln beginnen mit einem Verb oder mit \"Immer\", Verbote mit \"Nie\" oder \"Kein\".\n\nSo antwortest du:\n- Höchstens 4 sehr einfache, kurze Sätze, wie für ein Kind erklärt. Nichts über dich selbst.\n- Will der Mensch eine Regel hinzufügen oder ändern, schreibe für jede fertige Regel eine eigene Zeile genau so: BAUSTEIN: <Kasten> | <Regel>. <Kasten> ist einer der Kästen oben.\n- Widerspricht der Wunsch einer bestehenden Regel, sag das in einem Satz und nenne die Regel.\n- Fragt er nur etwas, erkläre es und schreibe keinen BAUSTEIN.\n\nAktuelle CLAUDE.md:\n# Regeln\n\n- Immer testen.\n\n\nBisheriges Gespräch:\nMensch: hallo\n\nNachricht des Menschen:\nFüge eine Regel hinzu.";
            const R_ERGEBNIS: &str = "{\"antwort\": \"Gern.\\n\\n\\n\\n\\n\\n\\n\\n\\n\\n\\n\\n\\n\\nOk.\", \"bausteine\": [{\"kasten\": \"Muss\", \"text\": \"Immer die Tests laufen lassen.\"}, {\"kasten\": \"Wächter\", \"text\": \"tests/ordnung.test.mjs prüft die Kette.\"}, {\"kasten\": \"Verboten\", \"text\": \"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\"}, {\"kasten\": \"Befehle\", \"text\": \"Befehl 0\"}, {\"kasten\": \"Befehle\", \"text\": \"Befehl 1\"}, {\"kasten\": \"Befehle\", \"text\": \"Befehl 2\"}, {\"kasten\": \"Befehle\", \"text\": \"Befehl 3\"}, {\"kasten\": \"Befehle\", \"text\": \"Befehl 4\"}], \"kosten\": 0.0005}";

            const R_RECHTE: (&str, &str, &str) = ("haiku", "", "Bash,Edit,Write,MultiEdit,NotebookEdit,WebFetch,WebSearch,Task,Read,Glob,Grep,TodoWrite");

            const E_REGELN: &str = "# Regeln\n\n- Immer **Tests** schreiben.\n- Kein `unsafe` außerhalb.\n";
            const E_TEXT: &str = "Baue einen Lüfter";

            const E_ANTWORTEN: &[(&str, f64)] = &[
                (
                    "Hier.\n<einschaetzung>{\"titel\": \"TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT\", \"vorhanden\": \"teilweise\", \"wo\": \"src\", \"nutzen\": \"gut\", \"aufwand\": \"riesig\", \"risiko\": \"klein\", \"empfehlung\": \"anpassen\", \"grund\": 5, \"besser\": null, \"konflikte\": [{\"regel\": \"Immer Tests schreiben.\", \"warum\": \"w\", \"neu\": \"\"}, {\"regel\": \"Nicht vorhanden\", \"warum\": \"x\"}, {\"warum\": \"keine regel\"}, 3, {\"regel\": \"kein unsafe\", \"warum\": null, \"neu\": [1]}]}</einschaetzung>",
                    0.123456,
                ),
                ("<einschaetzung>{kaputt</einschaetzung>", 0.5),
                ("Keine Antwort im Format.", 0.0),
                ("<einschaetzung> [1, 2] </einschaetzung>", 1.0005),
                ("<einschaetzung>\n {\"vorhanden\": \"ja\", \"aufwand\": \"groß\", \"empfehlung\": \"lassen\", \"konflikte\": {\"regel\": \"x\"}}\n</einschaetzung>", 2.0),
            ];

            const E_ERGEBNISSE: &[&str] = &[
                "{\"vorhanden\": \"teilweise\", \"aufwand\": \"klein\", \"empfehlung\": \"anpassen\", \"titel\": \"TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT\", \"wo\": \"src\", \"nutzen\": \"gut\", \"risiko\": \"klein\", \"grund\": \"5\", \"besser\": \"\", \"konflikte\": [{\"regel\": \"Immer Tests schreiben.\", \"warum\": \"w\", \"neu\": \"\"}, {\"regel\": \"kein unsafe\", \"warum\": \"None\", \"neu\": \"[1]\"}], \"status\": \"fertig\", \"kosten\": 0.123}",
                "{\"status\": \"gescheitert\", \"grund\": \"Die KI hat keine Einschätzung geliefert.\", \"kosten\": 0.5}",
                "{\"status\": \"gescheitert\", \"grund\": \"Die KI hat keine Einschätzung geliefert.\", \"kosten\": 0.0}",
                "{\"status\": \"gescheitert\", \"grund\": \"Die KI hat keine Einschätzung geliefert.\", \"kosten\": 1.0}",
                "{\"vorhanden\": \"ja\", \"aufwand\": \"groß\", \"empfehlung\": \"lassen\", \"titel\": \"\", \"wo\": \"\", \"nutzen\": \"\", \"risiko\": \"\", \"grund\": \"\", \"besser\": \"\", \"konflikte\": [], \"status\": \"fertig\", \"kosten\": 2.0}",
            ];

            const E_AUFTRAG: &str = "Der Nutzer möchte dieses Projekt weiterentwickeln. Sein Auftrag:\n\nBaue einen Lüfter\n\nSchätze den Auftrag ein, bevor teuer gebaut wird. Ändere nichts. Nutze den Überblick unten und öffne höchstens wenige Dateien, um zu prüfen, ob es das schon gibt.\n\nRegeln des Projekts (CLAUDE.md):\n# Regeln\n\n- Immer **Tests** schreiben.\n- Kein `unsafe` außerhalb.\n\n\nEin Regelverstoß liegt nur vor, wenn der Auftrag ohne Änderung einer Regel nicht umsetzbar ist. Antworte auf Deutsch in sehr einfachen, kurzen Sätzen, am Ende genau mit diesem Block:\n<einschaetzung>{\"titel\": \"kurzer Titel, höchstens 6 Wörter\", \"vorhanden\": \"nein\" oder \"teilweise\" oder \"ja\", \"wo\": \"wo es schon steckt, sonst leer\", \"nutzen\": \"ein bis zwei Sätze: was es bringt\", \"aufwand\": \"klein\" oder \"mittel\" oder \"groß\", \"risiko\": \"ein Satz\", \"empfehlung\": \"bauen\" oder \"anpassen\" oder \"lassen\", \"grund\": \"ein Satz zur Empfehlung\", \"besser\": \"bessere Fassung des Auftrags, wenn anpassen, sonst leer\", \"konflikte\": [{\"regel\": \"die Regel wörtlich wie in der CLAUDE.md\", \"warum\": \"ein Satz\", \"neu\": \"neue Fassung der Regel, leer heißt streichen\"}]}</einschaetzung>";

            const E_RECHTE: (&str, &str, &str) = ("sonnet:10", "Read,Glob,Grep", "Bash,Edit,Write,MultiEdit,NotebookEdit,WebFetch,WebSearch,Task");

            const M_BERICHT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbEnde";

            const M_AUFTRAG: &str = "Du bist die KI der Prüfstrecke auf dem Tower des Nutzers. Gerade ist etwas fertig geworden. Schreib ihm dazu eine kurze Nachricht in den Chat: was passiert ist, was das bedeutet, und was als Nächstes passiert oder was er tun kann. Deutsch, sehr einfache kurze Sätze, wie für ein Kind erklärt, höchstens 6 Sätze, keine Überschrift, nichts über dich selbst. Nutze nur die Fakten unten.\n\nProjekt: Chat\nEreignis: Version 0.2.0 ist grün.\n\nBericht der Prüfung:\nbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbEnde\n\nKI-Bericht:\n## KI\n\nBericht Text\n\n\nFreigabe-Stand:\n{\"status\": \"fertig\", \"version\": \"0.2.0\", \"zeit\": 1796807000.5}\n\nFeste Anweisungen des Nutzers, immer einhalten:\n- Immer testen.";
            const M_TAGEBUCH: &str = "{\"zeit\": 1796807730.5, \"art\": \"antwort\", \"projekt\": \"chat\", \"text\": \"Alles gut. Version ist da.\"}\n";

            const M_RECHTE: (&str, &str, &str) = ("haiku:1", "", "Bash,Edit,Write,MultiEdit,NotebookEdit,WebFetch,WebSearch,Task,Read,Glob,Grep,TodoWrite");

            const M_LEER_AUFTRAG: &str = "Du bist die KI der Prüfstrecke auf dem Tower des Nutzers. Gerade ist etwas fertig geworden. Schreib ihm dazu eine kurze Nachricht in den Chat: was passiert ist, was das bedeutet, und was als Nächstes passiert oder was er tun kann. Deutsch, sehr einfache kurze Sätze, wie für ein Kind erklärt, höchstens 6 Sätze, keine Überschrift, nichts über dich selbst. Nutze nur die Fakten unten.\n\nProjekt: Chat\nEreignis: x\n\nBericht der Prüfung:\nkeiner\n\nKI-Bericht:\nkeiner\n\nFreigabe-Stand:\n{\"status\": \"fertig\", \"version\": \"0.2.0\", \"zeit\": 1796807000.5}\n\nFeste Anweisungen des Nutzers, immer einhalten:\n- Immer testen.";
            const M_LEER_ZEILEN: usize = 0;

            struct Rede {
                wurzel: PathBuf,
                hilfe: KiHilfe<Kiattrappe, crate::Prozesse>,
                projekt: crate::Projekt,
                kassen: crate::Kassenlage,
                tagebuch: PathBuf,
            }

            fn rede(name: &str, antworten: &[(&str, f64)]) -> Rede {
                let wurzel = crate::fundament::tests::ordner(name);
                fs::create_dir_all(wurzel.join(".config/pruef")).expect("Schlüsselordner");
                fs::write(wurzel.join(".config/pruef/anthropic-key"), format!("{SCHLUESSEL}\n")).expect("Schlüssel");
                fs::create_dir_all(wurzel.join("regeln")).expect("Regeln");
                let liste = crate::Projektliste {
                    datei: PathBuf::new(),
                    defekt: false,
                    daten: crate::JsonLeser::lesen(b"{\"projekte\": {\"chat\": {\"titel\": \"Chat\", \"budget\": 1000}}, \"chat_budget\": 1000.0}").expect("Liste"),
                };
                let projekt = crate::Projekt::aus(&liste, "chat", &wurzel.join("projekte"), &wurzel.join("regeln"), PathBuf::from("/x"));
                let hilfe = KiHilfe::mit(Kiattrappe::mit(antworten), wurzel.join(".config/pruef/anthropic-key"), wurzel.join("anthropic-sperre.json"), || JETZT_HILFE)
                    .mit_werkstatt(crate::Prozesse, crate::Kiorte::unter(&wurzel));
                let kassen =
                    crate::Kassenlage { kasse: KiKasse::oeffnen(&wurzel.join("ki-kasse.json"), &[], "chat", JETZT_HILFE as i64), liste, console: crate::JsonWert::Text("keine Abfrage".into()) };
                let tagebuch = wurzel.join("tagebuch.jsonl");
                Rede { wurzel, hilfe, projekt, kassen, tagebuch }
            }

            impl Rede {
                fn buch(&self) -> crate::Tagebuch {
                    crate::Tagebuch { ziel: Some(self.tagebuch.clone()), quellen: vec![self.tagebuch.clone()] }
                }

                fn bericht(&self, name: &str, inhalt: &str) {
                    let ordner = self.wurzel.join("berichte").join(name);
                    fs::create_dir_all(&ordner).expect("Berichtsordner");
                    fs::write(ordner.join("bericht.md"), inhalt).expect("Bericht");
                }

                fn regeln(&self, inhalt: &str) {
                    fs::write(self.wurzel.join("regeln/chat.md"), inhalt).expect("Regelwerk");
                }

                fn anweisung(&self) {
                    Anweisungen::oeffnen(&self.wurzel.join("anweisungen.json")).hinzufuegen("Immer testen.", JETZT).expect("Anweisung");
                }

                fn tagebuchtext(&self) -> String {
                    fs::read_to_string(&self.tagebuch).unwrap_or_default()
                }
            }

            fn text_von(wert: &crate::JsonWert) -> String {
                crate::JsonSchreiber::ZEILE.text(wert)
            }

            #[test]
            fn gespraechsteile_texte_und_grenzen_wie_python() {
                use crate::{Chronist, Einschaetzung, Gespraech, Meldung, Momentaufnahme, RegelHelfer};
                for (klasse, name, rust) in [
                    ("Gespraech", "AUFTRAG", Gespraech::AUFTRAG),
                    ("Gespraech", "LESEN", Gespraech::LESEN),
                    ("Gespraech", "VERBOTEN", Momentaufnahme::VERBOTEN),
                    ("Momentaufnahme", "VERBOTEN", Momentaufnahme::VERBOTEN),
                    ("RegelHelfer", "AUFTRAG", RegelHelfer::AUFTRAG),
                    ("RegelHelfer", "OHNE_WERKZEUGE", Chronist::OHNE_WERKZEUGE),
                    ("Einschaetzung", "AUFTRAG", Einschaetzung::AUFTRAG),
                    ("Meldung", "AUFTRAG", Meldung::AUFTRAG),
                    ("Meldung", "OHNE_WERKZEUGE", Chronist::OHNE_WERKZEUGE),
                    ("KiHilfe", "LESEN", Gespraech::LESEN),
                ] {
                    let python = python_text(klasse, name);
                    assert!(python.len() > 2, "{klasse}.{name} gelesen");
                    assert_eq!(rust, python, "{klasse}.{name} weicht von strecke/strecke.py ab");
                }
                let python = include_str!("../strecke/strecke.py");
                for stelle in [
                    "    MODELL = Modelltafel.fuer(\"gespraech\")\n",
                    "    MODELL = Modelltafel.fuer(\"regelhelfer\")\n",
                    "    MODELL = Modelltafel.fuer(\"meldung\")\n",
                    "self.ki.fragen(self.MODELL, \"8\", auftrag, Ort.HEIM, schluessel, self.LESEN, self.VERBOTEN)",
                    "self.ki.fragen(self.MODELL, \"1\", auftrag, Ort.HEIM, schluessel, None, self.OHNE_WERKZEUGE)",
                    "self.ki.fragen(self.MODELL, \"1\", auftrag, Ort.STRECKE, schluessel, None, self.OHNE_WERKZEUGE)",
                    "Modelltafel.fuer(\"einschaetzung\"), \"10\", auftrag, projekt.ordner, schluessel,\n                                         KiHilfe.LESEN, Momentaufnahme.VERBOTEN)",
                    "MARKE = re.compile(r\"^\\s*ANWEISUNG:\\s*(.+?)\\s*$\", re.M)",
                    "AKTION = re.compile(r\"^\\s*AKTION:\\s*([a-z]+)\\s+([a-z0-9-]+)\\s*$\", re.M)",
                    "BAUSTEIN = re.compile(r\"^\\s*BAUSTEIN:\\s*([^|]+?)\\s*\\|\\s*(.+?)\\s*$\", re.M)",
                    "AKTIONEN = {\"pruefen\": \"Prüfung jetzt starten\", \"reparieren\": \"KI jetzt reparieren lassen\"}",
                    "(\"lauf\", \"ki\", \"anweisung\", \"system\", \"freigabe\", \"entscheidung\", \"tresor\", \"projekt\", \"kasse\", \"auftrag\")",
                    "self.tagebuch.lesen(40, ",
                    "self.verlauf(12)",
                    "self.tagebuch.lesen(anzahl + 1, (\"du\", \"antwort\", \"neu\"))",
                    "[:600]",
                    "[-4000:]",
                    "treffer.group(1)[:500]",
                    "\"text\": text.strip()[:400]",
                    "[:8]",
                    "[:4]",
                    "str(eintrag.get(\"regel\"))[:500]",
                    "str(eintrag.get(\"warum\", \"\"))[:300]",
                    "str(eintrag.get(\"neu\") or \"\")[:500]",
                    "regeln=regeln[:30000] or \"(keine)\"",
                    "bericht=bericht[-3000:] or \"keiner\"",
                    "[:1500] or \"keiner\"",
                    "[-5000:]",
                    "rules = ((\"Die Frage ist 1 bis 2000 Zeichen lang\", lambda text: 1 <= len(text.strip()) <= 2000),)",
                    "rules = ((\"Die Nachricht ist 1 bis 1000 Zeichen lang\", lambda text: 1 <= len(text.strip()) <= 1000),)",
                    "KiHilfe.GROESSE",
                ] {
                    assert!(python.contains(stelle), "Python hat sich geändert: {stelle}");
                }
                for (titel, kurz, hilfe) in RegelHelfer::KAESTEN {
                    assert!(python.contains(&format!("(\"{titel}\", \"{kurz}\", \"{hilfe}\")")), "Kasten {titel}");
                }
                assert_eq!((Gespraech::MODELL, RegelHelfer::MODELL, Meldung::MODELL, Einschaetzung::MODELL), ("gespraech", "regelhelfer", "meldung", "einschaetzung"));
                for aufgabe in [Gespraech::MODELL, RegelHelfer::MODELL, Meldung::MODELL, Einschaetzung::MODELL] {
                    assert!(Modelltafel::fuer(aufgabe).is_ok(), "{aufgabe} steht in der Modelltafel");
                }
                assert_eq!(Modelltafel::fuer(Gespraech::MODELL), Ok("sonnet"));
                assert_eq!(Modelltafel::fuer(RegelHelfer::MODELL), Ok("haiku"));
                assert_eq!(Modelltafel::fuer(Meldung::MODELL), Ok("haiku"));
                assert_eq!(Modelltafel::fuer(Einschaetzung::MODELL), Ok("sonnet"));
            }

            #[test]
            fn fragen_haben_regeln_als_daten() {
                let eine = |zeichen: usize| " ".to_owned() + &"ä".repeat(zeichen) + "\n";
                let gespraech = crate::Gespraech::neu(crate::Tagebuch { ziel: None, quellen: Vec::new() }, || 0.0);
                assert_eq!(gespraech.pruefen(""), ["Die Frage ist 1 bis 2000 Zeichen lang"]);
                assert_eq!(gespraech.pruefen(" \n\t"), ["Die Frage ist 1 bis 2000 Zeichen lang"]);
                assert!(gespraech.pruefen(&eine(1)).is_empty() && gespraech.pruefen(&eine(2000)).is_empty());
                assert_eq!(gespraech.pruefen(&eine(2001)), ["Die Frage ist 1 bis 2000 Zeichen lang"]);
                assert_eq!(crate::RegelHelfer.pruefen(""), ["Die Nachricht ist 1 bis 1000 Zeichen lang"]);
                assert!(crate::RegelHelfer.pruefen(&eine(1000)).is_empty());
                assert_eq!(crate::RegelHelfer.pruefen(&eine(1001)), ["Die Nachricht ist 1 bis 1000 Zeichen lang"]);
            }

            #[test]
            fn muster_stimmen_mit_python_re_ueberein() {
                use crate::Muster;
                let paare = |muster: &Muster, zeichen: &[char]| -> Vec<(String, String)> {
                    muster.alle(zeichen).iter().map(|treffer| (Muster::gruppe(zeichen, treffer, 0), Muster::gruppe(zeichen, treffer, 1))).collect()
                };
                let erwartet = |paare: &[(&str, &str)]| -> Vec<(String, String)> { paare.iter().map(|(links, rechts)| ((*links).to_owned(), (*rechts).to_owned())).collect() };
                assert!(MUSTER_FAELLE.len() > 20);
                for (text, marke, ohne_marke, aktionen, ohne_aktion, bausteine, ohne_baustein) in MUSTER_FAELLE {
                    let zeichen: Vec<char> = text.chars().collect();
                    let anweisung = Muster::anweisung();
                    let gefunden = anweisung.suchen(&zeichen, 0).map(|treffer| Muster::gruppe(&zeichen, &treffer, 0));
                    assert_eq!(gefunden.as_deref(), *marke, "ANWEISUNG in {text:?}");
                    assert_eq!(anweisung.entfernen(text), *ohne_marke, "ANWEISUNG entfernt in {text:?}");
                    let aktion = Muster::aktion();
                    assert_eq!(paare(&aktion, &zeichen), erwartet(aktionen), "AKTION in {text:?}");
                    assert_eq!(aktion.entfernen(text), *ohne_aktion, "AKTION entfernt in {text:?}");
                    let baustein = Muster::baustein();
                    assert_eq!(paare(&baustein, &zeichen), erwartet(bausteine), "BAUSTEIN in {text:?}");
                    assert_eq!(baustein.entfernen(text), *ohne_baustein, "BAUSTEIN entfernt in {text:?}");
                }
                for (text, gleich) in GLEICH_FAELLE {
                    assert_eq!(crate::Einschaetzung::gleich(text), *gleich, "gleich({text:?})");
                }
            }

            #[test]
            fn muster_halten_auf_zufaelligen_und_verdorbenen_antworten() {
                use crate::{Dice, Muster};
                const STUECKE: &[&str] = &[
                    "ANWEISUNG:",
                    "AKTION:",
                    "BAUSTEIN:",
                    "pruefen",
                    "reparieren",
                    "chat",
                    "a-b",
                    "|",
                    " ",
                    "  ",
                    "\n",
                    "\r\n",
                    "\r",
                    "\t",
                    "\u{3000}",
                    "\u{85}",
                    "\u{1c}",
                    "ä",
                    "x",
                    "Muss",
                    "<",
                    ">",
                    "{",
                    "}",
                    "\"",
                    "`",
                    "_",
                    "*",
                ];
                let mut dice = Dice::new(0x4b69_0010);
                let (anweisung, aktion, baustein) = (Muster::anweisung(), Muster::aktion(), Muster::baustein());
                for _ in 0..Dice::rounds(500) {
                    let text: String = (0..dice.bis(40)).map(|_| STUECKE[dice.bis(STUECKE.len() as u64) as usize]).collect();
                    let zeichen: Vec<char> = text.chars().collect();
                    for muster in [&anweisung, &aktion, &baustein] {
                        let treffer = muster.alle(&zeichen);
                        let mut ende = 0;
                        for eins in &treffer {
                            assert!(eins.von >= ende && eins.bis > eins.von && eins.bis <= zeichen.len(), "ordentlich und ohne Überschneidung in {text:?}");
                            assert!(eins.von == 0 || zeichen[eins.von - 1] == '\n', "Anfang liegt am Zeilenanfang in {text:?}");
                            for (von, bis) in &eins.gruppen {
                                assert!(von <= bis && *bis <= eins.bis && *von >= eins.von, "Gruppe liegt im Treffer in {text:?}");
                                assert!(bis > von, "Gruppen sind nie leer in {text:?}");
                            }
                            ende = eins.bis;
                        }
                        let ohne = muster.entfernen(&text);
                        assert!(ohne.chars().count() <= zeichen.len(), "Entfernen macht nie länger: {text:?}");
                        assert_eq!(treffer.is_empty(), ohne == text, "ohne Treffer bleibt der Text, mit Treffer ändert er sich: {text:?}");
                    }
                    for (links, rechts) in aktion.alle(&zeichen).iter().map(|eins| (Muster::gruppe(&zeichen, eins, 0), Muster::gruppe(&zeichen, eins, 1))) {
                        assert!(!links.is_empty() && links.chars().all(|zeichen| zeichen.is_ascii_lowercase()), "Art {links:?}");
                        assert!(!rechts.is_empty() && rechts.chars().all(|zeichen| zeichen.is_ascii_lowercase() || zeichen.is_ascii_digit() || zeichen == '-'), "Kennung {rechts:?}");
                    }
                    for eins in baustein.alle(&zeichen) {
                        assert!(!Muster::gruppe(&zeichen, &eins, 0).contains('|'), "Kasten ohne Strich in {text:?}");
                        assert!(!Muster::gruppe(&zeichen, &eins, 1).contains('\n'), "Regel ohne Zeilenumbruch in {text:?}");
                    }
                    let gleich = crate::Einschaetzung::gleich(&text);
                    assert_eq!(crate::Einschaetzung::gleich(&gleich), gleich, "gleich ist stabil: {text:?}");
                }
            }

            #[test]
            fn letzter_bericht_liest_keinen_verweis_und_nichts_ausserhalb_der_berichte() {
                let wurzel = crate::fundament::tests::ordner("ki-bericht-verweis");
                let berichte = wurzel.join("berichte");
                fs::create_dir_all(berichte.join("aaa-1")).expect("Ordner");
                fs::write(berichte.join("aaa-1/bericht.md"), "## KI\nalt").expect("Bericht");
                fs::write(wurzel.join("geheim"), "sk-ant-api03-GEHEIMGEHEIMGEHEIM").expect("Geheimnis");
                assert_eq!(crate::Gespraech::letzter_bericht(&berichte), ("aaa-1".to_owned(), "## KI\nalt".to_owned()), "Gegenprobe: ohne Verweis wird gelesen");
                fs::create_dir_all(berichte.join("zzz-1")).expect("Ordner");
                std::os::unix::fs::symlink(wurzel.join("geheim"), berichte.join("zzz-1/bericht.md")).expect("Verweis");
                assert!(fs::read_to_string(berichte.join("zzz-1/bericht.md")).expect("Gegenprobe").contains("GEHEIM"), "gewöhnliches Lesen folgt dem Verweis");
                assert_eq!(crate::Gespraech::letzter_bericht(&berichte), ("keiner".to_owned(), "Noch kein KI-Bericht.".to_owned()));
                fs::remove_dir_all(berichte.join("zzz-1")).expect("weg");
                fs::create_dir_all(wurzel.join("aussen")).expect("Ordner");
                fs::write(wurzel.join("aussen/bericht.md"), "## KI\nAUSSEN").expect("Außen");
                std::os::unix::fs::symlink(wurzel.join("aussen"), berichte.join("zzz-1")).expect("Ordnerverweis");
                assert!(fs::read_to_string(berichte.join("zzz-1/bericht.md")).expect("Gegenprobe").contains("AUSSEN"), "gewöhnliches Lesen folgt dem Ordnerverweis");
                assert_eq!(crate::Gespraech::letzter_bericht(&berichte), ("keiner".to_owned(), "Noch kein KI-Bericht.".to_owned()));
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn gespraech_schreibt_verlauf_und_antwort_byte_fuer_byte_wie_python() {
                let mut a = rede("ki-gespraech", &[(G_ANTWORT, 0.12344)]);
                fs::write(&a.tagebuch, TAGEBUCH_VORHER).expect("Tagebuch");
                a.bericht("chat-20261208-101500", BERICHT_NEU);
                a.bericht("chat-20261207-090000", BERICHT_ALT);
                fs::write(a.wurzel.join("berichte/datei-9"), "keine Ordner").expect("Datei");
                a.anweisung();
                let gespraech = crate::Gespraech::neu(a.buch(), || JETZT_HILFE);
                assert_eq!(crate::Gespraech::letzter_bericht(&a.wurzel.join("berichte")), (LETZTER_BERICHT.0.to_owned(), LETZTER_BERICHT.1.to_owned()), "letzter Bericht wie Python");
                let arbeit = vec![("Prüfung chat".to_owned(), "10:00".to_owned())];
                let (ergebnis, protokoll) = mitschreiben(|| gespraech.fragen(&a.hilfe, G_FRAGE, G_LAGE, &arbeit, &mut a.kassen));
                assert_eq!(text_von(&ergebnis.expect("Antwort")), G_ERGEBNIS);
                assert_eq!(a.tagebuchtext(), format!("{TAGEBUCH_VORHER}{G_TAGEBUCH}"), "Verlaufsdatei Byte für Byte wie Python");
                let fragen = a.hilfe.ki.fragen();
                assert_eq!(fragen.len(), 1);
                assert_eq!((fragen[0].0.as_str(), fragen[0].1.as_str(), fragen[0].3.as_str()), ("sonnet", "8", SCHLUESSEL));
                assert_eq!(fragen[0].2, G_AUFTRAG, "Prompt Zeichen für Zeichen wie Python");
                assert_eq!(a.hilfe.ki.rechte(), [(a.wurzel.clone(), G_RECHTE.1.to_owned(), G_RECHTE.2.to_owned())]);
                assert!((a.kassen.kasse.monat_kosten(Some("chat")) - 0.1234).abs() < 1e-9, "Kosten auf vier Stellen gebucht wie Python: {}", a.kassen.kasse.monat_kosten(Some("chat")));
                assert!(!protokoll.contains(SCHLUESSEL), "kein Schlüssel im Protokoll: {protokoll}");
                assert!(
                    protokoll.contains("Gespraech fragen") && protokoll.contains("kosten=0.1234 $") && protokoll.contains("dauer=") && protokoll.contains("ergebnis=Antwort mit 2 Aktionen"),
                    "{protokoll}"
                );
                gespraech.neu_beginnen().expect("neu");
                let neu = "{\"zeit\": 1796807730.5, \"art\": \"neu\", \"projekt\": \"\", \"text\": \"neues Gespräch\"}\n";
                assert_eq!(a.tagebuchtext(), format!("{TAGEBUCH_VORHER}{G_TAGEBUCH}{neu}"));
                assert!(gespraech.verlauf(12).is_empty(), "nach neu beginnt das Gespräch leer");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn gespraech_fragt_ohne_schluessel_oder_bei_sperre_nichts() {
                let mut a = rede("ki-gespraech-sperre", &[("nie", 1.0)]);
                let gespraech = crate::Gespraech::neu(a.buch(), || JETZT_HILFE);
                a.kassen.console = crate::JsonLeser::lesen(b"{\"monat\": \"2026-12\", \"tower\": {\"kosten\": 9000.0}}").expect("Console");
                let sperre = gespraech.fragen(&a.hilfe, "Hallo?", "", &[], &mut a.kassen).expect_err("gesperrt");
                assert!(sperre.starts_with("Die KI pausiert: Gesamtbudget") && sperre.ends_with('.'), "{sperre}");
                a.kassen.console = crate::JsonWert::Text("keine Abfrage".into());
                fs::remove_file(a.wurzel.join(".config/pruef/anthropic-key")).expect("Schlüssel weg");
                assert_eq!(gespraech.fragen(&a.hilfe, "Hallo?", "", &[], &mut a.kassen), Err("Auf dem Tower fehlt der API-Schlüssel.".into()));
                assert!(a.hilfe.ki.fragen().is_empty(), "keine Frage an die KI");
                assert_eq!(a.tagebuchtext(), "", "nichts ins Tagebuch");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn gespraech_meldet_ein_nicht_beschreibbares_tagebuch_ohne_abbruch() {
                let mut a = rede("ki-gespraech-tagebuch", &[("Hallo.", 0.5)]);
                let buch = crate::Tagebuch { ziel: Some(a.wurzel.join("fehlt/tagebuch.jsonl")), quellen: Vec::new() };
                let gespraech = crate::Gespraech::neu(buch, || JETZT_HILFE);
                let fehler = gespraech.fragen(&a.hilfe, "Hallo?", "", &[], &mut a.kassen).expect_err("Tagebuch");
                assert!(fehler.starts_with("Tagebuch nicht geschrieben: "), "{fehler}");
                assert!(a.hilfe.ki.fragen().is_empty(), "Python schreibt die Frage vor dem Aufruf: ohne Tagebuch keine Frage");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn regelhelfer_wie_python_und_nur_mit_allgemeinem_schluessel() {
                let mut a = rede("ki-regelhelfer", &[(R_ANTWORT, 0.0004999), ("Nur eine Erklärung.", 0.0)]);
                a.regeln(R_REGELN);
                let (ergebnis, protokoll) = mitschreiben(|| crate::RegelHelfer.helfen(&a.hilfe, &a.projekt, " Füge eine Regel hinzu. ", "Mensch: hallo", &mut a.kassen));
                assert_eq!(text_von(&ergebnis.expect("Antwort")), R_ERGEBNIS);
                let fragen = a.hilfe.ki.fragen();
                assert_eq!((fragen[0].0.as_str(), fragen[0].1.as_str(), fragen[0].3.as_str()), ("haiku", "1", SCHLUESSEL));
                assert_eq!(fragen[0].2, R_AUFTRAG, "Prompt Zeichen für Zeichen wie Python");
                assert_eq!(a.hilfe.ki.rechte(), [(a.wurzel.clone(), R_RECHTE.1.to_owned(), R_RECHTE.2.to_owned())]);
                assert!(!protokoll.contains(SCHLUESSEL), "kein Schlüssel im Protokoll");
                assert!(protokoll.contains("RegelHelfer helfen") && protokoll.contains("kosten=0.0005 $") && protokoll.contains("ergebnis=Antwort mit 8 Bausteinen"), "{protokoll}");
                let leer = crate::RegelHelfer.helfen(&a.hilfe, &a.projekt, "Was ist das?", "", &mut a.kassen).expect("Antwort");
                assert_eq!(text_von(&leer), "{\"antwort\": \"Nur eine Erklärung.\", \"bausteine\": [], \"kosten\": 0.0}");
                assert!(a.hilfe.ki.fragen()[1].2.contains("Bisheriges Gespräch:\nnoch keins\n\nNachricht des Menschen:\nWas ist das?"));
                fs::remove_file(a.wurzel.join(".config/pruef/anthropic-key")).expect("allgemeiner Schlüssel weg");
                fs::create_dir_all(a.wurzel.join(".config/pruef/projekte/chat")).expect("Projektschlüssel");
                fs::write(a.wurzel.join(".config/pruef/projekte/chat/anthropic-key"), SCHLUESSEL).expect("Projektschlüssel");
                assert_eq!(
                    crate::RegelHelfer.helfen(&a.hilfe, &a.projekt, "Hallo", "", &mut a.kassen),
                    Err("Auf dem Tower fehlt der API-Schlüssel.".into()),
                    "wie Python nur der allgemeine Schlüssel"
                );
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn einschaetzung_prueft_gleich_und_schlaegt_nur_vor() {
                let mut a = rede("ki-einschaetzung", E_ANTWORTEN);
                a.regeln(E_REGELN);
                let projektordner = a.projekt.ordner.clone();
                let mut ergebnisse = Vec::new();
                let (_, protokoll) = mitschreiben(|| {
                    for _ in E_ANTWORTEN {
                        ergebnisse.push(text_von(&crate::Einschaetzung.pruefen(&a.hilfe, &a.projekt, E_TEXT, &mut a.kassen)));
                    }
                });
                assert_eq!(ergebnisse, E_ERGEBNISSE, "Einschätzungen wie Python");
                let fragen = a.hilfe.ki.fragen();
                assert_eq!((fragen[0].0.as_str(), fragen[0].1.as_str(), fragen[0].3.as_str()), ("sonnet", "10", SCHLUESSEL));
                assert_eq!(fragen[0].2, E_AUFTRAG, "Prompt Zeichen für Zeichen wie Python");
                assert_eq!(a.hilfe.ki.rechte()[0], (projektordner.clone(), E_RECHTE.1.to_owned(), E_RECHTE.2.to_owned()));
                assert_eq!(E_RECHTE.0, "sonnet:10");
                assert_eq!(fs::read_to_string(a.wurzel.join("regeln/chat.md")).expect("Regelwerk"), E_REGELN, "die Einschätzung ändert keine Regel");
                assert!(!projektordner.exists(), "und nichts im Projekt");
                let summe: f64 = E_ANTWORTEN.iter().map(|(_, kosten)| kosten).sum();
                assert!((a.kassen.kasse.monat_kosten(Some("chat")) - summe).abs() < 5e-4, "Kosten gebucht, je Buchung auf vier Stellen gerundet");
                assert!(!protokoll.contains(SCHLUESSEL) && protokoll.contains("Einschaetzung pruefen") && protokoll.contains("ergebnis=fertig"), "{protokoll}");
                assert!(protokoll.contains("ergebnis=gescheitert: Die KI hat keine Einschätzung geliefert."), "{protokoll}");
                a.kassen.console = crate::JsonLeser::lesen(b"{\"monat\": \"2026-12\", \"tower\": {\"kosten\": 9000.0}}").expect("Console");
                let wartet = crate::Einschaetzung.pruefen(&a.hilfe, &a.projekt, E_TEXT, &mut a.kassen);
                assert_eq!(wartet.feld("status"), Some(&crate::JsonWert::Text("wartet".into())));
                assert!(matches!(wartet.feld("grund"), Some(crate::JsonWert::Text(grund)) if grund.starts_with("Gesamtbudget")), "{wartet:?}");
                a.kassen.console = crate::JsonWert::Text("keine Abfrage".into());
                fs::remove_file(a.wurzel.join(".config/pruef/anthropic-key")).expect("Schlüssel weg");
                let ohne = crate::Einschaetzung.pruefen(&a.hilfe, &a.projekt, E_TEXT, &mut a.kassen);
                assert_eq!(text_von(&ohne), "{\"status\": \"wartet\", \"grund\": \"auf dem Tower fehlt der API-Schlüssel\"}");
                assert_eq!(a.hilfe.ki.fragen().len(), E_ANTWORTEN.len(), "gesperrt oder ohne Schlüssel fragt nichts");
                fs::create_dir_all(a.wurzel.join(".config/pruef/projekte/chat")).expect("Projektschlüssel");
                fs::write(a.wurzel.join(".config/pruef/projekte/chat/anthropic-key"), SCHLUESSEL).expect("Projektschlüssel");
                let eigen = crate::Einschaetzung.pruefen(&a.hilfe, &a.projekt, E_TEXT, &mut a.kassen);
                assert_eq!(eigen.feld("status"), Some(&crate::JsonWert::Text("gescheitert".into())), "der Schlüssel des Projekts gilt, die Attrappe hat nichts mehr zu sagen");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn einschaetzung_gegenprobe_regel_muss_in_der_claude_md_stehen() {
                let daten =
                    crate::JsonLeser::lesen(b"{\"konflikte\": [{\"regel\": \"Gibt es nicht\", \"warum\": \"x\"}, {\"regel\": \"immer TESTS schreiben\", \"warum\": \"y\", \"neu\": \"Nie.\"}]}")
                        .expect("Daten");
                let konflikte = crate::Einschaetzung::konflikte(&daten, "- Immer **Tests** schreiben.\n- Anderes");
                assert_eq!(konflikte.len(), 1);
                assert_eq!(text_von(&konflikte[0]), "{\"regel\": \"immer TESTS schreiben\", \"warum\": \"y\", \"neu\": \"Nie.\"}");
                assert!(crate::Einschaetzung::konflikte(&daten, "").is_empty(), "ohne Regelwerk kein Konflikt");
                let viele = format!("{{\"konflikte\": [{}]}}", ["{\"regel\": \"a\"}"; 9].join(", "));
                let viele = crate::JsonLeser::lesen(viele.as_bytes()).expect("Daten");
                assert_eq!(crate::Einschaetzung::konflikte(&viele, "a").len(), 4, "höchstens vier");
            }

            #[test]
            fn meldung_schreibt_tagebuch_wie_python_und_scheitert_leise() {
                let mut a = rede("ki-meldung", &[("  Alles gut. Version ist da.\n", 0.01), ("", 0.01), ("nie", 1.0)]);
                a.anweisung();
                a.bericht("chat-20261208-101500", BERICHT_NEU);
                fs::create_dir_all(a.wurzel.join("strecke")).expect("Strecke");
                fs::write(a.wurzel.join("stand.json"), "{\"chat\": {\"status\": \"fertig\", \"version\": \"0.2.0\", \"zeit\": 1796807000.5}}").expect("Stand");
                let meldung = crate::Meldung::neu(a.buch());
                let ((), protokoll) = mitschreiben(|| meldung.melden(&a.hilfe, &a.projekt, "Version 0.2.0 ist grün.", M_BERICHT, Some("chat-20261208-101500"), &mut a.kassen));
                assert_eq!(a.hilfe.ki.fragen()[0].2, M_AUFTRAG, "Prompt Zeichen für Zeichen wie Python");
                assert_eq!(a.tagebuchtext(), M_TAGEBUCH, "Tagebuch Byte für Byte wie Python");
                assert_eq!(a.hilfe.ki.rechte(), [(a.wurzel.join("strecke"), M_RECHTE.1.to_owned(), M_RECHTE.2.to_owned())]);
                assert_eq!(M_RECHTE.0, "haiku:1");
                assert!(!protokoll.contains(SCHLUESSEL) && protokoll.contains("Meldung melden") && protokoll.contains("ergebnis=gemeldet") && protokoll.contains("kosten=0.0100 $"), "{protokoll}");
                meldung.melden(&a.hilfe, &a.projekt, "x", "", None, &mut a.kassen);
                assert_eq!(a.hilfe.ki.fragen()[1].2, M_LEER_AUFTRAG);
                assert_eq!(a.tagebuchtext(), M_TAGEBUCH, "leere Antwort schreibt nichts (Python: {M_LEER_ZEILEN} Zeilen)");
                assert_eq!(M_LEER_ZEILEN, 0);
                a.kassen.console = crate::JsonLeser::lesen(b"{\"monat\": \"2026-12\", \"tower\": {\"kosten\": 9000.0}}").expect("Console");
                meldung.melden(&a.hilfe, &a.projekt, "x", "", None, &mut a.kassen);
                assert_eq!(a.hilfe.ki.fragen().len(), 2, "bei gesperrter Kasse keine Frage");
                a.kassen.console = crate::JsonWert::Text("keine Abfrage".into());
                let kaputt = crate::Meldung::neu(crate::Tagebuch { ziel: Some(a.wurzel.join("fehlt/tagebuch.jsonl")), quellen: Vec::new() });
                let ((), protokoll) = mitschreiben(|| kaputt.melden(&a.hilfe, &a.projekt, "x", "", None, &mut a.kassen));
                assert!(protokoll.contains("ergebnis=Meldung gescheitert: Tagebuch nicht geschrieben: "), "{protokoll}");
                fs::remove_file(a.wurzel.join(".config/pruef/anthropic-key")).expect("Schlüssel weg");
                meldung.melden(&a.hilfe, &a.projekt, "x", "", None, &mut a.kassen);
                assert_eq!(a.hilfe.ki.fragen().len(), 3, "ohne Schlüssel keine Frage");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn leser_der_verlaufsdateien_halten_auf_zufaelligen_und_verdorbenen_eingaben() {
                use crate::Dice;
                const ARTEN: &[&str] = &["du", "antwort", "neu", "lauf", "ki", "freigabe"];
                const WORTE: &[&str] = &["Hallo", " ", "\\n", "ä", "\\\"", "\\u00e4", "x", "ANWEISUNG:", "\\t", "→"];
                let a = rede("ki-leser", &[]);
                let zweite = a.wurzel.join("zweites.jsonl");
                let buch = crate::Tagebuch { ziel: None, quellen: vec![a.tagebuch.clone(), zweite.clone(), a.wurzel.join("gibt-es-nicht.jsonl")] };
                let gespraech = crate::Gespraech::neu(crate::Tagebuch { ziel: None, quellen: vec![a.tagebuch.clone(), zweite.clone()] }, || JETZT_HILFE);
                let mut dice = Dice::new(0x4b69_0020);
                let datei = |dice: &mut Dice| -> Vec<u8> {
                    let mut roh = Vec::new();
                    for _ in 0..dice.bis(30) {
                        let zeit = 1_796_000_000.0 + dice.bis(2000) as f64 * 0.5;
                        let text: String = (0..dice.bis(6)).map(|_| WORTE[dice.bis(WORTE.len() as u64) as usize]).collect();
                        let art = ARTEN[dice.bis(ARTEN.len() as u64) as usize];
                        let zeile = match dice.bis(10) {
                            0 => format!("{{\"zeit\": {zeit}, \"art\": \"{art}\""),
                            1 => "[1, 2]".to_owned(),
                            2 => String::new(),
                            3 => format!("{{\"zeit\": \"spät\", \"art\": \"{art}\", \"projekt\": \"\", \"text\": \"{text}\"}}"),
                            4 => format!("{{\"zeit\": {zeit}, \"projekt\": \"chat\", \"text\": \"{text}\"}}"),
                            5 => format!("{{\"zeit\": {zeit}, \"art\": \"{art}\", \"projekt\": null, \"text\": 42}}"),
                            6 => format!("{{\"zeit\": {zeit}, \"art\": \"{art}\", \"projekt\": \"chat\", \"text\": \"{}\"}}", "w".repeat(5000)),
                            _ => format!("{{\"zeit\": {zeit}, \"art\": \"{art}\", \"projekt\": \"{}\", \"text\": \"{text}\"}}", if dice.bis(2) == 0 { "chat" } else { "" }),
                        };
                        roh.extend(zeile.as_bytes());
                        if dice.bis(8) == 0 {
                            roh.extend([0xff, 0xfe, 0x80]);
                        }
                        roh.extend(["\n", "\r\n", "\r", "\u{2028}"][dice.bis(4) as usize].as_bytes());
                    }
                    roh
                };
                for _ in 0..Dice::rounds(200) {
                    fs::write(&a.tagebuch, datei(&mut dice)).expect("Tagebuch");
                    fs::write(&zweite, datei(&mut dice)).expect("zweites Tagebuch");
                    let alle = buch.lesen(13, Some(&["du", "antwort", "neu"][..]));
                    assert!(alle.len() <= 13 && alle.windows(2).all(|paar| crate::Tagebuch::zeit(&paar[0]) <= crate::Tagebuch::zeit(&paar[1])), "sortiert und begrenzt");
                    let verlauf = gespraech.verlauf(12);
                    let letzte_neu = alle.iter().rposition(|eintrag| matches!(eintrag.feld("art"), Some(crate::JsonWert::Text(art)) if art == "neu"));
                    let erwartet: Vec<crate::JsonWert> = match letzte_neu {
                        Some(stelle) => alle[stelle + 1..].to_vec(),
                        None => alle[alle.len().saturating_sub(12)..].to_vec(),
                    };
                    assert_eq!(verlauf, erwartet, "Verlauf wie Python: nach dem letzten neu, sonst die letzten zwölf");
                    assert!(verlauf.len() <= 12 && verlauf.iter().all(|eintrag| matches!(eintrag.feld("art"), Some(crate::JsonWert::Text(art)) if art == "du" || art == "antwort")));
                    for eintrag in &verlauf {
                        let zeile = gespraech.zeile(eintrag);
                        assert!(zeile.starts_with(&crate::Uhr::text(crate::Tagebuch::zeit(eintrag))), "{zeile}");
                        let text = zeile.split_once(": ").map(|(_, text)| text.to_owned()).unwrap_or_default();
                        assert!(text.chars().count() <= 600 + 8, "Text auf 600 Zeichen gekürzt: {zeile}");
                    }
                    let alles = gespraech.tagebuch.lesen(40, None);
                    assert!(alles.len() <= 40);
                }
                let berichte = a.wurzel.join("berichte");
                let namen = ["chat-1", "chat-2", "ä", "z", "Z", "chat-20261209-000000", "", "a-b"];
                for _ in 0..Dice::rounds(150) {
                    let _ = fs::remove_dir_all(&berichte);
                    fs::create_dir_all(&berichte).expect("Berichte");
                    let mut erwartet: Option<(String, Option<String>)> = None;
                    for _ in 0..dice.bis(6) {
                        let name = format!("{}{}", namen[dice.bis(namen.len() as u64) as usize], dice.bis(4));
                        let ordner = berichte.join(&name);
                        if ordner.exists() {
                            continue;
                        }
                        if dice.bis(5) == 0 {
                            fs::write(&ordner, "Datei statt Ordner").expect("Datei");
                            continue;
                        }
                        fs::create_dir_all(&ordner).expect("Ordner");
                        let inhalt: Option<Vec<u8>> = match dice.bis(5) {
                            0 => None,
                            1 => Some(vec![0xff, b'#', b'#', b' ', b'K', b'I', 0xfe, b'x']),
                            2 => Some(format!("# Titel\n\n## Prüfung\n{}\n\n## KI\n\n{}", "p".repeat(dice.bis(9000) as usize), "k".repeat(dice.bis(9000) as usize)).into_bytes()),
                            3 => Some("ohne Abschnitt ".repeat(dice.bis(700) as usize).into_bytes()),
                            _ => Some(Vec::new()),
                        };
                        if let Some(inhalt) = &inhalt {
                            fs::write(ordner.join("bericht.md"), inhalt).expect("Bericht");
                        }
                        if erwartet.as_ref().is_none_or(|(bisher, _)| name > *bisher) {
                            erwartet = Some((name, inhalt.map(|roh| String::from_utf8_lossy(&roh).into_owned())));
                        }
                    }
                    let (name, text) = crate::Gespraech::letzter_bericht(&berichte);
                    match erwartet {
                        Some((hoechster, Some(inhalt))) => {
                            let ki = inhalt.find("## KI").map_or(inhalt.as_str(), |stelle| &inhalt[stelle..]);
                            let zeichen: Vec<char> = ki.chars().collect();
                            let ende: String = zeichen[zeichen.len().saturating_sub(4000)..].iter().collect();
                            assert_eq!((name, text), (hoechster, ende), "letzter Bericht wie Python");
                        }
                        _ => assert_eq!((name.as_str(), text.as_str()), ("keiner", "Noch kein KI-Bericht."), "ohne lesbaren Bericht wie Python"),
                    }
                }
                assert_eq!(crate::Gespraech::letzter_bericht(&a.wurzel.join("gibt-es-nicht")), ("keiner".to_owned(), "Noch kein KI-Bericht.".to_owned()));
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }
        }

        mod tresor {
            use std::{
                fs,
                os::unix::fs::PermissionsExt,
                path::{Path, PathBuf},
                sync::{Mutex, PoisonError},
            };

            use crate::{
                Besitzer, Brief, Foundation, JsonLeser, JsonSchreiber, JsonWert, Log, Ort, Part, Projektliste, Raeumer, Schluesselbrief, Tier, Tresor, TresorBefehl, Werft,
                fundament::tests::{Netzattrappe, fundament::mitschreiben},
            };

            const STAND: &[u8] = include_bytes!("../tests/beispiele/tresor.json");
            const VERMERKT: &[u8] = include_bytes!("../tests/beispiele/tresor-vermerkt.json");
            const JETZT: f64 = 1_796_807_730.25;
            const KI: &str = "sk-ant-api03-Werft0123456789abcdefXYZ";
            const GITHUB: &str = "ghp_Werft0123456789abcdefABCDEF";
            const CRATES: &str = "cio_Werft0123456789abcdef";
            const ADMIN: &str = "sk-ant-admin01-Werft0123456789abcdef";
            const OHNE_PRAEFIX: &str = "Werftschluessel0123456789QQQ";
            const PASSWD: &str =
                "root:x:0:0:root:/root:/bin/bash\nfreigabe:x:1001:1001::/srv/freigabe:/usr/sbin/nologin\npruef:x:1002:1002::/srv/pruef:/bin/bash\nseite:x:1003:1003::/srv/seite:/usr/sbin/nologin\n";
            const GROUP: &str = "root:x:0:\nfreigabe:x:2001:\npruef:x:2002:\nseite:x:2003:\n";
            const LISTE: &str = r#"{"projekte": {"beispiel": {"titel": "Beispiel", "github": "Besitzer/beispiel"}, "ohne-repo": {"titel": "Ohne"}}}"#;

            type Uebergabe = (PathBuf, u32, u32);

            struct Schluesselbund {
                uebergaben: Mutex<Vec<Uebergabe>>,
            }

            impl Part for Schluesselbund {
                type Level = Tier<1>;
                const NAME: &'static str = "Schluesselbund";
            }

            impl Foundation for Schluesselbund {}

            impl Besitzer for Schluesselbund {
                fn uebergeben(&self, pfad: &Path, benutzer: u32, gruppe: u32) -> std::io::Result<()> {
                    self.uebergaben.lock().unwrap_or_else(PoisonError::into_inner).push((pfad.to_path_buf(), benutzer, gruppe));
                    Ok(())
                }
            }

            fn werkstatt(name: &str) -> PathBuf {
                let wurzel = crate::fundament::tests::ordner(&format!("tresor-{name}"));
                for (datei, inhalt) in [("etc/passwd", PASSWD), ("etc/group", GROUP), ("srv/seite/projekte.json", LISTE)] {
                    let ziel = wurzel.join(datei);
                    fs::create_dir_all(ziel.parent().expect("Ordner")).expect("Ordner");
                    fs::write(ziel, inhalt).expect("schreiben");
                }
                fs::create_dir_all(wurzel.join("srv/auftrag/schluessel")).expect("Briefkasten");
                wurzel
            }

            fn tresor(wurzel: &Path, antworten: Vec<Result<crate::Antwort, crate::Netzfehler>>) -> Tresor<Netzattrappe, Schluesselbund> {
                Tresor::mit(wurzel.to_path_buf(), Netzattrappe::mit(antworten), Schluesselbund { uebergaben: Mutex::new(Vec::new()) }, || JETZT)
            }

            fn uebergaben(tresor: &Tresor<Netzattrappe, Schluesselbund>) -> Vec<Uebergabe> {
                tresor.besitzer.uebergaben.lock().unwrap_or_else(PoisonError::into_inner).clone()
            }

            fn brief(wurzel: &Path, name: &str, inhalt: &str) -> PathBuf {
                let pfad = wurzel.join("srv/auftrag/schluessel").join(name);
                fs::write(&pfad, inhalt).expect("Brief");
                pfad
            }

            fn recht(pfad: &Path) -> u32 {
                fs::metadata(pfad).expect("Metadaten").permissions().mode() & 0o777
            }

            fn stand(wurzel: &Path) -> JsonWert {
                JsonLeser::lesen(&fs::read(wurzel.join("srv/auftrag/tresor.json")).expect("Stand")).expect("JSON")
            }

            fn vermerk(stand: &JsonWert, platz: &str, feld: &str) -> String {
                stand.feld(platz).and_then(|eintrag| eintrag.feld(feld)).map(|wert| JsonSchreiber::ZEILE.text(wert)).unwrap_or_default()
            }

            fn fall(art: &str, projekt: &str, wert: &str, liste: &Projektliste) -> Schluesselbrief {
                let tafel = JsonLeser::lesen(format!(r#"{{"art": "{art}", "projekt": "{projekt}", "wert": "{wert}"}}"#).as_bytes()).expect("Brief");
                let JsonWert::Tafel(paare) = tafel else { panic!("Tafel") };
                Schluesselbrief::aus(&paare, liste)
            }

            #[test]
            fn regeln_des_schluesselbriefs_wie_python() {
                let wurzel = werkstatt("regeln");
                let liste = Projektliste::oeffnen(&wurzel.join("srv/seite/projekte.json"));
                let gut = "a".repeat(20);
                assert!(fall("anthropic-key", "", &gut, &liste).broken().is_empty());
                assert!(fall("github-token", "beispiel", &gut, &liste).broken().is_empty());
                assert_eq!(fall("geheim", "", &gut, &liste).broken(), ["Diese Schlüsselart gibt es nicht", "Diesen Platz gibt es nicht"]);
                assert_eq!(fall("admin-key", "beispiel", &gut, &liste).broken(), ["Diesen Platz gibt es nicht"]);
                assert_eq!(fall("crates-token", "fremd", &gut, &liste).broken(), ["Diesen Platz gibt es nicht"]);
                let form = ["Der Schlüssel sieht nicht richtig aus (20 bis 300 Zeichen, ohne Leerzeichen)"];
                for falsch in ["a".repeat(19), "a".repeat(301), format!("{} b", "a".repeat(20)), format!("{}ä", "a".repeat(20)), format!("{}\\n\\n", "a".repeat(20))] {
                    assert_eq!(fall("anthropic-key", "", &falsch, &liste).broken(), form, "{falsch}");
                }
                for richtig in ["a".repeat(300), "Az09_.:-Az09_.:-Az09".into(), format!("{}\\n", "a".repeat(20))] {
                    assert!(fall("anthropic-key", "", &richtig, &liste).broken().is_empty(), "{richtig}");
                }
                let JsonWert::Tafel(paare) = JsonLeser::lesen(br#"{"art": "crates-token", "projekt": 0, "wert": 123456789012345678901}"#).expect("JSON") else { panic!("Tafel") };
                let zahl = Schluesselbrief::aus(&paare, &liste);
                assert_eq!(zahl.projekt, "", "falsches projekt zählt als leer wie in Python");
                assert_eq!(zahl.broken(), form, "ein Wert, der kein Text ist, wird abgelehnt");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn platz_ziele_und_gleich_wie_python() {
                let wurzel = PathBuf::from("/w");
                let tresor = tresor(&wurzel, Vec::new());
                assert_eq!(Tresor::<Netzattrappe, Schluesselbund>::platz("", "admin-key"), "_:admin-key");
                assert_eq!(Tresor::<Netzattrappe, Schluesselbund>::platz("beispiel", "github-token"), "beispiel:github-token");
                let ziele = |projekt: &str, art: &str| tresor.ziele(projekt, art).into_iter().map(|(pfad, benutzer)| format!("{} {benutzer}", pfad.display())).collect::<Vec<_>>();
                assert_eq!(ziele("beispiel", "github-token"), ["/w/srv/freigabe/.config/freigabe/beispiel/github-token freigabe"]);
                assert_eq!(ziele("", "crates-token"), ["/w/srv/freigabe/.config/freigabe/crates-token freigabe"]);
                assert_eq!(ziele("beispiel", "admin-key"), ["/w/srv/freigabe/.config/freigabe/admin-key freigabe"]);
                assert_eq!(ziele("beispiel", "anthropic-key"), ["/w/srv/pruef/.config/pruef/projekte/beispiel/anthropic-key pruef"]);
                assert_eq!(ziele("", "anthropic-key"), ["/w/srv/pruef/.config/pruef/anthropic-key pruef", "/w/srv/seite/.config/pruef/anthropic-key seite"]);
                assert_eq!(Tresor::neu().ziele("", "admin-key")[0].0, Path::new(Ort::TRESOR).join("admin-key"));
                let gleich = Tresor::<Netzattrappe, Schluesselbund>::gleich;
                assert!(gleich("sk-ant-api03-Werft01|defXYZ", "sk-ant-api03-Werft01...defXYZ"));
                assert!(gleich("sk-ant-api03-Werft01|defXYZ", "sk-ant-api03…XYZ"));
                assert!(gleich("sk-ant-api03-Werft01|defXYZ", "sk-ant-api03-Werft01-mehr...ganz-anders-defXYZ"));
                for nein in ["sk-ant-api03-Werft01defXYZ", "...defXYZ", "sk-ant...", "sk-ant...a...defXYZ", "sk-ant-api03-Werft01...abcXYZ", "sk-ant-api04...defXYZ"] {
                    assert!(!gleich("sk-ant-api03-Werft01|defXYZ", nein), "{nein}");
                }
                assert!(!gleich("ohne-trenner", "ohne...trenner"));
            }

            #[test]
            fn standdatei_rundreise_byte_genau_mit_recht_0644() {
                let wurzel = werkstatt("rundreise");
                let datei = wurzel.join("srv/auftrag/tresor.json");
                fs::write(&datei, STAND).expect("schreiben");
                let tresor = tresor(&wurzel, Vec::new());
                tresor.schreiben(&tresor.stand()).expect("schreiben");
                assert_eq!(fs::read(&datei).expect("lesen"), STAND);
                assert_eq!(recht(&datei), 0o644);
                fs::write(&datei, b"[1, 2]").expect("kaputt");
                assert!(matches!(tresor.stand(), JsonWert::Tafel(paare) if paare.is_empty()));
                fs::remove_file(&datei).expect("weg");
                assert!(matches!(tresor.stand(), JsonWert::Tafel(paare) if paare.is_empty()));
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn vermerke_byte_genau_wie_python() {
                let wurzel = werkstatt("vermerke");
                fs::write(wurzel.join("srv/auftrag/tresor.json"), STAND).expect("schreiben");
                let tresor = tresor(
                    &wurzel,
                    vec![
                        Netzattrappe::antwort(200, b"{}"),
                        Netzattrappe::antwort(200, br#"{"login": "werft-bot"}"#),
                        Netzattrappe::antwort(200, br#"{"login": "werft-bot"}"#),
                        Netzattrappe::antwort(403, b"verboten"),
                        Netzattrappe::antwort(401, b"{}"),
                    ],
                );
                tresor.vermerken("", "anthropic-key", KI).expect("KI");
                tresor.vermerken("", "github-token", GITHUB).expect("GitHub");
                tresor.vermerken("beispiel", "github-token", GITHUB).expect("GitHub Projekt");
                tresor.vermerken("beispiel", "crates-token", CRATES).expect("crates");
                tresor.vermerken("", "admin-key", ADMIN).expect("Admin");
                tresor.nachpruefen("", "crates-token").expect("nachprüfen");
                let datei = wurzel.join("srv/auftrag/tresor.json");
                assert_eq!(String::from_utf8(fs::read(&datei).expect("lesen")).expect("UTF-8"), String::from_utf8(VERMERKT.to_vec()).expect("UTF-8"));
                assert_eq!(recht(&datei), 0o644);
                let gesuche = tresor.anfrage.gesuche();
                let adressen: Vec<&str> = gesuche.iter().map(|gesuch| gesuch.adresse.as_str()).collect();
                assert_eq!(
                    adressen,
                    [
                        "https://api.anthropic.com/v1/models?limit=1",
                        "https://api.github.com/user",
                        "https://api.github.com/user",
                        "https://github.com/Besitzer/beispiel.git/info/refs?service=git-receive-pack",
                        "https://api.anthropic.com/v1/organizations/api_keys?limit=1",
                    ]
                );
                assert!(gesuche.iter().all(|gesuch| gesuch.methode == "GET" && gesuch.zeit.as_secs() == 20));
                assert_eq!(gesuche[0].kopfwert("x-api-key"), Some(KI));
                assert_eq!(gesuche[0].kopfwert("anthropic-version"), Some("2023-06-01"));
                assert_eq!(gesuche[1].kopfwert("Authorization"), Some(format!("Bearer {GITHUB}").as_str()));
                assert_eq!(gesuche[1].kopfwert("User-Agent"), Some("tower-tresor"));
                assert_eq!(gesuche[1].kopfwert("Accept"), Some("application/vnd.github+json"));
                let basic = format!("Basic {}", crate::Secret::base64(format!("x-access-token:{GITHUB}").as_bytes()));
                assert_eq!(gesuche[3].kopfwert("Authorization"), Some(basic.as_str()));
                assert_eq!(gesuche[3].kopfwert("User-Agent"), Some("git/werft-tresor"));
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn pruefungen_bei_fehlern_im_netz_und_ohne_repo() {
                let wurzel = werkstatt("netzfehler");
                let tresor = tresor(&wurzel, vec![Netzattrappe::antwort(200, br#"{"login": ""}"#), Netzattrappe::antwort(200, br#"{"login": "bot"}"#), Netzattrappe::antwort(500, b"kaputt")]);
                assert_eq!(tresor.pruefen("", "github-token", GITHUB), (Some(false), "GitHub lehnt ab".into(), String::new()));
                let ohne = tresor.pruefen("ohne-repo", "github-token", GITHUB);
                assert_eq!(ohne.1, "angemeldet, darf aber nicht in None schreiben: im Token das Repo freigeben und Contents auf Read and write stellen");
                assert_eq!(tresor.pruefen("beispiel", "github-token", GITHUB), (Some(false), "GitHub lehnt den Token ab".into(), String::new()));
                assert_eq!(tresor.pruefen("", "anthropic-key", KI), (Some(false), "Anthropic lehnt ab (Code 0)".into(), String::new()));
                assert_eq!(tresor.anfrage.gesuche().len(), 4, "ohne Repo kein Gesuch an github.com");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn einlagern_legt_ab_vermerkt_und_loescht_jeden_brief() {
                let wurzel = werkstatt("einlagern");
                let briefe = [
                    brief(&wurzel, "1.json", &format!(r#"{{"art": "anthropic-key", "wert": "{KI}"}}"#)),
                    brief(&wurzel, "2.json", &format!(r#"{{"art": "crates-token", "projekt": "beispiel", "wert": "{CRATES}"}}"#)),
                    brief(&wurzel, "3.json", r#"{"art": "geheim", "wert": "zu kurz"}"#),
                    brief(&wurzel, "4.json", "kein json"),
                    brief(&wurzel, "5.json", "{}"),
                    brief(&wurzel, "6.json", r#"{"art": "admin-key", "nachpruefen": true}"#),
                ];
                let versteckt = brief(&wurzel, ".7.json", "{}");
                let tresor = tresor(&wurzel, vec![Netzattrappe::antwort(200, b"{}")]);
                assert_eq!(tresor.einlagern(), 0);
                assert!(briefe.iter().all(|pfad| !pfad.exists()), "jeder Brief ist gelöscht");
                assert!(versteckt.exists(), "Zwischendateien bleiben unberührt");
                for (datei, wert) in [("srv/pruef/.config/pruef/anthropic-key", KI), ("srv/seite/.config/pruef/anthropic-key", KI), ("srv/freigabe/.config/freigabe/beispiel/crates-token", CRATES)] {
                    let ziel = wurzel.join(datei);
                    assert_eq!(fs::read_to_string(&ziel).expect("abgelegt"), format!("{wert}\n"), "{datei}");
                    assert_eq!(recht(&ziel), 0o600, "{datei}");
                    assert_eq!(recht(ziel.parent().expect("Ordner")), 0o700, "{datei}");
                }
                assert_eq!(recht(&wurzel.join("srv/freigabe")), 0o700, "fehlende Ordner von oben nach unten mit 0700");
                let mut erwartet = Vec::new();
                for (ordner, kennung, gruppe) in [
                    (vec!["srv/pruef", "srv/pruef/.config", "srv/pruef/.config/pruef"], 1002, 2002),
                    (vec!["srv/seite/.config", "srv/seite/.config/pruef"], 1003, 2003),
                    (vec!["srv/freigabe", "srv/freigabe/.config", "srv/freigabe/.config/freigabe", "srv/freigabe/.config/freigabe/beispiel"], 1001, 2001),
                ] {
                    let (datei, letzter) = match kennung {
                        1002 => ("srv/pruef/.config/pruef/.anthropic-key.neu", "srv/pruef/.config/pruef"),
                        1003 => ("srv/seite/.config/pruef/.anthropic-key.neu", "srv/seite/.config/pruef"),
                        _ => ("srv/freigabe/.config/freigabe/beispiel/.crates-token.neu", "srv/freigabe/.config/freigabe/beispiel"),
                    };
                    assert!(ordner.last() == Some(&letzter));
                    erwartet.extend(ordner.into_iter().map(|teil| (wurzel.join(teil), kennung, gruppe)));
                    erwartet.push((wurzel.join(datei), kennung, gruppe));
                }
                assert_eq!(uebergaben(&tresor), erwartet);
                let stand = stand(&wurzel);
                assert_eq!(vermerk(&stand, "_:anthropic-key", "hinweis"), "\"sk-ant-api03-Werft01|defXYZ\"");
                assert_eq!(vermerk(&stand, "_:anthropic-key", "ok"), "true");
                assert_eq!(vermerk(&stand, "beispiel:crates-token", "ok"), "null");
                assert_eq!(vermerk(&stand, "_:admin-key", "pruefung"), "\"kein Schlüssel gespeichert\"");
                assert_eq!(tresor.anfrage.gesuche().len(), 1);
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn einlagern_ohne_benutzer_legt_nichts_ab_und_loescht_den_brief() {
                let wurzel = werkstatt("ohne-benutzer");
                fs::write(wurzel.join("etc/group"), "root:x:0:\n").expect("Gruppen");
                let pfad = brief(&wurzel, "1.json", &format!(r#"{{"art": "admin-key", "wert": "{ADMIN}"}}"#));
                let tresor = tresor(&wurzel, Vec::new());
                assert_eq!(tresor.einlagern(), 0);
                assert!(!pfad.exists());
                assert!(!wurzel.join("srv/freigabe").exists());
                assert!(uebergaben(&tresor).is_empty());
                assert!(!wurzel.join("srv/auftrag/tresor.json").exists(), "ohne Ablage kein Vermerk");
                let fehler = crate::Benutzerdatenbank::unter(&wurzel).besitzer("freigabe").expect_err("Gruppe fehlt");
                assert_eq!(fehler.kind(), std::io::ErrorKind::NotFound);
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn ablegen_ersetzt_atomar_und_folgt_keinem_link() {
                let wurzel = werkstatt("ablegen");
                let tresor = tresor(&wurzel, Vec::new());
                let ziel = wurzel.join("srv/freigabe/.config/freigabe/admin-key");
                tresor.ablegen(&ziel, "freigabe", "alt").expect("erstes");
                let fremd = wurzel.join("fremd");
                fs::write(&fremd, "unberührt").expect("fremd");
                std::os::unix::fs::symlink(&fremd, ziel.with_file_name(".admin-key.neu")).expect("Link");
                tresor.ablegen(&ziel, "freigabe", "neu").expect("zweites");
                assert_eq!(fs::read_to_string(&ziel).expect("lesen"), "neu\n");
                assert_eq!(fs::read_to_string(&fremd).expect("fremd"), "unberührt");
                let namen: Vec<String> = fs::read_dir(ziel.parent().expect("Ordner")).expect("lesen").map(|eintrag| eintrag.expect("Eintrag").file_name().to_string_lossy().into_owned()).collect();
                assert_eq!(namen, ["admin-key"]);
                assert!(tresor.ablegen(&ziel, "niemand", "x").is_err());
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn entfernen_raeumt_nur_abgemeldete_projekte() {
                let wurzel = werkstatt("entfernen");
                for ordner in ["srv/freigabe/.config/freigabe/alt-projekt", "srv/pruef/.config/pruef/projekte/alt-projekt", "srv/freigabe/.config/freigabe/beispiel"] {
                    fs::create_dir_all(wurzel.join(ordner)).expect("Ordner");
                }
                fs::write(wurzel.join("srv/auftrag/tresor.json"), STAND).expect("Stand");
                let tresor = tresor(&wurzel, Vec::new());
                let briefe = [
                    brief(&wurzel, "1.json", r#"{"art": "entfernen", "projekt": "alt-projekt"}"#),
                    brief(&wurzel, "2.json", r#"{"art": "entfernen", "projekt": "beispiel"}"#),
                    brief(&wurzel, "3.json", r#"{"art": "entfernen", "projekt": "../etc"}"#),
                ];
                let (code, protokoll) = mitschreiben(|| tresor.einlagern());
                assert_eq!(code, 0);
                assert!(briefe.iter().all(|pfad| !pfad.exists()));
                assert!(!wurzel.join("srv/freigabe/.config/freigabe/alt-projekt").exists());
                assert!(!wurzel.join("srv/pruef/.config/pruef/projekte/alt-projekt").exists());
                assert!(wurzel.join("srv/freigabe/.config/freigabe/beispiel").is_dir(), "angemeldetes Projekt bleibt");
                assert!(wurzel.join("etc/passwd").is_file());
                assert!(protokoll.contains("alt-projekt: 2 Schlüsselordner und 1 Vermerke entfernt"), "{protokoll}");
                assert!(protokoll.contains("Entfernen von beispiel abgelehnt: Das Projekt ist von der Liste genommen"), "{protokoll}");
                assert!(protokoll.contains("Entfernen von ../etc abgelehnt: Die Kennung ist gültig"), "{protokoll}");
                let gelesen = stand(&wurzel);
                assert!(gelesen.feld("alt-projekt:github-token").is_none());
                assert!(gelesen.feld("beispiel:crates-token").is_some());
                assert_eq!(recht(&wurzel.join("srv/auftrag/tresor.json")), 0o644);
                for (kennung, gut) in
                    [("a", true), ("a-1", true), (&"a".repeat(40) as &str, true), ("abc\n", true), (&"a".repeat(41), false), ("-a", false), ("A", false), ("", false), ("a/b", false), ("ä", false)]
                {
                    assert_eq!(Raeumer::gueltig(kennung), gut, "{kennung:?}");
                }
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn bestand_prueft_jeden_gespeicherten_schluessel() {
                let wurzel = werkstatt("bestand");
                for (datei, wert) in [("srv/pruef/.config/pruef/anthropic-key", format!("  {KI}\n\n")), ("srv/freigabe/.config/freigabe/beispiel/crates-token", CRATES.to_string())] {
                    let ziel = wurzel.join(datei);
                    fs::create_dir_all(ziel.parent().expect("Ordner")).expect("Ordner");
                    fs::write(ziel, wert).expect("Schlüssel");
                }
                let tresor = tresor(&wurzel, vec![Netzattrappe::antwort(200, b"{}")]);
                assert_eq!(tresor.bestand(), 0);
                let gelesen = stand(&wurzel);
                let JsonWert::Tafel(paare) = &gelesen else { panic!("Tafel") };
                assert_eq!(paare.iter().map(|(platz, _)| platz.as_str()).collect::<Vec<_>>(), ["_:anthropic-key", "beispiel:crates-token"]);
                assert_eq!(vermerk(&gelesen, "_:anthropic-key", "hinweis"), "\"sk-ant-api03-Werft01|defXYZ\"", "Wert ohne Leerraum wie strip()");
                assert_eq!(tresor.anfrage.gesuche()[0].kopfwert("x-api-key"), Some(KI));
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn schluessel_erscheinen_nie_im_protokoll() {
                let wurzel = werkstatt("protokoll");
                brief(&wurzel, "1.json", &format!(r#"{{"art": "crates-token", "wert": "{OHNE_PRAEFIX}"}}"#));
                brief(&wurzel, "2.json", &format!(r#"{{"art": "github-token", "projekt": "beispiel", "wert": "{GITHUB}"}}"#));
                let tresor = tresor(&wurzel, vec![Netzattrappe::antwort(200, br#"{"login": "bot"}"#), Netzattrappe::antwort(200, b"")]);
                let (code, protokoll) = mitschreiben(|| tresor.einlagern());
                assert_eq!(code, 0);
                assert!(protokoll.contains("_:crates-token: liegt drin"), "das Protokoll wurde geschrieben: {protokoll}");
                assert!(protokoll.contains("beispiel:github-token: funktioniert, darf schreiben"), "{protokoll}");
                let basic = crate::Secret::base64(format!("x-access-token:{GITHUB}").as_bytes());
                for geheim in [OHNE_PRAEFIX, GITHUB, basic.as_str(), &OHNE_PRAEFIX[..20]] {
                    assert!(!protokoll.contains(geheim), "{geheim} im Protokoll: {protokoll}");
                }
                assert_eq!(fs::read_to_string(wurzel.join("srv/freigabe/.config/freigabe/crates-token")).expect("abgelegt"), format!("{OHNE_PRAEFIX}\n"));
                let roh = Log::roh("Tresor", "vermerkt", &[("wo", OHNE_PRAEFIX)]);
                assert!(roh.zeile().contains(OHNE_PRAEFIX), "Gegenprobe: ungereinigt stünde der Schlüssel in der Zeile");
                assert!(!roh.broken().is_empty(), "Gegenprobe: die Regel des Protokolls erkennt den Schlüssel");
                let (_, gegenprobe) = mitschreiben(|| Tresor::<Netzattrappe, Schluesselbund>::log("vermerkt", &[("wo", OHNE_PRAEFIX)]));
                assert!(!gegenprobe.contains(OHNE_PRAEFIX) && gegenprobe.contains("wo=***"), "{gegenprobe}");
                let ungesehen = "Ungesehen0123456789abcdefQQ";
                let (_, leck) = mitschreiben(|| Tresor::<Netzattrappe, Schluesselbund>::log("vermerkt", &[("wo", ungesehen)]));
                assert!(leck.contains(ungesehen), "Gegenprobe: ohne Log::verbergen fände die Mitschrift den Schlüssel: {leck}");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn werft_kennt_tresor_und_tresor_bestand() {
                assert!(Werft.broken().is_empty());
                assert!(Werft::suchen("tresor").is_some());
                assert!(Werft::suchen("tresor-bestand").is_some());
                assert!(Werft::suchen("tresorbestand").is_some());
                assert_eq!(Werft::ausfuehren(&["tresor".into(), "x".into()], &mut Vec::new()).expect("Befehl"), Err(TresorBefehl::EINLAGERN.to_string()));
                assert_eq!(Werft::ausfuehren(&["tresor-bestand".into(), "x".into()], &mut Vec::new()).expect("Befehl"), Err(TresorBefehl::BESTAND.to_string()));
                assert!(Brief::lesen(PathBuf::from("/gibt/es/nicht.json")).inhalt.is_err());
            }
        }

        mod betrieb {
            use std::{
                cell::RefCell,
                fs,
                os::unix::fs::{PermissionsExt, symlink},
                path::{Path, PathBuf},
                time::{Duration, SystemTime},
            };

            use crate::{
                Ausgabe, Befehl, Console, Einstellungen, Fehlschlag, Foundation, JsonLeser, JsonSchreiber, JsonWert, Part, Prozess, Prozesse, Startpaket, StartpaketBefehl, Tier, Tower, Uhr, Werft,
                fundament::tests::{Netzattrappe, fundament::mitschreiben},
            };

            const ANTWORTEN: &[u8] = include_bytes!("../tests/beispiele/console-antworten.json");
            const ERWARTET: &[u8] = include_bytes!("../tests/beispiele/console.json");
            const ADRESSEN: &str = include_str!("../tests/beispiele/console-adressen.txt");
            const SETTINGS: &[u8] = include_bytes!("../tests/beispiele/startpaket-settings.json");
            const VORSPANN: &str = include_str!("../tests/beispiele/startpaket-vorspann.md");
            const JETZT: f64 = 1_796_807_730.25;
            const SCHLUESSEL: &str = "sk-ant-admin01-Console0123456789abcdef";
            const TRESOR: &str = r#"{"_:anthropic-key": {"hinweis": "sk-ant-api03-Werft012345|0123456789abcdefXYZ"}}"#;
            const HERKUNFT: &str = "/Users/jemand/Desktop/claude";

            fn recht(pfad: &Path) -> u32 {
                fs::metadata(pfad).expect("Metadaten").permissions().mode() & 0o777
            }

            fn aufbauen(name: &str, antworten: Vec<Result<crate::Antwort, crate::Netzfehler>>) -> (PathBuf, Console<Netzattrappe>) {
                let wurzel = crate::fundament::tests::ordner(&format!("console-{name}"));
                fs::create_dir_all(wurzel.join("srv/auftrag")).expect("Ordner");
                fs::write(wurzel.join("srv/auftrag/tresor.json"), TRESOR).expect("Tresor");
                let console = Console::mit(SCHLUESSEL, wurzel.clone(), Netzattrappe::mit(antworten), || JETZT);
                (wurzel, console)
            }

            fn antworten() -> Vec<Result<crate::Antwort, crate::Netzfehler>> {
                let JsonWert::Liste(seiten) = JsonLeser::lesen(ANTWORTEN).expect("Antworten") else { panic!("Liste") };
                seiten.iter().map(|seite| Netzattrappe::antwort(200, JsonSchreiber::ZEILE.text(seite).as_bytes())).collect()
            }

            #[test]
            fn console_summiert_seitenweise_byte_genau_wie_python() {
                let (wurzel, console) = aufbauen("python", antworten());
                let (code, protokoll) = mitschreiben(|| console.abfragen());
                assert_eq!(code, Ok(0));
                let ziel = wurzel.join("srv/auftrag/console.json");
                assert_eq!(String::from_utf8_lossy(&fs::read(&ziel).expect("console.json")), String::from_utf8_lossy(ERWARTET));
                assert_eq!(recht(&ziel), 0o644);
                let gesuche = console.anfrage.gesuche();
                let adressen: Vec<&str> = gesuche.iter().map(|gesuch| gesuch.adresse.as_str()).collect();
                assert_eq!(adressen, ADRESSEN.lines().collect::<Vec<_>>(), "Seitenwechsel, Gruppen und Monatsgrenzen wie Python");
                for gesuch in &gesuche {
                    assert_eq!(gesuch.methode, "GET");
                    assert_eq!(gesuch.kopfwert("x-api-key"), Some(SCHLUESSEL));
                    assert_eq!(gesuch.kopfwert("anthropic-version"), Some("2023-06-01"));
                    assert_eq!(gesuch.kopfwert("anthropic-beta"), Some("analytics-usage-cost-2026-08-24"));
                    assert_eq!(gesuch.zeit, Duration::from_secs(30));
                }
                assert!(!protokoll.contains(SCHLUESSEL), "kein Schlüssel im Protokoll: {protokoll}");
                assert!(protokoll.contains("abfragen") && protokoll.contains("console.json"), "{protokoll}");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn console_fragt_nie_mehr_als_30_tage_auf_einmal_ab() {
                let antwort = || Netzattrappe::antwort(200, br#"{"data": [{"cost": {"amount": 100, "requests": 1}}], "has_more": false}"#);
                let (anfang, ende) = (1_792_224_000, 1_794_906_000);
                let (wurzel, console) = aufbauen("spanne", vec![antwort(), antwort(), antwort()]);
                let (summen, _) = console.kosten(anfang, ende, None).expect("kosten");
                let gesuche = console.anfrage.gesuche();
                assert_eq!(gesuche.len(), 2, "31 Tage und eine Stunde brauchen zwei Abfragen");
                let spanne = Console::<Netzattrappe>::SPANNE;
                let zeitraum = |von: i64, bis: i64| format!("starting_at={}&ending_at={}&", Uhr::utc_text(von).replace(':', "%3A"), Uhr::utc_text(bis).replace(':', "%3A"));
                assert!(gesuche[0].adresse.contains(&zeitraum(anfang, anfang + spanne)), "{}", gesuche[0].adresse);
                assert!(gesuche[1].adresse.contains(&zeitraum(anfang + spanne, ende)), "{}", gesuche[1].adresse);
                assert_eq!(summen.len(), 1);
                assert_eq!((summen[0].1, summen[0].2), (2.0, 2), "die Stücke werden zusammengezählt");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
                let (wurzel, console) = aufbauen("spanne-knapp", vec![antwort(), antwort()]);
                console.kosten(anfang, anfang + Console::<Netzattrappe>::SPANNE, None).expect("kosten");
                assert_eq!(console.anfrage.gesuche().len(), 1, "genau 30 Tage bleiben eine Abfrage");
                console.kosten(ende, anfang, None).expect("leer");
                assert_eq!(console.anfrage.gesuche().len(), 1, "ohne Zeitraum keine Abfrage");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn console_schreibt_fehler_wie_python() {
                let lang = format!("{}ENDE", "x".repeat(200));
                let (wurzel, console) = aufbauen("fehler", vec![Netzattrappe::antwort(403, lang.as_bytes())]);
                assert_eq!(console.abfragen(), Ok(0));
                let erwartet = format!("{{\n \"zeit\": 1796807730.25,\n \"fehler\": \"Console antwortet mit Code 403: {}\"\n}}", "x".repeat(200));
                assert_eq!(fs::read_to_string(wurzel.join("srv/auftrag/console.json")).expect("console.json"), erwartet);
                let ohne_weiter = Netzattrappe::antwort(200, br#"{"has_more": true, "data": []}"#);
                fs::remove_dir_all(&wurzel).expect("aufräumen");
                let (wurzel, console) = aufbauen("ohne-weiter", vec![ohne_weiter]);
                assert_eq!(console.abfragen(), Ok(0));
                let stand = JsonLeser::lesen(&fs::read(wurzel.join("srv/auftrag/console.json")).expect("console.json")).expect("JSON");
                assert!(matches!(stand.feld("fehler"), Some(JsonWert::Text(text)) if text.contains("next_page")), "keine Endlosschleife");
                assert_eq!(console.anfrage.gesuche().len(), 1);
                fs::remove_dir_all(&wurzel).expect("aufräumen");
                for (inhalt, teil) in [(&b"[1]"[..], "keine Tafel"), (b"{kaputt", "kein JSON"), (br#"{"data": {"a": 1}}"#, "keine Liste"), (br#"{"data": [{"cost": {"amount": "abc"}}]}"#, "float")] {
                    let (wurzel, console) = aufbauen("kaputt", vec![Netzattrappe::antwort(200, inhalt)]);
                    assert_eq!(console.abfragen(), Ok(0));
                    let stand = JsonLeser::lesen(&fs::read(wurzel.join("srv/auftrag/console.json")).expect("console.json")).expect("JSON");
                    assert!(matches!(stand.feld("fehler"), Some(JsonWert::Text(text)) if text.contains(teil)), "{teil}: {}", JsonSchreiber::ZEILE.text(&stand));
                    fs::remove_dir_all(&wurzel).expect("aufräumen");
                }
            }

            #[test]
            fn uhr_rechnet_berliner_monatsgrenzen_wie_zoneinfo() {
                let faelle = [
                    ((2026, 12, 1), "2026-11-30T23:00:00Z"),
                    ((2026, 7, 1), "2026-06-30T22:00:00Z"),
                    ((2026, 3, 29), "2026-03-28T23:00:00Z"),
                    ((2026, 3, 30), "2026-03-29T22:00:00Z"),
                    ((2026, 10, 25), "2026-10-24T22:00:00Z"),
                    ((2026, 10, 26), "2026-10-25T23:00:00Z"),
                    ((1970, 1, 1), "1969-12-31T23:00:00Z"),
                ];
                for ((jahr, monat, tag), erwartet) in faelle {
                    assert_eq!(Uhr::utc_text(Uhr::mitternacht(Uhr::tage(jahr, monat, tag))), erwartet, "{jahr}-{monat}-{tag}");
                }
                assert_eq!(Uhr::utc_text(0), "1970-01-01T00:00:00Z");
                assert_eq!(Uhr::utc_text(i64::MAX), "9999-12-31T23:59:59Z");
                assert_eq!(Uhr::utc_text(Uhr::mitternacht(i64::MIN)), "0001-01-01T00:00:00Z");
            }

            fn paket(name: &str) -> (PathBuf, PathBuf, PathBuf) {
                let wurzel = crate::fundament::tests::ordner(&format!("startpaket-{name}"));
                let quelle = wurzel.join("quelle");
                let heim = wurzel.join("heim");
                let dateien: Vec<(&str, Vec<u8>)> = vec![
                    ("CLAUDE.md", format!("# Gesetze\n\nDas Startpaket liegt zentral unter `{HERKUNFT}/`. Lies `{HERKUNFT}/STARTUP.md`.\n").into_bytes()),
                    ("starter/app.js", format!("class App {{}} // {HERKUNFT}\n").into_bytes()),
                    (".claude/hooks/design-guard.sh", format!("export LANG=en_US.UTF-8\n{HERKUNFT}/x\n").into_bytes()),
                    ("neues-projekt.sh", b"echo ok\n".to_vec()),
                    ("bild.png", format!("\u{89}PNG {HERKUNFT}").into_bytes()),
                    ("kaputt.md", b"\xff\xfe nicht utf8\n".to_vec()),
                    ("tasks/lessons.md", b"# Lessons\n".to_vec()),
                    ("target/debug/x", b"weg".to_vec()),
                    ("node_modules/a.js", b"weg".to_vec()),
                    (".git/HEAD", b"weg".to_vec()),
                    (".venv/bin/python", b"weg".to_vec()),
                    ("server-python/__pycache__/x.pyc", b"weg".to_vec()),
                    ("server-python/.DS_Store", b"weg".to_vec()),
                    ("server-python/daten.db", b"weg".to_vec()),
                    ("server-python/daten.sqlite3-wal", b"weg".to_vec()),
                    ("server-python/main.py", b"print(1)\n".to_vec()),
                ];
                for (datei, inhalt) in &dateien {
                    let ziel = quelle.join(datei);
                    fs::create_dir_all(ziel.parent().expect("Ordner")).expect("Ordner");
                    fs::write(&ziel, inhalt).expect("schreiben");
                }
                symlink("/etc/passwd", quelle.join("verweis.md")).expect("Verweis");
                fs::create_dir_all(heim.join("claude")).expect("altes Paket");
                fs::write(heim.join("claude/alt.txt"), "alt").expect("alt");
                (wurzel, quelle, heim)
            }

            #[test]
            fn startpaket_kopiert_ersetzt_setzt_rechte_und_tauscht_aus() {
                let (wurzel, quelle, heim) = paket("voll");
                let alt = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
                fs::File::options().write(true).open(quelle.join("tasks/lessons.md")).expect("öffnen").set_modified(alt).expect("Zeit");
                let mut aus = Vec::new();
                let (code, protokoll) = mitschreiben(|| Startpaket::mit(quelle.clone(), heim.clone(), || true).einrichten(&mut aus));
                assert_eq!(code, Ok(0));
                assert_eq!(String::from_utf8_lossy(&aus), "Startpaket eingerichtet: 8 Dateien, Gesetze und Riegel für die KI aktiv\n");
                assert!(protokoll.contains("einrichten") && protokoll.contains("8 Dateien"), "{protokoll}");
                let ziel = heim.join("claude");
                let ziel_text = ziel.to_string_lossy().into_owned();
                let lesen = |datei: &str| fs::read(ziel.join(datei)).unwrap_or_else(|fehler| panic!("{datei}: {fehler}"));
                let gesetze = format!("# Gesetze\n\nDas Startpaket liegt zentral unter `{ziel_text}/`. Lies `{ziel_text}/STARTUP.md`.\n");
                assert_eq!(String::from_utf8_lossy(&lesen("CLAUDE.md")), gesetze);
                assert_eq!(String::from_utf8_lossy(&lesen("starter/app.js")), format!("class App {{}} // {ziel_text}\n"));
                assert_eq!(String::from_utf8_lossy(&lesen(".claude/hooks/design-guard.sh")), format!("export LANG=C.UTF-8\n{ziel_text}/x\n"));
                assert_eq!(lesen("bild.png"), format!("\u{89}PNG {HERKUNFT}").into_bytes(), "Bilder bleiben unverändert");
                assert_eq!(lesen("kaputt.md"), b"\xff\xfe nicht utf8\n", "ohne Treffer bleiben die Bytes unverändert");
                assert_eq!(lesen("server-python/main.py"), b"print(1)\n");
                for weg in [
                    "target",
                    "node_modules",
                    ".git",
                    ".venv",
                    "server-python/__pycache__",
                    "server-python/.DS_Store",
                    "server-python/daten.db",
                    "server-python/daten.sqlite3-wal",
                    "verweis.md",
                    "alt.txt",
                ] {
                    assert!(fs::symlink_metadata(ziel.join(weg)).is_err(), "{weg} darf nicht im Paket stehen");
                }
                for (pfad, soll) in
                    [("", 0o755), ("starter", 0o755), (".claude/hooks", 0o755), ("neues-projekt.sh", 0o755), (".claude/hooks/design-guard.sh", 0o755), ("CLAUDE.md", 0o644), ("bild.png", 0o644)]
                {
                    assert_eq!(recht(&ziel.join(pfad)), soll, "{pfad}");
                }
                assert_eq!(fs::metadata(ziel.join("tasks/lessons.md")).expect("Zeit").modified().expect("Zeit"), alt, "Zeiten bleiben wie bei copy2");
                assert!(!heim.join("claude.neu").exists() && !heim.join("claude.alt").exists());
                let konfig = heim.join(".claude");
                assert_eq!(fs::read_to_string(konfig.join("CLAUDE.md")).expect("CLAUDE.md"), format!("{VORSPANN}{gesetze}"));
                assert_eq!(fs::read(konfig.join("settings.json")).expect("settings.json"), JsonSchreiber::DATEI.text(&Startpaket::riegel(&ziel)).into_bytes());
                assert_eq!(recht(&konfig.join("CLAUDE.md")), 0o644);
                assert_eq!(recht(&konfig.join("settings.json")), 0o644);
                assert!(!konfig.join("settings.json.neu").exists());
                assert_eq!(Startpaket::mit(quelle.clone(), heim.clone(), || true).einrichten(&mut Vec::new()), Ok(0), "zweiter Lauf tauscht wieder aus");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn startpaket_settings_und_vorspann_byte_genau_wie_python() {
                assert_eq!(JsonSchreiber::DATEI.text(&Startpaket::riegel(Path::new("/srv/pruef/claude"))).as_bytes(), SETTINGS);
                assert_eq!(Startpaket::TOWER, VORSPANN);
                assert_eq!(Startpaket::neu(PathBuf::from("/x")).ziel(), Path::new("/srv/pruef/claude"));
                assert_eq!(Startpaket::neu(PathBuf::from("/x")).konfig(), Path::new("/srv/pruef/.claude"));
            }

            #[test]
            fn startpaket_verlangt_root_mit_gegenprobe() {
                let (wurzel, quelle, heim) = paket("root");
                let mut aus = Vec::new();
                assert_eq!(Startpaket::mit(quelle.clone(), heim.clone(), || false).einrichten(&mut aus), Ok(2));
                assert_eq!(String::from_utf8_lossy(&aus), "Das Einrichten läuft als root, damit die KI ihre Gesetze nicht ändern kann\n");
                assert!(heim.join("claude/alt.txt").exists() && !heim.join(".claude").exists(), "ohne root bleibt alles unberührt");
                assert_eq!(Startpaket::mit(quelle.clone(), heim.clone(), || true).einrichten(&mut Vec::new()), Ok(0), "Gegenprobe als root");
                fs::remove_file(quelle.join("starter/app.js")).expect("löschen");
                let mut aus = Vec::new();
                assert_eq!(Startpaket::mit(quelle, heim, || true).einrichten(&mut aus), Ok(2));
                assert_eq!(String::from_utf8_lossy(&aus), "Die Quelle ist ein Startpaket mit CLAUDE.md, starter/ und Riegeln\n");
                assert_eq!(Startpaket::effektiv("Name:\tx\nUid:\t1000\t0\t0\t0\n"), Some(0));
                assert_eq!(Startpaket::effektiv("Uid:\t0\t1000\t0\t0\n"), Some(1000));
                assert_eq!(Startpaket::effektiv("Gid:\t0\t0\n"), None);
                let id = Befehl::neu(["id", "-u"]).ausfuehren(&Prozesse).expect("id");
                assert_eq!(Startpaket::als_root(), id == "0");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn startpaket_herkunft_wie_python_regex() {
                assert_eq!(Startpaket::herkunft("liegt zentral unter `/a/b/`"), "/a/b");
                assert_eq!(Startpaket::herkunft("liegt zentral unter `` dann liegt zentral unter `/c`"), "/c");
                assert_eq!(Startpaket::herkunft("liegt zentral unter `/offen"), "");
                assert_eq!(Startpaket::herkunft("liegt zentral unter `/`"), "");
                assert_eq!(Startpaket::herkunft("nichts"), "");
                assert_eq!(Startpaket::herkunft("liegt zentral unter `/zwei\nzeilen`"), "/zwei\nzeilen");
            }

            #[test]
            fn werft_kennt_startpaket() {
                assert!(Werft.broken().is_empty());
                assert!(Werft::suchen("startpaket").is_some());
                assert_eq!(Werft::ausfuehren(&["startpaket".into(), "x".into()], &mut Vec::new()).expect("Befehl"), Err(StartpaketBefehl::USAGE.to_string()));
            }

            struct Schaltpult {
                aufrufe: RefCell<Vec<Vec<String>>>,
                kaputt: bool,
            }

            impl Part for Schaltpult {
                type Level = Tier<1>;
                const NAME: &'static str = "Schaltpult";
            }

            impl Foundation for Schaltpult {}

            impl Prozess for Schaltpult {
                fn starten(&self, befehl: &Befehl) -> Result<Ausgabe, Fehlschlag> {
                    let teile: Vec<String> = befehl.argumente.iter().map(|teil| teil.to_string_lossy().into_owned()).collect();
                    self.aufrufe.borrow_mut().push(teile.clone());
                    assert_eq!(befehl.zeit, Duration::from_secs(5));
                    if self.kaputt {
                        return Err(Fehlschlag::Start { kopf: befehl.kopf(), grund: "fehlt".into() });
                    }
                    let (code, aus) = match (teile[0].as_str(), teile.get(1).map(String::as_str)) {
                        ("df", _) => (0, "1B-blocks        Avail\n1000000 400000\n  2000000   900000\n"),
                        ("systemctl", Some("is-active")) => (3, "active\ninactive\nactive\n"),
                        ("systemctl", Some("show")) => (0, "@1796810000.5\n"),
                        ("ps", _) => (
                            0,
                            "  120 claude -p --model opus --rest /srv/pruef/ki/werft-1/src\n  300 claude -p --model opus /srv/pruef/ki/werft-1\n abc cargo test --all\n5 /usr/bin/python3 /opt/strecke/strecke.py lauf\n7 bash\n9 claude -p --model -- x\n",
                        ),
                        _ => (1, ""),
                    };
                    Ok(Ausgabe { code, aus: aus.into(), fehler: String::new() })
                }
            }

            fn rechner(name: &str) -> PathBuf {
                let wurzel = crate::fundament::tests::ordner(&format!("tower-{name}"));
                for (datei, inhalt) in [
                    ("proc/meminfo", "MemTotal:       16000000 kB\nMemFree:         1000 kB\nMemAvailable:    8000000 kB\nHugePages_Total:       0\n"),
                    ("proc/uptime", "12345.67 54321.00\n"),
                    ("proc/loadavg", "0.52 0.40 0.33 1/234 5678\n"),
                    ("sys/devices/system/cpu/online", "0-3,6\n"),
                    ("sys/class/hwmon/hwmon1/name", "nvme\n"),
                    ("sys/class/hwmon/hwmon1/temp1_input", "30000\n"),
                    ("sys/class/hwmon/hwmon10/name", "coretemp\n"),
                    ("sys/class/hwmon/hwmon10/temp1_input", "kaputt\n"),
                    ("sys/class/hwmon/hwmon2/name", "k10temp\n"),
                    ("sys/class/hwmon/hwmon2/temp1_input", "45250\n"),
                ] {
                    let ziel = wurzel.join(datei);
                    fs::create_dir_all(ziel.parent().expect("Ordner")).expect("Ordner");
                    fs::write(ziel, inhalt).expect("schreiben");
                }
                wurzel
            }

            fn einstellungen() -> Einstellungen {
                let mut einstellungen = Einstellungen::standard();
                let JsonWert::Tafel(paare) = JsonLeser::lesen(br#"{"dienste": [["extra.service", "Extra"], ["kaputt"]]}"#).expect("JSON") else { panic!("Tafel") };
                einstellungen.mischen(paare);
                einstellungen
            }

            #[test]
            fn tower_liest_zahlen_dienste_arbeit_und_naechsten_lauf() {
                let wurzel = rechner("voll");
                let tower = Tower::mit(wurzel.clone(), &einstellungen(), Schaltpult { aufrufe: RefCell::new(Vec::new()), kaputt: false });
                assert_eq!(
                    JsonSchreiber::ZEILE.text(&tower.zahlen().expect("Zahlen")),
                    r#"{"laeuft": 12345.67, "last": "0.52", "kerne": 5, "ram_frei": 8192000000, "ram_gesamt": 16384000000, "daten_frei": 400000, "daten_gesamt": 1000000, "ssd_frei": 900000, "ssd_gesamt": 2000000, "temp": 45.25}"#
                );
                let df = tower.prozess.aufrufe.borrow()[0].clone();
                assert_eq!(df[..3], ["df", "-B1", "--output=size,avail"]);
                assert_eq!(df[3..], [wurzel.join("srv").to_string_lossy().into_owned(), format!("{}/", wurzel.to_string_lossy())]);
                let dienste = JsonSchreiber::ZEILE.text(&tower.dienste());
                assert_eq!(
                    dienste,
                    r#"[["Prüfstrecke", "active"], ["Nacharbeit", "inactive"], ["Briefträger", "active"], ["Tresor", "unbekannt"], ["Console-Abfrage", "unbekannt"], ["Diese Seite", "unbekannt"], ["Selbst-Update", "unbekannt"], ["Vorschau", "unbekannt"], ["Extra", "unbekannt"]]"#
                );
                assert_eq!(tower.prozess.aufrufe.borrow()[1].last().cloned(), Some("extra.service".to_string()));
                assert_eq!(
                    JsonSchreiber::ZEILE.text(&tower.arbeit()),
                    r#"[{"was": "KI Opus arbeitet in der Kopie werft-1", "sekunden": 300}, {"was": "Tests laufen", "sekunden": 0}, {"was": "Prüflauf aller Projekte", "sekunden": 5}, {"was": "KI  arbeitet", "sekunden": 9}]"#
                );
                assert_eq!(tower.prozess.aufrufe.borrow()[2].clone(), ["ps", "-u", "pruef", "-o", "etimes=,args="]);
                assert_eq!(tower.naechster_lauf(), Some(1_796_810_000.5));
                assert_eq!(tower.prozess.aufrufe.borrow()[3].clone(), ["systemctl", "show", "pruef-lauf.timer", "-p", "NextElapseUSecRealtime", "--value", "--timestamp=unix"]);
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn tower_bleibt_bei_fehlern_stehen_ohne_absturz() {
                let wurzel = rechner("kaputt");
                let tower = Tower::mit(wurzel.clone(), &Einstellungen::standard(), Schaltpult { aufrufe: RefCell::new(Vec::new()), kaputt: true });
                assert_eq!(JsonSchreiber::ZEILE.text(&tower.dienste()).matches("unbekannt").count(), 8);
                assert_eq!(JsonSchreiber::ZEILE.text(&tower.arbeit()), "[]");
                assert_eq!(tower.naechster_lauf(), None);
                assert!(tower.zahlen().is_err(), "df scheitert wie disk_usage");
                fs::write(wurzel.join("proc/meminfo"), "MemTotal: viel kB\n").expect("schreiben");
                assert!(tower.zahlen().expect_err("meminfo").contains("meminfo"));
                fs::remove_dir_all(wurzel.join("sys/class/hwmon")).expect("löschen");
                assert_eq!(tower.temperatur(), None);
                assert_eq!(Tower::<Schaltpult>::zeitpunkt("n/a"), None);
                assert_eq!(Tower::<Schaltpult>::zeitpunkt("1.2.3"), None);
                assert_eq!(Tower::<Schaltpult>::zeitpunkt(""), None);
                assert_eq!(Tower::<Schaltpult>::zeitpunkt("@0\n"), Some(0.0));
                assert_eq!(Tower::neu().wurzel, Path::new("/"));
                assert!(Tower::neu().dienste.len() >= Tower::<Schaltpult>::DIENSTE.len(), "feste Liste plus Einstellungen");
                assert_eq!(Console::neu("").wurzel, Path::new("/"));
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }
        }

        mod freigabe {
            use std::{
                cell::RefCell,
                collections::VecDeque,
                fs,
                path::{Path, PathBuf},
                rc::Rc,
                time::Duration,
            };

            use crate::{
                Aenderung, Ampel, Antwort, Ausgabe, Befehl, Brief, Dice, Einstellungen, Entscheidung, Fassung, Fehlschlag, Foundation, Freigabe, FreigabeBefehl, Freigabebrief, Gesuch, JsonLeser,
                JsonWert, Netzfehler, Ort, Part, Projektliste, Prozess, Stand, Tagebuch, Tier, Werft,
            };

            const LISTE: &str = r#"{"projekte": {"demo": {"titel": "Demo", "github": "beispiel/demo"}, "ohne": {"titel": "Ohne Repo"}}}"#;
            const CARGO: &str = "[workspace]\nmembers = [\"crates/*\"]\n\n[package]\nname = \"demo\"\nversion = \"0.4.9\"\n\n[dependencies]\nkern = { path = \"crates/kern\", version = \"0.4.9\" }\nfremd = { version = \"0.4.9\" }\n";
            const KERN: &str = "[package]\nname = \"kern\"\nversion = \"0.4.9\"\n\n[dependencies]\n";
            const SPERRE: &str = "[[package]]\nname = \"demo\"\nversion = \"0.4.9\"\n\n[[package]]\nname = \"kern\"\nversion = \"0.4.9\"\n\n[[package]]\nname = \"fremd\"\nversion = \"0.4.9\"\n";
            const CHRONIK: &str = "# Chronik\n\n## 0.4.9 (2026-12-01)\n\n- alt\n";
            const PUNKTE: &str = "Kopf\n- Erster Punkt\n  - eingerückt\n- Zweiter Punkt mit Ümlaut\n";
            const BERICHT: &str = "demo-20261209-101010";
            const JETZT: f64 = 1_796_807_730.5;

            type Aufrufe = Rc<RefCell<Vec<(Vec<String>, Option<String>)>>>;
            type Antworten = Rc<RefCell<VecDeque<(&'static str, u16, String)>>>;

            #[derive(Clone)]
            struct Werkstatt {
                aufrufe: Aufrufe,
            }

            impl Part for Werkstatt {
                type Level = Tier<1>;
                const NAME: &'static str = "Werkstatt";
            }

            impl Foundation for Werkstatt {}

            impl Prozess for Werkstatt {
                fn starten(&self, befehl: &Befehl) -> Result<Ausgabe, Fehlschlag> {
                    let teile: Vec<String> = befehl.argumente.iter().map(|teil| teil.to_string_lossy().into_owned()).collect();
                    let token = befehl.umgebung.as_ref().and_then(|umgebung| umgebung.iter().find(|(name, _)| name == "CARGO_REGISTRY_TOKEN").map(|(_, wert)| wert.to_string_lossy().into_owned()));
                    self.aufrufe.borrow_mut().push((teile.clone(), token));
                    let hat = |wort: &str| teile.iter().any(|teil| teil == wort);
                    if hat("clone") {
                        let ziel = PathBuf::from(teile.last().expect("Ziel"));
                        fs::create_dir_all(ziel.join(".git")).expect("Ordner");
                        fs::create_dir_all(ziel.join("crates/kern")).expect("Ordner");
                        for (datei, text) in [("Cargo.toml", CARGO), ("crates/kern/Cargo.toml", KERN), ("Cargo.lock", SPERRE), ("CHANGELOG.md", CHRONIK)] {
                            fs::write(ziel.join(datei), text).expect("Datei");
                        }
                    }
                    if hat("archive") {
                        let ziel = teile.iter().skip_while(|teil| *teil != "-o").nth(1).expect("Ziel");
                        fs::write(ziel, b"tar").expect("Archiv");
                    }
                    let aus = if hat("rev-parse") {
                        "abc1234\n"
                    } else if hat("--name-only") {
                        "src/lib.rs\n"
                    } else if hat("--list") {
                        "Cargo.toml\n.cargo_vcs_info.json\nsrc/lib.rs\n"
                    } else {
                        ""
                    };
                    Ok(Ausgabe { code: 0, aus: aus.into(), fehler: String::new() })
                }
            }

            #[derive(Clone)]
            struct Postamt {
                antworten: Antworten,
                gesuche: Rc<RefCell<Vec<Gesuch>>>,
            }

            impl Part for Postamt {
                type Level = Tier<1>;
                const NAME: &'static str = "Postamt";
            }

            impl Foundation for Postamt {}

            impl crate::Anfrage for Postamt {
                fn senden(&self, gesuch: &Gesuch) -> Result<Antwort, Netzfehler> {
                    self.gesuche.borrow_mut().push(gesuch.clone());
                    let mut antworten = self.antworten.borrow_mut();
                    match antworten.front() {
                        Some((schluessel, _, _)) if gesuch.wo().contains(schluessel) => {
                            let (_, code, inhalt) = antworten.pop_front().expect("Antwort");
                            Ok(Antwort { code, inhalt: inhalt.into_bytes() })
                        }
                        _ => Err(Netzfehler::Verbindung { wo: gesuch.wo(), grund: "keine Antwort vorbereitet".into() }),
                    }
                }
            }

            impl Postamt {
                fn bereit(&self, antworten: &[(&'static str, u16, &str)]) {
                    self.antworten.borrow_mut().extend(antworten.iter().map(|(schluessel, code, inhalt)| (*schluessel, *code, (*inhalt).to_string())));
                }

                fn gesendet(&self) -> Vec<(String, String)> {
                    self.gesuche.borrow_mut().drain(..).map(|gesuch| (gesuch.wo(), String::from_utf8_lossy(gesuch.inhalt.as_deref().unwrap_or_default()).into_owned())).collect()
                }
            }

            fn werft(name: &str) -> (PathBuf, Freigabe<Werkstatt, Postamt>) {
                let wurzel = crate::fundament::tests::ordner(&format!("freigabe-{name}"));
                for ordner in [
                    "srv/seite",
                    "srv/auftrag/vorschlag",
                    "srv/auftrag/entscheidung",
                    "srv/auftrag/wunsch",
                    "srv/auftrag/vorschau",
                    "srv/auftrag/aktualisierung",
                    "srv/auftrag/pakete",
                    "srv/freigabe/arbeit",
                ] {
                    fs::create_dir_all(wurzel.join(ordner)).expect("Ordner");
                }
                let bericht = wurzel.join("srv/pruef/berichte").join(BERICHT);
                fs::create_dir_all(&bericht).expect("Bericht");
                fs::write(bericht.join("reparatur.patch"), "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n").expect("Patch");
                fs::write(bericht.join("bericht.md"), b"Bericht\r\nmit \xff").expect("Bericht");
                fs::write(bericht.join("chronik.md"), PUNKTE).expect("Chronik");
                let tresor = wurzel.join("srv/freigabe/.config/freigabe");
                fs::create_dir_all(tresor.join("demo")).expect("Tresor");
                fs::write(tresor.join("github-token"), "ghp_allgemeinxxxxxxxxxxxxxxxx\n").expect("Token");
                fs::write(tresor.join("demo/crates-token"), " cio_projektxxxxxxxxxxxxxx \n").expect("Token");
                fs::write(wurzel.join("srv/seite/projekte.json"), LISTE).expect("Liste");
                let mut einstellungen = Einstellungen::standard();
                einstellungen.mischen(vec![("autor".into(), JsonWert::Text("Ada Muster".into())), ("mail".into(), JsonWert::Text("ada@example.org".into()))]);
                let tagebuch = Tagebuch { ziel: Some(wurzel.join("tagebuch.jsonl")), quellen: vec![wurzel.join("tagebuch.jsonl")] };
                let werkstatt = Werkstatt { aufrufe: Rc::new(RefCell::new(Vec::new())) };
                let postamt = Postamt { antworten: Rc::new(RefCell::new(VecDeque::new())), gesuche: Rc::new(RefCell::new(Vec::new())) };
                let mut freigabe = Freigabe::mit(wurzel.clone(), &einstellungen, Some(tagebuch), werkstatt, postamt);
                freigabe.uhr = || JETZT;
                freigabe.warten = Duration::from_millis(200);
                freigabe.ohne_tests = Duration::from_millis(50);
                freigabe.takt = Duration::from_millis(5);
                (wurzel, freigabe)
            }

            fn tafel(text: &str) -> JsonWert {
                JsonLeser::lesen(text.as_bytes()).expect("JSON")
            }

            fn briefe(wurzel: &Path, ordner: &str) -> Vec<String> {
                let mut namen: Vec<PathBuf> = fs::read_dir(wurzel.join(ordner)).expect("Ordner").map(|eintrag| eintrag.expect("Eintrag").path()).collect();
                namen.sort();
                namen.iter().map(|pfad| fs::read_to_string(pfad).expect("Brief")).collect()
            }

            fn aufrufe(freigabe: &Freigabe<Werkstatt, Postamt>) -> Vec<(Vec<String>, Option<String>)> {
                freigabe.prozess.aufrufe.borrow_mut().drain(..).collect()
            }

            fn stand(wurzel: &Path) -> JsonWert {
                Stand::oeffnen(&wurzel.join("srv/auftrag/stand.json")).projekt("demo")
            }

            fn status(wurzel: &Path) -> String {
                Projektliste::wort(stand(wurzel).feld("status"))
            }

            fn vorschlag() -> JsonWert {
                tafel(&format!(r#"{{"art": "neu", "projekt": "demo", "bericht": "{BERICHT}", "titel": "  Reparatur \"Ä\". ", "auftrag": "a-1"}}"#))
            }

            fn demo(freigabe: &Freigabe<Werkstatt, Postamt>) -> crate::Projekt {
                freigabe.projekt(&freigabe.liste(), "demo")
            }

            #[test]
            fn versionsleser_mit_eigenschaften() {
                assert_eq!(Fassung::lesen("[package]\nversion = \"1.2.3\"\nversion = \"9\""), Some("1.2.3".into()));
                assert_eq!(Fassung::lesen("  version = \"1\"\nversion = \"\"\n"), None);
                assert_eq!(Fassung::lesen("version = \"a\nb\""), Some("a\nb".into()), "wie Python: [^\"]+ läuft über Zeilen");
                assert_eq!(Fassung::naechste("0.4.9"), Ok("0.4.10".into()));
                assert_eq!(Fassung::naechste(" 7 "), Ok("8".into()));
                assert_eq!(Fassung::naechste("1.0_0"), Ok("1.1".into()));
                assert_eq!(Fassung::naechste("1.-1"), Ok("1.0".into()));
                assert!(Fassung::naechste("1.x").is_err() && Fassung::naechste("").is_err() && Fassung::naechste("1.").is_err());
                assert!(Fassung::naechste(&format!("1.{}", i128::MAX)).is_err(), "Überlauf wird gemeldet, nicht verschluckt");
                let mut dice = Dice::new(0x5EED_F001);
                let zeichen = ['v', 'e', 'r', 's', 'i', 'o', 'n', ' ', '=', '"', '\n', '.', '1', '9', '_', '-', 'Ä', '\r'];
                for _ in 0..Dice::rounds(3_000) {
                    let text: String = (0..dice.bis(60)).map(|_| zeichen[dice.bis(zeichen.len() as u64) as usize]).collect();
                    let gelesen = Fassung::lesen(&text);
                    let erwartet = std::iter::once(0).chain(text.match_indices('\n').map(|(stelle, _)| stelle + 1)).find_map(|anfang| {
                        let rest = text[anfang..].strip_prefix("version = \"")?;
                        let ende = rest.find('"')?;
                        (ende > 0).then(|| rest[..ende].to_string())
                    });
                    assert_eq!(gelesen, erwartet, "{text:?}");
                    let _ = Fassung::naechste(&text);
                    let (a, b, c) = (dice.bis(1_000), dice.bis(1_000), dice.bis(u64::MAX));
                    let version = format!("{a}.{b}.{c}");
                    assert_eq!(Fassung::lesen(&format!("[package]\n{}version = \"{version}\"\n", if dice.bis(2) == 0 { "name = \"x\"\n" } else { "" })), Some(version.clone()));
                    assert_eq!(Fassung::naechste(&version), Ok(format!("{a}.{b}.{}", u128::from(c) + 1)));
                }
            }

            #[test]
            fn diffleser_mit_eigenschaften() {
                assert!(Aenderung::verboten("diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n"));
                assert!(Aenderung::verboten("x\n+++ b/.github/x"));
                assert!(Aenderung::verboten("x\n--- a/.github/x"));
                assert!(!Aenderung::verboten(" diff --git a/.github/x\n+ +++ b/.github/\ndiff --git a/src/.github b/src/.github\n"), "Gegenprobe");
                let teile = ["diff --git a/.github/", "+++ b/.github/", "--- a/.github/", "diff --git a/src/", "+++ b/src", " ", "\n", "x", "\r", "Ä"];
                let mut dice = Dice::new(0x5EED_F002);
                for _ in 0..Dice::rounds(3_000) {
                    let text: String = (0..dice.bis(12)).map(|_| teile[dice.bis(teile.len() as u64) as usize]).collect();
                    let erwartet = text.split('\n').any(|zeile| Aenderung::VERBOTEN.iter().any(|kopf| zeile.starts_with(kopf)));
                    assert_eq!(Aenderung::verboten(&text), erwartet, "{text:?}");
                }
            }

            #[test]
            fn ampel_liest_checks_wie_python() {
                let ampel = |text: &str| Ampel::lesen(&tafel(text));
                let rot = ampel(
                    r#"{"check_runs": [{"name": "a", "status": "completed", "conclusion": "failure"}, {"name": "b", "status": "completed", "conclusion": "success"}, {"name": "c", "status": "completed", "conclusion": "startup_failure"}, {"name": "d", "status": "completed", "conclusion": null}]}"#,
                )
                .expect("Ampel");
                assert!(rot.fertig());
                assert_eq!(rot.rot(), vec!["a", "c"]);
                let laeuft = ampel(r#"{"check_runs": [{"name": "a", "status": "in_progress", "conclusion": null}]}"#).expect("Ampel");
                assert!(!laeuft.fertig() && laeuft.rot().is_empty() && !laeuft.leer());
                let leer = ampel(r#"{"check_runs": []}"#).expect("Ampel");
                assert!(leer.leer() && !leer.fertig());
                assert_eq!(ampel("{}").err(), Some("'check_runs'".into()));
                assert_eq!(ampel(r#"{"check_runs": [{"name": "a", "status": "completed"}]}"#).err(), Some("'conclusion'".into()));
                assert!(ampel(r#"{"check_runs": [5]}"#).is_err());
                for rot in Ampel::ROT {
                    let text = format!(r#"{{"check_runs": [{{"name": "x", "status": "completed", "conclusion": "{rot}"}}]}}"#);
                    assert_eq!(ampel(&text).expect("Ampel").rot(), vec!["x"]);
                }
                let mut dice = Dice::new(0x5EED_F003);
                let werte = ["\"completed\"", "\"queued\"", "null", "5", "\"failure\"", "\"success\"", "\"timed_out\"", "[]"];
                for _ in 0..Dice::rounds(1_000) {
                    let laeufe: Vec<String> = (0..dice.bis(5))
                        .map(|_| format!(r#"{{"name": {}, "status": {}, "conclusion": {}}}"#, werte[dice.bis(8) as usize], werte[dice.bis(8) as usize], werte[dice.bis(8) as usize]))
                        .collect();
                    let gelesen = ampel(&format!(r#"{{"check_runs": [{}]}}"#, laeufe.join(", "))).expect("immer lesbar");
                    assert!(gelesen.rot().len() <= laeufe.len());
                }
            }

            #[test]
            fn regeln_mit_gegenprobe() {
                let eintrag = tafel(r#"{"status": "wartet", "sha": "abc"}"#);
                assert!(Entscheidung::aus(&tafel(r#"{"art": "freigeben", "sha": "abc"}"#), &eintrag).broken().is_empty(), "Gegenprobe");
                assert_eq!(Entscheidung::aus(&tafel(r#"{"art": "gruenden", "sha": "abc"}"#), &eintrag).broken().len(), 2);
                assert_eq!(Entscheidung::aus(&tafel(r#"{"art": "freigeben", "sha": "alt"}"#), &eintrag).broken(), vec!["Der Vorschlag hat sich inzwischen geändert. Bitte die Seite neu laden"]);
                assert_eq!(Entscheidung::aus(&tafel(r#"{"art": "nochmal", "sha": "abc"}"#), &eintrag).broken().len(), 1);
                assert!(Entscheidung::aus(&tafel(r#"{"art": "verwerfen"}"#), &tafel(r#"{"status": "frage"}"#)).broken().is_empty(), "fehlt beides, gleich wie in Python");
                assert!(Freigabebrief { repo: true }.broken().is_empty());
                assert_eq!(Freigabebrief { repo: false }.broken(), vec!["Projekt hat ein GitHub-Repository"]);
            }

            #[test]
            fn beschreibung_schwaerzt_schluessel_im_bericht() {
                let (wurzel, freigabe) = werft("beschreibung-schwaerzen");
                let projekt = demo(&freigabe);
                let roh = "Bericht\nsk-ant-api03-abcdefghijklmnop und ghp_abcdefghijklmnopqrstuvwxyz12 und cio0123456789abcdefghijklmnop";
                let text = Freigabe::<Werkstatt, Postamt>::beschreibung(&projekt, "tower/0.4.10", roh);
                for geheim in ["abcdefghijklmnop", "ghp_", "sk-ant", "cio0123"] {
                    assert!(!text.contains(geheim), "{geheim} im PR-Text: {text}");
                }
                assert!(text.contains("Bericht\n[geschwärzt] und [geschwärzt] und [geschwärzt]"), "{text}");
                let ohne = Freigabe::<Werkstatt, Postamt>::beschreibung(&projekt, "tower/0.4.10", "Bericht\nmit `Code` und Ä");
                assert!(ohne.contains("Bericht\nmit `Code` und Ä") && !ohne.contains("[geschwärzt]"), "Gegenprobe: ohne Schlüssel bleibt der Text");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn chronik_liest_keinen_verweis_als_punkteliste() {
                let (wurzel, freigabe) = werft("chronik-verweis");
                let repo = wurzel.join("srv/freigabe/arbeit/demo");
                fs::create_dir_all(&repo).expect("Repo");
                let bericht = wurzel.join("srv/pruef/berichte").join(BERICHT);
                fs::write(repo.join("CHANGELOG.md"), CHRONIK).expect("Changelog");
                freigabe.chronik(&repo, "0.4.10", "Titel", &bericht).expect("Chronik");
                let gewoehnlich = fs::read_to_string(repo.join("CHANGELOG.md")).expect("lesen");
                assert!(gewoehnlich.contains("- Erster Punkt\n- Zweiter Punkt mit Ümlaut\n"), "Gegenprobe: gewöhnliche Datei: {gewoehnlich}");
                fs::write(repo.join("CHANGELOG.md"), CHRONIK).expect("Changelog");
                fs::remove_file(bericht.join("chronik.md")).expect("weg");
                fs::write(wurzel.join("geheim"), "- sk-ant-api03-GEHEIMGEHEIMGEHEIM\n").expect("Geheimnis");
                std::os::unix::fs::symlink(wurzel.join("geheim"), bericht.join("chronik.md")).expect("Verweis");
                freigabe.chronik(&repo, "0.4.10", "Titel", &bericht).expect("Chronik");
                let verweis = fs::read_to_string(repo.join("CHANGELOG.md")).expect("lesen");
                assert!(!verweis.contains("GEHEIM") && verweis.contains("- Titel"), "{verweis}");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn texte_byte_fuer_byte_wie_python() {
                let (wurzel, freigabe) = werft("texte");
                let projekt = demo(&freigabe);
                assert_eq!(Freigabe::<Werkstatt, Postamt>::beschreibung(&projekt, "tower/0.4.10", "Bericht\nmit `Code` und Ä"), include_str!("../tests/beispiele/freigabe/beschreibung.md"));
                assert_eq!(Freigabe::<Werkstatt, Postamt>::etikett("1.0.0", false), "(nur GitHub)");
                assert_eq!(Freigabe::<Werkstatt, Postamt>::titel(None), "Reparatur der Prüfstrecke");
                assert_eq!(Freigabe::<Werkstatt, Postamt>::titel(Some(&JsonWert::Text(format!(" {}... ", "ä".repeat(200))))).chars().count(), 120);
                let eintrag = tafel(r#"{"version": "0.4.10", "paket": false, "auftrag": "a-2"}"#);
                freigabe.zurueckmelden(&projekt, &eintrag, true, "").expect("Brief");
                assert_eq!(briefe(&wurzel, "srv/auftrag/wunsch"), vec![include_str!("../tests/beispiele/freigabe/wunsch-nur-github.json")]);
                assert_eq!(freigabe.schluessel(&projekt, "crates-token"), Ok("cio_projektxxxxxxxxxxxxxx".into()));
                assert_eq!(freigabe.schluessel(&projekt, "github-token"), Ok("ghp_allgemeinxxxxxxxxxxxxxxxx".into()), "allgemeiner Schlüssel, wenn das Projekt keinen hat");
                fs::remove_file(wurzel.join("srv/freigabe/.config/freigabe/github-token")).expect("weg");
                assert_eq!(freigabe.schluessel(&projekt, "github-token"), Err("Im Tresor fehlt der GitHub-Token für Demo und für alle Projekte".into()));
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn vorschlag_rot_und_veroeffentlichung_wie_python() {
                let (wurzel, freigabe) = werft("kreis");
                let projekt = demo(&freigabe);
                freigabe.anfrage.bereit(&[("/pulls", 201, r#"{"number": 17, "html_url": "https://github.com/beispiel/demo/pull/17"}"#)]);
                let fehler = freigabe.vorschlagen(&projekt, &vorschlag()).expect_err("Checks nicht erreichbar");
                assert!(fehler.contains("check-runs"), "{fehler}");
                assert_eq!(fs::read_to_string(wurzel.join("srv/auftrag/stand.json")).expect("Stand"), include_str!("../tests/beispiele/freigabe/stand.json"));
                let arbeit = wurzel.join("srv/freigabe/arbeit/demo");
                for (datei, erwartet) in [
                    ("Cargo.toml", include_str!("../tests/beispiele/freigabe/cargo-nachher.toml")),
                    ("crates/kern/Cargo.toml", include_str!("../tests/beispiele/freigabe/kern-nachher.toml")),
                    ("Cargo.lock", include_str!("../tests/beispiele/freigabe/cargo-nachher.lock")),
                    ("CHANGELOG.md", include_str!("../tests/beispiele/freigabe/chronik-nachher.md")),
                ] {
                    assert_eq!(fs::read_to_string(arbeit.join(datei)).expect("Datei"), erwartet, "{datei}");
                }
                let gesendet = freigabe.anfrage.gesendet();
                assert_eq!(gesendet[0].0, "POST https://api.github.com/repos/beispiel/demo/pulls");
                let anfrage = tafel(&gesendet[0].1);
                assert_eq!(Projektliste::wort(anfrage.feld("title")), "Demo 0.4.10: Reparatur \"Ä\"");
                assert_eq!(Projektliste::wort(anfrage.feld("head")), "tower/0.4.10");
                assert!(Projektliste::wort(anfrage.feld("body")).contains("Bericht\nmit \u{fffd}"));
                let befehle: Vec<String> = aufrufe(&freigabe).into_iter().map(|(teile, _)| teile.join(" ")).collect();
                assert!(
                    befehle.iter().any(|befehl| befehl.ends_with("commit --quiet -m Demo 0.4.10: Reparatur \"Ä\"") && befehl.contains("-c user.name=Ada Muster -c user.email=ada@example.org")),
                    "{befehle:?}"
                );
                assert!(befehle.iter().any(|befehl| befehl.ends_with("push --quiet --force origin HEAD:refs/heads/tower/0.4.10")));
                assert!(befehle.iter().any(|befehl| befehl.ends_with("apply --index --3way --whitespace=nowarn")));
                freigabe.anfrage.bereit(&[
                    ("check-runs", 200, r#"{"check_runs": [{"name": "clippy", "status": "completed", "conclusion": "failure"}, {"name": "test", "status": "completed", "conclusion": "timed_out"}, {"name": "fmt", "status": "completed", "conclusion": "success"}]}"#),
                    ("PATCH", 200, "{}"),
                ]);
                freigabe.automatisch(&projekt).expect("rot verworfen");
                assert_eq!(briefe(&wurzel, "srv/auftrag/wunsch"), vec![include_str!("../tests/beispiele/freigabe/wunsch.json")]);
                assert_eq!(status(&wurzel), "verworfen");
                let gesendet = freigabe.anfrage.gesendet();
                assert!(!gesendet[0].0.is_empty() && gesendet[1] == ("PATCH https://api.github.com/repos/beispiel/demo/pulls/17".into(), r#"{"state": "closed"}"#.into()));
                fs::write(wurzel.join("srv/auftrag/stand.json"), include_str!("../tests/beispiele/freigabe/stand.json")).expect("Stand");
                fs::write(wurzel.join("srv/auftrag/tresor.json"), r#"{"demo:crates-token": {"zeit": 1.0, "ok": null, "pruefung": "ungeprüft", "hinweis": "x"}}"#).expect("Tresor");
                for datei in fs::read_dir(wurzel.join("srv/auftrag/wunsch")).expect("Ordner") {
                    fs::remove_file(datei.expect("Datei").path()).expect("weg");
                }
                freigabe.anfrage.bereit(&[
                    ("check-runs", 200, r#"{"check_runs": [{"name": "test", "status": "in_progress", "conclusion": null}]}"#),
                    ("check-runs", 200, r#"{"check_runs": [{"name": "test", "status": "completed", "conclusion": "success"}]}"#),
                    ("merge", 200, r#"{"sha": "def5678", "merged": true}"#),
                    ("releases", 422, r#"{"message": "already_exists"}"#),
                ]);
                freigabe.automatisch(&projekt).expect("veröffentlicht");
                assert_eq!(status(&wurzel), "veröffentlicht");
                let gesendet = freigabe.anfrage.gesendet();
                assert_eq!(tafel(&gesendet[2].1).feld("commit_title").map(|titel| Projektliste::wort(Some(titel))), Some("Demo 0.4.10: Reparatur \"Ä\" (#17)".into()));
                assert!(gesendet[3].1.contains("\"tag_name\": \"v0.4.10\""), "{:?}", gesendet[3]);
                let befehle = aufrufe(&freigabe);
                let veroeffentlicht = befehle.iter().find(|(teile, _)| teile.iter().any(|teil| teil == "publish")).expect("cargo publish");
                assert_eq!(veroeffentlicht.1.as_deref(), Some("cio_projektxxxxxxxxxxxxxx"));
                assert!(befehle.iter().any(|(teile, _)| teile.ends_with(&["checkout".into(), "--quiet".into(), "--detach".into(), "def5678".into()])));
                assert_eq!(briefe(&wurzel, "srv/auftrag/vorschau"), vec![r#"{"projekt": "demo", "sha": "def5678"}"#]);
                assert_eq!(briefe(&wurzel, "srv/auftrag/wunsch"), vec![r#"{"art": "ergebnis", "projekt": "demo", "auftrag": "a-1", "ok": true, "version": "0.4.10", "grund": ""}"#]);
                let tresor = tafel(&fs::read_to_string(wurzel.join("srv/auftrag/tresor.json")).expect("Tresor"));
                let vermerk = tresor.feld("demo:crates-token").expect("Vermerk");
                assert!(matches!(vermerk.feld("ok"), Some(JsonWert::Wahrheit(true))));
                assert_eq!(Projektliste::wort(vermerk.feld("pruefung")), "von crates.io angenommen (0.4.10 veröffentlicht)");
                let tagebuch = fs::read_to_string(wurzel.join("tagebuch.jsonl")).expect("Tagebuch");
                assert!(tagebuch.contains("GitHub-Release nicht angelegt: GitHub POST /repos/beispiel/demo/releases: 422"), "{tagebuch}");
                assert!(!tagebuch.contains("cio_projekt") && !tagebuch.contains("ghp_allgemein"), "nie Schlüssel");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn sperre_gegen_github_ordner_mit_gegenprobe() {
                let (wurzel, freigabe) = werft("github");
                let projekt = demo(&freigabe);
                fs::write(wurzel.join("srv/pruef/berichte").join(BERICHT).join("reparatur.patch"), "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n").expect("Patch");
                assert_eq!(freigabe.vorschlagen(&projekt, &vorschlag()), Err("die Änderung berührt .github, das darf der Tower nicht".into()));
                assert!(aufrufe(&freigabe).is_empty(), "nichts geholt, nichts gepusht");
                let kaputt = tafel(r#"{"art": "neu", "projekt": "demo", "bericht": "../x"}"#);
                assert_eq!(freigabe.vorschlagen(&projekt, &kaputt), Err("Reparatur des Berichts fehlt".into()));
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn entscheidungen_aus_dem_briefkasten() {
                let (wurzel, freigabe) = werft("entscheidungen");
                fs::write(wurzel.join("srv/auftrag/stand.json"), include_str!("../tests/beispiele/freigabe/stand.json")).expect("Stand");
                let kasten = crate::Briefkasten::neu(wurzel.join("srv/auftrag/entscheidung"));
                for brief in [
                    r#"{"art": "gruenden", "projekt": "demo"}"#,
                    r#"{"art": "ablehnen", "projekt": "demo", "sha": "alt", "grund": "x"}"#,
                    r#"{"art": "ablehnen", "projekt": "demo", "sha": "abc1234", "grund": "  zu laut  "}"#,
                    r#"{"art": "freigeben", "projekt": "ohne", "sha": "abc1234"}"#,
                ] {
                    kasten.einwerfen(&tafel(brief)).expect("Brief");
                }
                fs::write(wurzel.join("srv/auftrag/entscheidung/kaputt.json"), "{").expect("Brief");
                assert_eq!(freigabe.alle(), 0);
                let rest: Vec<Brief> = kasten.briefe().expect("Briefe");
                assert_eq!(rest.len(), 1, "nur der Gründungsbrief bleibt für Python liegen");
                assert!(rest[0].zeile().contains("gruenden"));
                let eintrag = stand(&wurzel);
                assert_eq!(status(&wurzel), "nacharbeit");
                assert_eq!(Projektliste::wort(eintrag.feld("runde")), "1");
                assert_eq!(crate::JsonSchreiber::ZEILE.text(eintrag.feld("ablehnungen").expect("Liste")), r#"[{"grund": "zu laut", "zeit": 1796807730.5}]"#);
                let tagebuch = fs::read_to_string(wurzel.join("tagebuch.jsonl")).expect("Tagebuch");
                assert!(tagebuch.contains("ablehnen gescheitert: Der Vorschlag hat sich inzwischen geändert. Bitte die Seite neu laden"), "{tagebuch}");
                assert!(tagebuch.contains("du hast 0.4.10 abgelehnt: zu laut"));
                let mut frage = eintrag.clone();
                frage.setzen("status", JsonWert::Text("frage".into()));
                Stand::oeffnen(&wurzel.join("srv/auftrag/stand.json")).setzen("demo", frage, JETZT).expect("Stand");
                kasten.einwerfen(&tafel(r#"{"art": "nochmal", "projekt": "demo", "sha": "abc1234"}"#)).expect("Brief");
                assert_eq!(freigabe.alle(), 0);
                let eintrag = stand(&wurzel);
                assert_eq!((status(&wurzel), Projektliste::wort(eintrag.feld("runde")), Projektliste::wort(eintrag.feld("grenze"))), ("nacharbeit".into(), "2".into(), "4".into()));
                let mut wartet = eintrag.clone();
                wartet.setzen("status", JsonWert::Text("wartet".into()));
                wartet.setzen("grenze", JsonWert::Ganz("2".into()));
                Stand::oeffnen(&wurzel.join("srv/auftrag/stand.json")).setzen("demo", wartet, JETZT).expect("Stand");
                kasten.einwerfen(&tafel(r#"{"art": "ablehnen", "projekt": "demo", "sha": "abc1234"}"#)).expect("Brief");
                freigabe.anfrage.bereit(&[("/pulls/17", 200, "{}")]);
                assert_eq!(freigabe.alle(), 0);
                assert_eq!(status(&wurzel), "frage", "nach der Grenze fragt die KI, statt weiterzumachen");
                kasten.einwerfen(&tafel(r#"{"art": "verwerfen", "projekt": "demo", "sha": "abc1234"}"#)).expect("Brief");
                assert_eq!(freigabe.alle(), 0);
                assert_eq!(status(&wurzel), "verworfen");
                assert_eq!(freigabe.anfrage.gesendet().last().map(|(wo, _)| wo.clone()), Some("PATCH https://api.github.com/repos/beispiel/demo/pulls/17".into()));
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn werft_kennt_freigabe() {
                assert!(Werft.broken().is_empty());
                assert!(Werft::suchen("freigabe").is_some());
                assert_eq!(Werft::ausfuehren(&["freigabe".into(), "x".into()], &mut Vec::new()).expect("Befehl"), Err(FreigabeBefehl::USAGE.to_string()));
                assert_eq!(Ort::STAND, "/srv/auftrag/stand.json");
            }
        }

        mod werft {
            use std::{
                cell::RefCell,
                collections::BTreeMap,
                fs,
                os::unix::fs::PermissionsExt,
                path::{Path, PathBuf},
                time::Duration,
            };

            use crate::leser::tests::leser::archiv::tar;
            use crate::{
                Aktualisierung, Aktualisierungsbrief, Antwort, Ausgabe, Befehl, Besitzer, Briefkasten, Einrichtung, Einrichtungslage, Fehlschlag, Foundation, Gesuch, JsonLeser, JsonWert, Netzfehler,
                Ort, Part, Prozess, Tier, Werft,
            };

            struct Anlage {
                aufrufe: RefCell<Vec<Vec<String>>>,
                antworten: Vec<(&'static str, i32, &'static str)>,
            }

            impl Part for Anlage {
                type Level = Tier<1>;
                const NAME: &'static str = "Anlage";
            }

            impl Foundation for Anlage {}

            impl Clone for Anlage {
                fn clone(&self) -> Self {
                    Self { aufrufe: RefCell::new(Vec::new()), antworten: self.antworten.clone() }
                }
            }

            impl Prozess for Anlage {
                fn starten(&self, befehl: &Befehl) -> Result<Ausgabe, Fehlschlag> {
                    let teile: Vec<String> = befehl.argumente.iter().map(|teil| teil.to_string_lossy().into_owned()).collect();
                    self.aufrufe.borrow_mut().push(teile.clone());
                    let zeile = teile.join(" ");
                    let (code, aus) = self.antworten.iter().find(|(anfang, _, _)| zeile.starts_with(anfang)).map_or((0, ""), |(_, code, aus)| (*code, *aus));
                    Ok(Ausgabe { code, aus: aus.into(), fehler: String::new() })
                }
            }

            struct Seite {
                gut: bool,
                gesuche: RefCell<Vec<String>>,
            }

            impl Part for Seite {
                type Level = Tier<1>;
                const NAME: &'static str = "Seite";
            }

            impl Foundation for Seite {}

            impl crate::Anfrage for Seite {
                fn senden(&self, gesuch: &Gesuch) -> Result<Antwort, Netzfehler> {
                    self.gesuche.borrow_mut().push(gesuch.adresse.clone());
                    if !self.gut {
                        return Err(Netzfehler::Verbindung { wo: gesuch.wo(), grund: "still".into() });
                    }
                    let inhalt = if gesuch.adresse.ends_with("/api/status") { br#"{"projekte": {}}"#.to_vec() } else { b"ok".to_vec() };
                    Ok(Antwort { code: 200, inhalt })
                }
            }

            struct Uebergabe(RefCell<Vec<(PathBuf, u32, u32)>>);

            impl Part for Uebergabe {
                type Level = Tier<1>;
                const NAME: &'static str = "Uebergabe";
            }

            impl Foundation for Uebergabe {}

            impl Besitzer for Uebergabe {
                fn uebergeben(&self, pfad: &Path, benutzer: u32, gruppe: u32) -> std::io::Result<()> {
                    self.0.borrow_mut().push((pfad.to_path_buf(), benutzer, gruppe));
                    Ok(())
                }
            }

            const PAKET: &str = "20261209-1-0123456789ab.tar";
            const BENUTZER: &str = "root:x:0:0::/root:/bin/sh\npruef:x:901:901::/srv/pruef:/usr/sbin/nologin\nseite:x:902:902::/srv/seite:/usr/sbin/nologin\nfreigabe:x:903:903::/srv/freigabe:/usr/sbin/nologin\nvorschau:x:904:904::/srv/vorschau:/usr/sbin/nologin\n";
            const GRUPPEN: &str = "root:x:0:\npruef:x:901:freigabe\nseite:x:902:\nfreigabe:x:903:\nvorschau:x:904:\n";

            fn aktualisierung(name: &str, gut: bool, paket: &[u8]) -> (PathBuf, Aktualisierung<Anlage, Seite, Uebergabe>) {
                let wurzel = crate::fundament::tests::ordner(&format!("aktualisierung-{name}"));
                for ordner in ["opt/strecke", "srv/auftrag/aktualisierung", "srv/auftrag/pakete", "srv/auftrag/wunsch", "srv/seite", "etc"] {
                    fs::create_dir_all(wurzel.join(ordner)).expect("Ordner");
                }
                fs::write(wurzel.join("opt/strecke/strecke.py"), "alt\n").expect("alt");
                fs::write(wurzel.join("srv/seite/projekte.json"), r#"{"projekte": {"werft": {"titel": "Werft", "github": "beispiel/werft"}}}"#).expect("Liste");
                fs::write(wurzel.join("etc/passwd"), BENUTZER).expect("passwd");
                fs::write(wurzel.join("etc/group"), GRUPPEN).expect("group");
                fs::write(wurzel.join("srv/auftrag/stand.json"), r#"{"werft": {"status": "läuft", "version": "0.1.17", "auftrag": "a1"}}"#).expect("Stand");
                fs::write(wurzel.join("srv/auftrag/pakete").join(PAKET), paket).expect("Paket");
                let brief = JsonLeser::lesen(format!(r#"{{"projekt": "werft", "sha": "0123456789ab", "paket": "{PAKET}", "version": "0.1.17"}}"#).as_bytes()).expect("Brief");
                Briefkasten::neu(wurzel.join("srv/auftrag/aktualisierung")).einwerfen(&brief).expect("einwerfen");
                let anlage = Anlage { aufrufe: RefCell::new(Vec::new()), antworten: Vec::new() };
                let mut aktualisierung = Aktualisierung::mit(wurzel.clone(), 443, None, anlage, Seite { gut, gesuche: RefCell::new(Vec::new()) }, Uebergabe(RefCell::new(Vec::new())));
                aktualisierung.uhr = || 1_796_807_730.5;
                aktualisierung.root = || true;
                aktualisierung.warten = Duration::from_millis(30);
                aktualisierung.takt = Duration::from_millis(5);
                (wurzel, aktualisierung)
            }

            fn werftpaket() -> Vec<u8> {
                tar(&[
                    ("strecke/", b'5', b""),
                    ("strecke/strecke.py", b'0', b"neu\n"),
                    ("strecke/seite/app.js", b'0', b"class App {}\n"),
                    ("strecke/systemd/x.service", b'0', b"[Unit]\n"),
                    ("strecke/tower-pruef", b'0', b"geheim"),
                ])
            }

            fn stand(wurzel: &Path) -> JsonWert {
                JsonLeser::lesen(&fs::read(wurzel.join("srv/auftrag/stand.json")).expect("Stand")).expect("JSON").feld("werft").cloned().expect("Eintrag")
            }

            fn wunsch(wurzel: &Path) -> JsonWert {
                let briefe = Briefkasten::neu(wurzel.join("srv/auftrag/wunsch")).briefe().expect("Briefe");
                assert_eq!(briefe.len(), 1);
                JsonWert::Tafel(briefe[0].inhalt.clone().expect("lesbar"))
            }

            #[test]
            fn paketnamen_wie_python() {
                for gut in [PAKET, "1-abcdef012345.tar", "2026--12-000000000000.tar"] {
                    assert!(Aktualisierungsbrief::paket_passt(gut), "{gut}");
                }
                for schlecht in [
                    "",
                    "-0123456789ab.tar",
                    "x-0123456789ab.tar",
                    "1-0123456789AB.tar",
                    "1-0123456789a.tar",
                    "1-0123456789ab.tgz",
                    "../1-0123456789ab.tar",
                    "1-0123456789ab.tar\n",
                    "1_0123456789ab.tar",
                    "ä-0123456789ab.tar",
                ] {
                    assert!(!Aktualisierungsbrief::paket_passt(schlecht), "{schlecht}");
                }
            }

            #[test]
            fn regeln_des_briefs_mit_gegenprobe() {
                let gut = || Aktualisierungsbrief { root: true, paket: PAKET.into(), bekannt: true, selbst: true };
                assert!(gut().broken().is_empty());
                assert_eq!(Aktualisierungsbrief { root: false, ..gut() }.broken(), vec!["Das Einspielen läuft als root"]);
                for kaputt in [Aktualisierungsbrief { paket: "x.tar".into(), ..gut() }, Aktualisierungsbrief { bekannt: false, ..gut() }, Aktualisierungsbrief { selbst: false, ..gut() }] {
                    assert_eq!(kaputt.broken(), vec!["Der Brief nennt ein Paket der Werft"]);
                }
            }

            #[test]
            fn einspielen_schaltet_um_und_meldet() {
                let (wurzel, aktualisierung) = aktualisierung("gut", true, &werftpaket());
                assert_eq!(aktualisierung.alle(), 0);
                assert_eq!(fs::read_to_string(wurzel.join("opt/strecke/strecke.py")).expect("neu"), "neu\n");
                assert_eq!(fs::read_to_string(wurzel.join("opt/strecke.alt/strecke.py")).expect("alt"), "alt\n");
                assert!(!wurzel.join("opt/strecke/systemd").exists() && !wurzel.join("opt/strecke/tower-pruef").exists());
                assert_eq!(fs::metadata(wurzel.join("opt/strecke/seite/app.js")).expect("Datei").permissions().mode() & 0o7777, 0o644);
                assert_eq!(fs::metadata(wurzel.join("opt/strecke/seite")).expect("Ordner").permissions().mode() & 0o7777, 0o755);
                assert!(!wurzel.join("opt/strecke.paket").exists() && !wurzel.join("srv/auftrag/pakete").join(PAKET).exists());
                assert!(Briefkasten::neu(wurzel.join("srv/auftrag/aktualisierung")).briefe().expect("Briefe").is_empty());
                let eintrag = stand(&wurzel);
                assert_eq!(eintrag.feld("status"), Some(&JsonWert::Text("veröffentlicht".into())));
                assert_eq!(eintrag.feld("meldung"), Some(&JsonWert::Text(String::new())));
                assert_eq!(aktualisierung.besitzer.0.borrow().as_slice(), &[(wurzel.join("srv/auftrag/stand.json"), 903, 903)]);
                let wunsch = wunsch(&wurzel);
                assert_eq!(wunsch.feld("ok"), Some(&JsonWert::Wahrheit(true)));
                assert_eq!(wunsch.feld("version"), Some(&JsonWert::Text("0.1.17".into())));
                let aufrufe = aktualisierung.prozess.aufrufe.borrow();
                assert!(aufrufe.iter().any(|aufruf| aufruf[..4] == ["python3", "-m", "compileall", "-q"]));
                let probe = aufrufe.iter().find(|aufruf| aufruf[0] == "systemd-run").expect("Probe");
                assert!(probe.contains(&"--setenv=WERFT_PORT=8443".to_string()) && probe.contains(&"--uid=seite".to_string()) && probe.ends_with(&["seite".to_string()]));
                assert!(aufrufe.iter().any(|aufruf| aufruf.join(" ") == "systemctl restart pruef-seite.service"));
                let gesuche = aktualisierung.anfrage.gesuche.borrow();
                assert!(gesuche.contains(&"https://127.0.0.1:8443/api/status".to_string()) && gesuche.contains(&"https://127.0.0.1:443/styles.css".to_string()));
            }

            #[test]
            fn probe_ohne_antwort_laesst_die_alte_fassung() {
                let (wurzel, aktualisierung) = aktualisierung("still", false, &werftpaket());
                assert_eq!(aktualisierung.alle(), 0);
                assert_eq!(fs::read_to_string(wurzel.join("opt/strecke/strecke.py")).expect("alt"), "alt\n");
                assert!(!aktualisierung.prozess.aufrufe.borrow().iter().any(|aufruf| aufruf.join(" ") == "systemctl restart pruef-seite.service"));
                let eintrag = stand(&wurzel);
                assert_eq!(eintrag.feld("status"), Some(&JsonWert::Text("verworfen".into())));
                assert_eq!(eintrag.feld("meldung"), Some(&JsonWert::Text("Die neue Werft antwortet im Probelauf nicht. Die alte läuft unverändert weiter".into())));
                assert_eq!(wunsch(&wurzel).feld("ok"), Some(&JsonWert::Wahrheit(false)));
            }

            #[test]
            fn rueckfall_nach_dem_umschalten() {
                let (wurzel, aktualisierung) = aktualisierung("rueckfall", true, &werftpaket());
                struct Nur8443;
                impl Part for Nur8443 {
                    type Level = Tier<1>;
                    const NAME: &'static str = "Nur8443";
                }
                impl Foundation for Nur8443 {}
                impl crate::Anfrage for Nur8443 {
                    fn senden(&self, gesuch: &Gesuch) -> Result<Antwort, Netzfehler> {
                        if !gesuch.adresse.contains(":8443/") {
                            return Err(Netzfehler::Verbindung { wo: gesuch.wo(), grund: "still".into() });
                        }
                        Ok(Antwort { code: 200, inhalt: if gesuch.adresse.ends_with("/api/status") { br#"{"projekte": []}"#.to_vec() } else { Vec::new() } })
                    }
                }
                let mut zweite = Aktualisierung::mit(wurzel.clone(), 443, None, aktualisierung.prozess.clone(), Nur8443, Uebergabe(RefCell::new(Vec::new())));
                zweite.root = || true;
                zweite.warten = Duration::from_millis(30);
                zweite.takt = Duration::from_millis(5);
                assert_eq!(zweite.alle(), 0);
                assert_eq!(fs::read_to_string(wurzel.join("opt/strecke/strecke.py")).expect("alt"), "alt\n");
                assert_eq!(fs::read_to_string(wurzel.join("opt/strecke.neu/strecke.py")).expect("neu"), "neu\n");
                assert_eq!(stand(&wurzel).feld("meldung"), Some(&JsonWert::Text("Die neue Werft lief nach dem Umschalten nicht. Die alte Fassung läuft wieder".into())));
                let neustarts = zweite.prozess.aufrufe.borrow().iter().filter(|aufruf| aufruf.join(" ") == "systemctl restart pruef-seite.service").count();
                assert_eq!(neustarts, 2);
            }

            #[test]
            fn kaputtes_paket_und_fremder_brief_aendern_nichts() {
                let boese = tar(&[("strecke/strecke.py", b'0', b"neu\n"), ("../../ausbruch", b'0', b"x")]);
                let (wurzel, aktualisierung) = aktualisierung("boese", true, &boese);
                assert_eq!(aktualisierung.alle(), 0);
                assert!(!wurzel.join("ausbruch").exists() && !wurzel.parent().expect("Eltern").join("ausbruch").exists());
                assert_eq!(fs::read_to_string(wurzel.join("opt/strecke/strecke.py")).expect("alt"), "alt\n");
                assert!(matches!(stand(&wurzel).feld("meldung"), Some(JsonWert::Text(text)) if text.contains("zeigt aus dem Ziel heraus")));
                let (wurzel, mut fremd) = self::aktualisierung("ohne-root", true, &werftpaket());
                fremd.root = || false;
                assert_eq!(fremd.alle(), 0);
                assert!(fremd.prozess.aufrufe.borrow().is_empty());
                assert_eq!(stand(&wurzel).feld("status"), Some(&JsonWert::Text("läuft".into())));
                assert!(!wurzel.join("srv/auftrag/pakete").join(PAKET).exists());
            }

            fn einrichtung(name: &str, antworten: Vec<(&'static str, i32, &'static str)>) -> (PathBuf, Einrichtung<Anlage, Uebergabe>) {
                let wurzel = crate::fundament::tests::ordner(&format!("einrichtung-{name}"));
                let code = wurzel.join("quelle/strecke");
                fs::create_dir_all(code.join("systemd")).expect("Ordner");
                fs::create_dir_all(wurzel.join("etc/werft")).expect("Ordner");
                fs::create_dir_all(wurzel.join("etc/systemd/system")).expect("Ordner");
                fs::create_dir_all(wurzel.join("opt")).expect("Ordner");
                fs::create_dir_all(wurzel.join("root")).expect("Ordner");
                fs::write(code.join("strecke.py"), "neu\n").expect("Code");
                fs::write(code.join("systemd/pruef-seite.service"), "[Unit]\n").expect("Einheit");
                fs::write(wurzel.join("etc/os-release"), "NAME=\"Ubuntu\"\n").expect("os-release");
                fs::write(wurzel.join("etc/passwd"), BENUTZER).expect("passwd");
                fs::write(wurzel.join("etc/group"), GRUPPEN).expect("group");
                fs::write(wurzel.join("etc/werft/einstellungen.json"), r#"{"adresse": "10.1.2.3", "netze": ["10.1.2.0/24"], "gesperrt": ["/home/x"]}"#).expect("Einstellungen");
                let anlage = Anlage { aufrufe: RefCell::new(Vec::new()), antworten };
                let mut einrichtung = Einrichtung::mit(wurzel.clone(), code, PathBuf::from("/opt/strecke/werft"), anlage, Uebergabe(RefCell::new(Vec::new())));
                einrichtung.root = || true;
                (wurzel, einrichtung)
            }

            fn abdruck(wurzel: &Path) -> BTreeMap<PathBuf, (Vec<u8>, u32)> {
                let mut abdruck = BTreeMap::new();
                let mut offen = vec![wurzel.to_path_buf()];
                while let Some(ordner) = offen.pop() {
                    for eintrag in fs::read_dir(&ordner).expect("lesbar").flatten() {
                        let pfad = eintrag.path();
                        let art = fs::symlink_metadata(&pfad).expect("Art");
                        if art.is_dir() {
                            offen.push(pfad.clone());
                        }
                        abdruck.insert(pfad.clone(), (if art.is_file() { fs::read(&pfad).expect("Inhalt") } else { Vec::new() }, art.permissions().mode()));
                    }
                }
                abdruck
            }

            #[test]
            fn pruefen_beruehrt_nichts() {
                let (wurzel, einrichtung) = einrichtung("pruefen", vec![("dpkg -s ufw", 1, ""), ("ufw status", 0, "Status: inactive\n")]);
                let vorher = abdruck(&wurzel);
                let mut aus = Vec::new();
                assert_eq!(einrichtung.ausfuehren(true, &mut aus).expect("Lauf"), 1);
                assert_eq!(abdruck(&wurzel), vorher);
                assert!(einrichtung.besitzer.0.borrow().is_empty());
                let lesend = ["python3 -c", "dpkg -s", "id -nG", "systemctl is-enabled", "ufw status"];
                for aufruf in einrichtung.prozess.aufrufe.borrow().iter() {
                    let zeile = aufruf.join(" ");
                    assert!(lesend.iter().any(|anfang| zeile.starts_with(anfang)), "{zeile}");
                }
                let text = String::from_utf8(aus).expect("Text");
                assert!(
                    text.starts_with("- Systempakete: fehlt\n- Benutzer pruef, seite, freigabe, vorschau: fehlt\n- Ordner und Rechte unter /srv: fehlt\n- Einstellungen dieses Rechners: fertig\n"),
                    "{text}"
                );
                assert!(text.ends_with("- Firewall für Seite, Vorschau und SSH aus dem Heimnetz: fehlt\n12 Schritte offen\n"), "{text}");
                assert!(text.contains("- Einstellungen dieses Rechners: fertig\n- VAPID-Schlüssel für Eilmeldungen: fehlt\n"), "{text}");
            }

            #[test]
            fn abbruch_ohne_root_ubuntu_und_python() {
                let (wurzel, mut einrichtung) = einrichtung("abbruch", vec![("python3 -c", 1, "")]);
                einrichtung.root = || false;
                fs::write(wurzel.join("etc/os-release"), "NAME=Debian\n").expect("os-release");
                let mut aus = Vec::new();
                assert_eq!(einrichtung.ausfuehren(false, &mut aus).expect("Lauf"), 2);
                assert_eq!(String::from_utf8(aus).expect("Text"), "Abbruch: Die Einrichtung läuft als root, Der Rechner läuft mit Ubuntu, Python ist mindestens 3.12\n");
                assert!(Einrichtungslage { root: true, ubuntu: true, python: true }.broken().is_empty());
            }

            #[test]
            fn der_vapid_schritt_legt_das_paar_einmal_an_und_uebergibt_es_der_seite() {
                let (wurzel, einrichtung) = einrichtung("vapid", vec![]);
                fs::create_dir_all(wurzel.join("srv/seite")).expect("Ordner");
                let datei = wurzel.join("srv/seite/vapid.json");
                assert!(einrichtung.vapid_fehlt());
                einrichtung.vapid().expect("Schritt");
                assert!(!einrichtung.vapid_fehlt(), "danach ist der Schritt erledigt");
                assert_eq!(fs::metadata(&datei).expect("Datei").permissions().mode() & 0o777, 0o600, "nur der Besitzer liest");
                assert!(einrichtung.besitzer.0.borrow().contains(&(datei.clone(), 902, 902)), "die Datei gehört dem Benutzer der Seite");
                let vorher = fs::read(&datei).expect("Datei");
                einrichtung.vapid().expect("zweites Mal");
                assert_eq!(fs::read(&datei).expect("Datei"), vorher, "ein vorhandenes Paar bleibt");
                assert!(crate::Einrichtung::<Anlage, Uebergabe>::SCHRITTE.iter().any(|(titel, _, _)| *titel == "VAPID-Schlüssel für Eilmeldungen"));
            }

            #[test]
            fn der_vapid_schritt_ueberschreibt_nichts_und_meldet_unbrauchbares() {
                let (wurzel, einrichtung) = einrichtung("vapid-kaputt", vec![]);
                fs::create_dir_all(wurzel.join("srv/seite")).expect("Ordner");
                let datei = wurzel.join("srv/seite/vapid.json");
                fs::write(&datei, "kaputt").expect("Datei");
                assert!(einrichtung.vapid_fehlt());
                let fehler = einrichtung.vapid().expect_err("kaputtes Paar");
                assert!(fehler.contains("unlesbar"), "{fehler}");
                assert_eq!(fs::read_to_string(&datei).expect("Datei"), "kaputt", "nichts überschrieben");
                assert!(einrichtung.besitzer.0.borrow().is_empty());
                let (_, ohne_ordner) = self::einrichtung("vapid-ohne-ordner", vec![]);
                assert!(ohne_ordner.vapid().is_err(), "Gegenprobe: ohne den Ordner der Seite scheitert der Schritt sichtbar");
            }

            #[test]
            fn einrichten_geht_jeden_schritt() {
                let (wurzel, einrichtung) = einrichtung("voll", vec![("id ", 1, ""), ("systemctl is-enabled", 0, ""), ("ufw status", 0, "Status: active\n"), ("sh -c curl -fsSL", 1, "")]);
                einrichtung.pakete().expect("Pakete");
                einrichtung.benutzer().expect("Benutzer");
                einrichtung.code_einspielen().expect("Code");
                einrichtung.rust().expect("Rust");
                einrichtung.uv().expect("uv");
                let fehler = einrichtung.claude().expect_err("Claude scheitert in der Attrappe");
                assert!(fehler.starts_with("sh -c curl -fsSL"), "{fehler}");
                assert!(!wurzel.join("root/werft-claude").exists());
                assert!(!einrichtung.code_anders());
                match einrichtung.ordner() {
                    Ok(()) => assert_eq!(fs::metadata(wurzel.join("srv/auftrag/entscheidung")).expect("Ordner").permissions().mode() & 0o7777, 0o2770),
                    Err(grund) => assert!(!crate::Startpaket::als_root() && grund == "/srv/auftrag/entscheidung: Operation not permitted (os error 1)", "{grund}"),
                }
                assert_eq!(fs::metadata(wurzel.join("srv/pruef")).expect("Ordner").permissions().mode() & 0o7777, 0o750);
                assert_eq!(fs::metadata(wurzel.join("srv/freigabe/.config/freigabe")).expect("Ordner").permissions().mode() & 0o7777, 0o700);
                assert!(einrichtung.besitzer.0.borrow().contains(&(wurzel.join("srv/auftrag/entscheidung"), 903, 902)));
                assert_eq!(fs::read_to_string(wurzel.join("opt/strecke/strecke.py")).expect("Code"), "neu\n");
                assert!(!wurzel.join("opt/strecke/systemd").exists());
                let aufrufe: Vec<String> = einrichtung.prozess.aufrufe.borrow().iter().map(|aufruf| aufruf.join(" ")).collect();
                assert!(aufrufe.iter().any(|zeile| zeile.starts_with("apt-get install -y -q git curl")));
                assert!(aufrufe.iter().any(|zeile| zeile.starts_with("useradd --system --home-dir /srv/freigabe")));
                assert!(aufrufe.iter().any(|zeile| zeile == "usermod -aG pruef freigabe"));
                assert!(aufrufe.iter().any(|zeile| zeile.starts_with("runuser -u vorschau -- env -i HOME=/srv/vorschau")));
            }

            #[test]
            fn dienste_und_firewall_aus_den_einstellungen() {
                let (wurzel, einrichtung) = einrichtung("dienste", vec![("ufw status", 0, "Status: active\n22/tcp ALLOW 10.1.2.0/24\n")]);
                assert!(einrichtung.einheiten_anders());
                einrichtung.einheiten().expect("Dienste");
                assert_eq!(fs::read_to_string(wurzel.join("etc/systemd/system/pruef-seite.service")).expect("Einheit"), "[Unit]\n");
                assert_eq!(fs::read_to_string(wurzel.join("etc/systemd/system/freigabe.service.d/werft-sperre.conf")).expect("Sperre"), "[Service]\nInaccessiblePaths=-/home/x\n");
                assert!(wurzel.join("etc/systemd/system/werft-vorschau@.service").is_file());
                assert!(einrichtung.firewall_fehlt());
                einrichtung.firewall().expect("Firewall");
                let aufrufe: Vec<String> = einrichtung.prozess.aufrufe.borrow().iter().map(|aufruf| aufruf.join(" ")).collect();
                assert!(aufrufe.contains(&"ufw allow from 10.1.2.0/24 to any port 9001:9020 proto tcp comment werft 9001:9020".to_string()));
                assert!(!aufrufe.iter().any(|zeile| zeile == "ufw --force enable"));
                assert!(aufrufe.iter().any(|zeile| zeile.starts_with("systemctl enable --now pruef-seite.service pruef-lauf.timer")));
            }

            #[test]
            fn einstellungen_werden_erkannt() {
                let route = r#"[{"dst":"default","gateway":"192.168.178.1","dev":"eno1","protocol":"dhcp","prefsrc":"192.168.178.38","metric":100,"flags":[]}]"#;
                let schnitt = r#"[{"ifindex":2,"ifname":"eno1","addr_info":[{"family":"inet","local":"192.168.178.38","prefixlen":24}]}]"#;
                let einstellungen = Einrichtung::<Anlage, Uebergabe>::erkennen(route, schnitt).expect("erkannt");
                assert_eq!(einstellungen.wert("adresse"), Some(&JsonWert::Text("192.168.178.38".into())));
                assert_eq!(einstellungen.wert("netze"), Some(&JsonWert::Liste(vec![JsonWert::Text("192.168.178.0/24".into())])));
                assert_eq!(Einrichtung::<Anlage, Uebergabe>::erkennen("", "").err().as_deref(), Some("Keine Standardroute gefunden. Ist der Rechner im Netz?"));
                assert!(Einrichtung::<Anlage, Uebergabe>::erkennen(route, "[]").is_err());
                let (wurzel, einrichtung) = einrichtung("erkennen", vec![("ip -4 -j route", 0, route), ("ip -4 -j addr", 0, schnitt)]);
                fs::remove_file(wurzel.join(Ort::EINSTELLUNGEN.trim_start_matches('/'))).expect("weg");
                assert!(einrichtung.einstellungen_fehlen());
                einrichtung.einstellungen_anlegen().expect("angelegt");
                assert_eq!(einrichtung.einstellungen().wert("adresse"), Some(&JsonWert::Text("192.168.178.38".into())));
                assert_eq!(fs::metadata(wurzel.join("etc/werft/einstellungen.json")).expect("Datei").permissions().mode() & 0o7777, 0o644);
            }

            #[test]
            fn befehle_im_register() {
                assert!(Werft::suchen("aktualisieren").is_some() && Werft::suchen("installieren").is_some());
                assert!(Werft.broken().is_empty());
                let mut aus = Vec::new();
                assert_eq!(crate::AktualisierungBefehl::installieren(&["--nein".into()], &mut aus).err().as_deref(), Some("Aufruf: werft installieren [--pruefen]"));
                assert_eq!(crate::AktualisierungBefehl::aktualisieren(&["x".into()], &mut aus).err().as_deref(), Some("Aufruf: werft aktualisieren"));
            }
        }

        mod push {
            use std::{cell::RefCell, collections::HashMap, fs};

            use crate::fundament::tests::{Netzattrappe, fundament::mitschreiben, ordner};
            use crate::{Abo, Abos, Ausgang, Domain, Eilmeldung, Eilmeldungen, Ereignis, JsonLeser, JsonWert, Netzfehler, Part, Pushdienst, Secret, Tier, Uhr, Vapid, Versender};

            const SCHLUESSEL: &str = "BGa4N1PI79lboMR_YrwCiCsgp35DRvedt7opHcf0yM3iOBTSoQYqQLwWxAfRKE6tsDnReWmhsImkhDF_DBdkNSU";
            const GEHEIMNIS: &str = "EvcWjEgzr4rbvhfi3yds0A";
            const FCM: &str = "https://fcm.googleapis.com/fcm/send/geheimer-pfad-eins";
            const MOZILLA: &str = "https://updates.push.services.mozilla.com/wpush/v2/geheimer-pfad-zwei";
            const APPLE: &str = "https://web.push.apple.com/geheimer-pfad-drei";
            const ABSENDER: &str = "https://werft.example.org";

            struct Pushattrappe {
                antworten: RefCell<HashMap<String, Ausgang>>,
                gesehen: RefCell<Vec<(String, Ereignis, JsonWert)>>,
            }

            impl Part for Pushattrappe {
                type Level = Tier<3>;
                const NAME: &'static str = "Pushattrappe";
            }

            impl Domain for Pushattrappe {}

            impl Versender for Pushattrappe {
                fn senden(&self, abo: &Abo, meldung: &Eilmeldung) -> Ausgang {
                    let nutzlast = JsonLeser::lesen(&meldung.nutzlast()).expect("Nutzlast ist JSON");
                    self.gesehen.borrow_mut().push((abo.geraet.clone(), meldung.ereignis, nutzlast));
                    self.antworten.borrow().get(&abo.geraet).cloned().unwrap_or(Ausgang::Zugestellt)
                }
            }

            impl Pushattrappe {
                fn neu(antworten: &[(&str, Ausgang)]) -> Self {
                    Self { antworten: RefCell::new(antworten.iter().map(|(endpunkt, ausgang)| (Abo::kennung(endpunkt), ausgang.clone())).collect()), gesehen: RefCell::new(Vec::new()) }
                }
            }

            fn abo(endpoint: &str, name: &str) -> Abo {
                let text = |wert: &str| serde_json::to_string(wert).expect("Text");
                let daten = format!(r#"{{"endpoint": {}, "keys": {{"p256dh": {}, "auth": {}}}, "name": {}}}"#, text(endpoint), text(SCHLUESSEL), text(GEHEIMNIS), text(name));
                Abo::lesen(&JsonLeser::lesen(daten.as_bytes()).expect("JSON"), 1.0).expect("gültiges Abo")
            }

            fn abos(name: &str, endpunkte: &[&str]) -> Abos {
                let abos = Abos::an(&ordner(name).join("push.json"));
                for endpunkt in endpunkte {
                    abos.abonnieren(&abo(endpunkt, "Gerät")).expect("Abo");
                }
                abos
            }

            fn feld(wert: &JsonWert, name: &str) -> String {
                match wert.feld(name) {
                    Some(JsonWert::Text(text)) => text.clone(),
                    _ => String::new(),
                }
            }

            fn dienst(antworten: Vec<Result<crate::Antwort, Netzfehler>>) -> (String, Pushdienst<Netzattrappe>) {
                let privat = Vapid::erzeugen().expect("Schlüssel");
                (privat.clone(), Pushdienst::mit(&privat, ABSENDER, Netzattrappe::mit(antworten)))
            }

            #[test]
            fn die_sieben_ereignisse_haben_feste_kennungen_titel_und_dringlichkeit() {
                let titel: Vec<&str> = Ereignis::ALLE.iter().map(|ereignis| ereignis.titel()).collect();
                assert_eq!(titel, ["Auftrag fertig", "Auftrag gescheitert", "Auftrag angehalten", "Warteschlange angehalten", "Prüfung rot", "Budget fast leer", "Dienst ausgefallen"]);
                let mut kennungen: Vec<&str> = Ereignis::ALLE.iter().map(|ereignis| ereignis.kennung()).collect();
                kennungen.sort_unstable();
                kennungen.dedup();
                assert_eq!(kennungen.len(), 7, "jede Kennung einmalig");
                for ereignis in Ereignis::ALLE {
                    assert_eq!(Ereignis::aus_kennung(ereignis.kennung()), Some(ereignis));
                    assert_eq!(ereignis.dringend(), ereignis != Ereignis::AuftragFertig, "{ereignis:?}");
                    assert!(!ereignis.marke().is_empty());
                }
                for unbekannt in ["", "auftrag", "Auftrag_fertig", "auftrag_fertig ", "x"] {
                    assert_eq!(Ereignis::aus_kennung(unbekannt), None, "{unbekannt:?}");
                }
            }

            #[test]
            fn der_auftragsstatus_ordnet_das_richtige_ereignis_zu_und_nur_dieses() {
                assert_eq!(Ereignis::aus_auftrag("fertig"), Some(Ereignis::AuftragFertig));
                assert_eq!(Ereignis::aus_auftrag("gescheitert"), Some(Ereignis::AuftragGescheitert));
                assert_eq!(Ereignis::aus_auftrag("angehalten"), Some(Ereignis::AuftragAngehalten));
                for ohne in ["", "baut", "pausiert", "in Arbeit", "geplant", "Fertig", "abgebrochen", "fertig "] {
                    assert_eq!(Ereignis::aus_auftrag(ohne), None, "Gegenprobe: {ohne:?} ist keine Eilmeldung");
                }
                let meldungen = Eilmeldungen::neu(abos("push-zuordnung", &[FCM]), Pushattrappe::neu(&[]));
                assert_eq!(meldungen.auftrag("pausiert", "werft", "x"), None);
                assert!(meldungen.versender.gesehen.borrow().is_empty(), "ohne Ereignis geht nichts raus");
                let bericht = meldungen.auftrag("gescheitert", "werft", "Teil 2 ist rot").expect("Bericht");
                assert_eq!((bericht.zugestellt, bericht.abgelaufen, bericht.fehlgeschlagen), (1, 0, 0));
                assert_eq!(meldungen.versender.gesehen.borrow()[0].1, Ereignis::AuftragGescheitert);
            }

            #[test]
            fn die_eilmeldung_kuerzt_schwaerzt_und_haelt_ihre_regeln() {
                let lang = Eilmeldung::neu(Ereignis::PruefungRot, &"p".repeat(500), &format!("{}\nzwei\u{7}", "ä".repeat(900)));
                assert!(lang.broken().is_empty(), "{:?}", lang.broken());
                assert_eq!((lang.projekt.chars().count(), lang.text.chars().count()), (Eilmeldung::PROJEKT, Eilmeldung::TEXT));
                assert!(!lang.text.contains(['\n', '\u{7}']), "keine Steuerzeichen");
                let geheim = Eilmeldung::neu(Ereignis::DienstAusgefallen, "werft", "Schlüssel sk-ant-api03-abcdefghijklmnop im Text");
                assert!(!geheim.text.contains("sk-ant-api03") && geheim.broken().is_empty(), "{}", geheim.text);
                let roh = Eilmeldung { ereignis: Ereignis::DienstAusgefallen, projekt: String::new(), text: "sk-ant-api03-abcdefghijklmnop".into() };
                assert_eq!(roh.broken(), vec!["Der Text verrät keinen Schlüssel"], "Gegenprobe: ungereinigt bricht die Regel");
                let zu_lang = Eilmeldung { ereignis: Ereignis::BudgetFastLeer, projekt: "p".repeat(81), text: "t".repeat(301) };
                assert_eq!(zu_lang.broken(), vec!["Das Projekt ist höchstens 80 Zeichen lang", "Der Text ist höchstens 300 Zeichen lang"]);
                let nutzlast = JsonLeser::lesen(&geheim.nutzlast()).expect("JSON");
                assert_eq!(feld(&nutzlast, "ereignis"), "dienst_ausgefallen");
                assert_eq!(feld(&nutzlast, "titel"), "Werft: werft dienst ausgefallen");
                assert_eq!(feld(&nutzlast, "projekt"), "werft");
                let ohne_projekt = JsonLeser::lesen(&Eilmeldung::neu(Ereignis::BudgetFastLeer, "", "x").nutzlast()).expect("JSON");
                assert_eq!(feld(&ohne_projekt, "titel"), "Werft: Budget fast leer");
            }

            #[test]
            fn der_pushdienst_baut_ein_verschluesseltes_gesuch_mit_vapid() {
                let (privat, dienst) = dienst(vec![Netzattrappe::antwort(201, b"")]);
                let meldung = Eilmeldung::neu(Ereignis::AuftragGescheitert, "werft", "Teil 2 ist nach 10 Versuchen rot");
                assert!(dienst.broken().is_empty());
                let ausgang = dienst.senden(&abo(FCM, "Handy"), &meldung);
                assert_eq!(ausgang, Ausgang::Zugestellt);
                let gesuche = dienst.anfrage.gesuche();
                assert_eq!(gesuche.len(), 1);
                let gesuch = &gesuche[0];
                assert_eq!((gesuch.methode.as_str(), gesuch.adresse.as_str()), ("POST", FCM));
                assert_eq!(gesuch.kopfwert("TTL"), Some("86400"));
                assert_eq!(gesuch.kopfwert("Urgency"), Some("high"));
                assert_eq!(gesuch.kopfwert("Content-Encoding"), Some("aes128gcm"));
                assert!(gesuch.kopfwert("Content-Length").is_none(), "die Länge setzt die Netzschicht");
                let inhalt = gesuch.inhalt.as_deref().expect("Inhalt");
                assert!(inhalt.len() > 100 && inhalt.len() <= 4_096, "{}", inhalt.len());
                assert!(!String::from_utf8_lossy(inhalt).contains("Teil 2") && !inhalt.windows(5).any(|fenster| fenster == b"werft"), "die Nutzlast ist verschlüsselt");
                let kopf = gesuch.kopfwert("Authorization").expect("VAPID");
                let (jwt, schluessel) = kopf.strip_prefix("vapid t=").and_then(|rest| rest.split_once(", k=")).expect(kopf);
                assert_eq!(schluessel, Vapid::oeffentlich(&privat).expect("öffentlich"), "der Empfänger prüft gegen unseren öffentlichen Schlüssel");
                let teile: Vec<&str> = jwt.split('.').collect();
                assert_eq!(teile.len(), 3, "{jwt}");
                let ansprueche = JsonLeser::lesen(&Secret::entbase64url(teile[1]).expect("Ansprüche")).expect("JSON");
                assert_eq!((feld(&ansprueche, "aud"), feld(&ansprueche, "sub")), ("https://fcm.googleapis.com".to_owned(), ABSENDER.to_owned()));
                let bis = match ansprueche.feld("exp") {
                    Some(JsonWert::Ganz(zahl)) => zahl.parse::<f64>().expect("Zahl"),
                    Some(JsonWert::Komma(zahl)) => *zahl,
                    anders => panic!("exp fehlt: {anders:?}"),
                };
                assert!(bis > Uhr::jetzt() && bis < Uhr::jetzt() + 13.0 * 3_600.0, "{bis}");
                let (_, normal) = self::dienst(vec![Netzattrappe::antwort(201, b"")]);
                normal.senden(&abo(FCM, "Handy"), &Eilmeldung::neu(Ereignis::AuftragFertig, "werft", "fertig"));
                assert_eq!(normal.anfrage.gesuche()[0].kopfwert("Urgency"), Some("normal"), "Gegenprobe: fertig ist nicht dringend");
            }

            #[test]
            fn die_antworten_der_push_stelle_werden_richtig_zugeordnet() {
                let (_, dienst) = dienst(
                    [201_u16, 200, 202, 404, 410, 400, 401, 403, 413, 429, 500, 503]
                        .into_iter()
                        .map(|code| Netzattrappe::antwort(code, b"{}"))
                        .chain([Err(Netzfehler::Verbindung { wo: format!("POST {FCM}"), grund: format!("{FCM} nicht erreichbar") })])
                        .collect(),
                );
                let meldung = Eilmeldung::neu(Ereignis::PruefungRot, "werft", "rot");
                let handy = abo(FCM, "Handy");
                let mut ausgaenge = Vec::new();
                for _ in 0..13 {
                    ausgaenge.push(dienst.senden(&handy, &meldung));
                }
                assert_eq!(ausgaenge[..3], [Ausgang::Zugestellt, Ausgang::Zugestellt, Ausgang::Zugestellt]);
                assert_eq!(ausgaenge[3..5], [Ausgang::Abgelaufen, Ausgang::Abgelaufen], "nur 404 und 410 heißen abgelaufen");
                for (stelle, code) in [(5, 400), (6, 401), (7, 403), (8, 413), (9, 429), (10, 500), (11, 503)] {
                    assert_eq!(ausgaenge[stelle], Ausgang::Fehler(format!("Push-Stelle antwortete mit Code {code}")), "Gegenprobe: {code} entfernt kein Abo");
                }
                match &ausgaenge[12] {
                    Ausgang::Fehler(grund) => assert!(!grund.contains("geheimer-pfad") && grund.contains("fcm.googleapis.com"), "{grund}"),
                    anders => panic!("{anders:?}"),
                }
            }

            #[test]
            fn das_protokoll_nennt_geraet_und_rechner_aber_nie_endpunkt_schluessel_oder_nutzlast() {
                let (privat, dienst) = dienst(vec![
                    Netzattrappe::antwort(201, b""),
                    Netzattrappe::antwort(410, b""),
                    Err(Netzfehler::Verbindung { wo: format!("POST {MOZILLA}"), grund: format!("{MOZILLA} Zeitüberschreitung") }),
                ]);
                let meldung = Eilmeldung::neu(Ereignis::AuftragFertig, "werft", "Geheimtext im Auftrag");
                let handy = abo(FCM, "Handy");
                let (_, protokoll) = mitschreiben(|| {
                    dienst.senden(&handy, &meldung);
                    dienst.senden(&abo(APPLE, "iPad"), &meldung);
                    dienst.senden(&abo(MOZILLA, "Laptop"), &meldung);
                });
                assert!(
                    protokoll.contains(&handy.geraet) && protokoll.contains("fcm.googleapis.com") && protokoll.contains("Abo abgelaufen") && protokoll.contains("Zeitüberschreitung"),
                    "{protokoll}"
                );
                for geheim in ["geheimer-pfad", FCM, SCHLUESSEL, GEHEIMNIS, privat.as_str(), "Geheimtext"] {
                    assert!(!protokoll.contains(geheim), "{geheim} steht im Protokoll: {protokoll}");
                }
            }

            #[test]
            fn ein_unbrauchbarer_schluessel_oder_ein_kaputtes_abo_geht_nie_ins_netz() {
                let schlecht = Pushdienst::mit("kein-schluessel", ABSENDER, Netzattrappe::mit(vec![]));
                assert_eq!(schlecht.broken(), vec!["Der VAPID-Schlüssel ist brauchbar"]);
                let meldung = Eilmeldung::neu(Ereignis::AuftragFertig, "werft", "x");
                assert!(matches!(schlecht.senden(&abo(FCM, "Handy"), &meldung), Ausgang::Fehler(_)));
                assert!(schlecht.anfrage.gesuche().is_empty());
                let ohne_absender = Pushdienst::mit(&Vapid::erzeugen().expect("Schlüssel"), "werft.example.org", Netzattrappe::mit(vec![]));
                assert_eq!(ohne_absender.broken(), vec!["Der Absender ist eine https- oder mailto-Adresse"]);
                let (_, gut) = dienst(vec![Netzattrappe::antwort(201, b"")]);
                let mut kaputt = abo(FCM, "Handy");
                kaputt.p256dh = "kaputt".into();
                match gut.senden(&kaputt, &meldung) {
                    Ausgang::Fehler(grund) => assert!(!grund.contains("geheimer-pfad"), "{grund}"),
                    anders => panic!("{anders:?}"),
                }
                assert!(gut.anfrage.gesuche().is_empty(), "ein kaputtes Abo erreicht das Netz nie");
                assert_eq!(gut.senden(&abo(FCM, "Handy"), &meldung), Ausgang::Zugestellt, "Gegenprobe: das gültige Abo geht raus");
            }

            #[test]
            fn jedes_ereignis_erreicht_jedes_geraet_mit_passender_nutzlast() {
                let meldungen = Eilmeldungen::neu(abos("push-alle", &[FCM, MOZILLA, APPLE]), Pushattrappe::neu(&[]));
                for ereignis in Ereignis::ALLE {
                    let bericht = meldungen.melden(ereignis, "werft", "Ein Satz dazu");
                    assert_eq!((bericht.zugestellt, bericht.abgelaufen, bericht.fehlgeschlagen), (3, 0, 0), "{ereignis:?}");
                }
                let gesehen = meldungen.versender.gesehen.borrow();
                assert_eq!(gesehen.len(), 21);
                for (stelle, ereignis) in Ereignis::ALLE.into_iter().enumerate() {
                    let geraete: Vec<&str> = gesehen[stelle * 3..stelle * 3 + 3].iter().map(|(geraet, _, _)| geraet.as_str()).collect();
                    assert_eq!(geraete, [Abo::kennung(FCM), Abo::kennung(MOZILLA), Abo::kennung(APPLE)], "jedes Gerät genau einmal je Ereignis");
                    let (_, gemeldet, nutzlast) = &gesehen[stelle * 3];
                    assert_eq!(*gemeldet, ereignis);
                    assert_eq!((feld(nutzlast, "ereignis"), feld(nutzlast, "text"), feld(nutzlast, "marke")), (ereignis.kennung().to_owned(), "Ein Satz dazu".to_owned(), ereignis.marke().to_owned()));
                    assert!(feld(nutzlast, "titel").starts_with("Werft: werft "), "{ereignis:?}");
                }
            }

            #[test]
            fn abgelaufene_abos_werden_entfernt_fehlgeschlagene_und_gute_bleiben() {
                let meldungen = Eilmeldungen::neu(
                    abos("push-abgelaufen", &[FCM, MOZILLA, APPLE]),
                    Pushattrappe::neu(&[(MOZILLA, Ausgang::Abgelaufen), (APPLE, Ausgang::Fehler("Push-Stelle antwortete mit Code 500".into()))]),
                );
                let bericht = meldungen.melden(Ereignis::PruefungRot, "werft", "rot");
                assert_eq!((bericht.zugestellt, bericht.abgelaufen, bericht.fehlgeschlagen), (1, 1, 1));
                let uebrig: Vec<String> = meldungen.abos.alle().into_iter().map(|abo| abo.endpoint).collect();
                assert_eq!(uebrig, [FCM, APPLE], "nur das abgelaufene Abo ist weg, ein Fehler allein entfernt nichts");
                let zweiter = meldungen.melden(Ereignis::BudgetFastLeer, "werft", "wenig");
                assert_eq!((zweiter.zugestellt, zweiter.abgelaufen, zweiter.fehlgeschlagen), (1, 0, 1), "das entfernte Abo wird nicht mehr angesprochen");
                assert_eq!(meldungen.versender.gesehen.borrow().len(), 5);
            }

            #[test]
            fn ohne_abos_oder_mit_kaputter_datei_wird_nichts_gesendet_und_nichts_bricht() {
                let leer = Eilmeldungen::neu(abos("push-leer", &[]), Pushattrappe::neu(&[]));
                let bericht = leer.melden(Ereignis::DienstAusgefallen, "werft", "aus");
                assert_eq!((bericht.zugestellt, bericht.abgelaufen, bericht.fehlgeschlagen), (0, 0, 0));
                assert!(leer.versender.gesehen.borrow().is_empty());
                fs::write(&leer.abos.datei, "kein json").expect("Datei");
                assert_eq!(leer.melden(Ereignis::DienstAusgefallen, "werft", "aus").zugestellt, 0);
                let fremd = Eilmeldungen::neu(Abos::an(&ordner("push-regel").join("fehlt/push.json")), Pushattrappe::neu(&[]));
                assert_eq!(fremd.broken(), vec!["Die Abos sind gültig"]);
                assert!(leer.broken().is_empty());
            }

            #[test]
            fn mit_ersetztem_push_dienst_geht_versand_und_entfernen_durch_die_ganze_kette() {
                let (_, dienst) = dienst(vec![Netzattrappe::antwort(201, b""), Netzattrappe::antwort(410, b""), Netzattrappe::antwort(404, b"")]);
                let meldungen = Eilmeldungen::neu(abos("push-kette", &[FCM, MOZILLA, APPLE]), dienst);
                let bericht = meldungen.auftrag("fertig", "werft", "Alle Teile sind gebaut").expect("Bericht");
                assert_eq!((bericht.zugestellt, bericht.abgelaufen, bericht.fehlgeschlagen), (1, 2, 0));
                let adressen: Vec<String> = meldungen.versender.anfrage.gesuche().into_iter().map(|gesuch| gesuch.adresse).collect();
                assert_eq!(adressen, [FCM, MOZILLA, APPLE]);
                assert_eq!(meldungen.abos.alle().into_iter().map(|abo| abo.endpoint).collect::<Vec<_>>(), [FCM], "410 und 404 haben ihre Abos entfernt");
            }
        }

        mod vorschau {
            use std::{
                cell::RefCell,
                fs,
                os::unix::fs::PermissionsExt,
                path::{Path, PathBuf},
                sync::atomic::{AtomicUsize, Ordering},
                time::Duration,
            };

            use crate::{
                Antwort, Ausgabe, Befehl, Einstellungen, Fehlschlag, Foundation, Gesuch, JsonLeser, JsonSchreiber, JsonWert, Netzfehler, Ort, Part, Projekt, Projektliste, Prozess, Tagebuch, Tier,
                Vorschau, VorschauBefehl, Vorschaubrief, Werft, fundament::tests::Netzattrappe,
            };

            const EINHEIT: &str = include_str!("../tests/beispiele/vorschau-einheit.service");
            const STAND: &[u8] = include_bytes!("../tests/beispiele/vorschau-stand.json");
            const PYTHON: &str = "/usr/bin/python3 -B /opt/strecke/strecke.py";
            const LISTE: &str = r#"{"projekte": {"demo": {"titel": "Demo", "github": "beispiel/demo"}, "ohne": {"titel": "Ohne Repo"}}}"#;

            struct Bauhof {
                aufrufe: RefCell<Vec<Vec<String>>>,
                fassung: RefCell<(&'static str, bool)>,
                scheitern: Option<&'static str>,
            }

            impl Part for Bauhof {
                type Level = Tier<1>;
                const NAME: &'static str = "Bauhof";
            }

            impl Foundation for Bauhof {}

            impl Prozess for Bauhof {
                fn starten(&self, befehl: &Befehl) -> Result<Ausgabe, Fehlschlag> {
                    let teile: Vec<String> = befehl.argumente.iter().map(|teil| teil.to_string_lossy().into_owned()).collect();
                    self.aufrufe.borrow_mut().push(teile.clone());
                    let hat = |wort: &str| teile.iter().any(|teil| teil == wort);
                    if self.scheitern.is_some_and(hat) {
                        return Ok(Ausgabe { code: 1, aus: "aus\n".into(), fehler: format!("  {}kaputt\n", "x".repeat(900)) });
                    }
                    let (programm, gut) = *self.fassung.borrow();
                    if hat("clone") {
                        let ziel = PathBuf::from(teile.last().expect("Ziel"));
                        fs::create_dir_all(ziel.join("src")).expect("Ordner");
                        fs::write(ziel.join("Cargo.toml"), format!("[package]\nname = \"{programm}\"\n")).expect("Manifest");
                        fs::write(ziel.join("src/main.rs"), "fn main() {}\n").expect("Quelle");
                        if gut {
                            fs::write(ziel.join("gut"), "").expect("Marke");
                        }
                    }
                    if hat("build") {
                        let ordner = teile.iter().find_map(|teil| teil.strip_prefix("--working-directory=")).expect("Arbeitsordner");
                        let release = Path::new(ordner).join("target/release");
                        fs::create_dir_all(&release).expect("Ordner");
                        fs::write(release.join(programm), "").expect("Programm");
                    }
                    Ok(Ausgabe { code: 0, aus: if hat("rev-parse") { "abc1234\n".into() } else { String::new() }, fehler: String::new() })
                }
            }

            struct Pforte {
                code: PathBuf,
            }

            impl Part for Pforte {
                type Level = Tier<1>;
                const NAME: &'static str = "Pforte";
            }

            impl Foundation for Pforte {}

            impl crate::Anfrage for Pforte {
                fn senden(&self, gesuch: &Gesuch) -> Result<Antwort, Netzfehler> {
                    assert_eq!(gesuch.adresse, "http://127.0.0.1:9001/");
                    assert_eq!(gesuch.zeit, Duration::from_secs(5));
                    if self.code.join("demo/gut").is_file() { Ok(Antwort { code: 404, inhalt: Vec::new() }) } else { Err(Netzfehler::Verbindung { wo: gesuch.wo(), grund: "still".into() }) }
                }
            }

            fn einstellungen(gesperrt: &[&str]) -> Einstellungen {
                let mut einstellungen = Einstellungen::standard();
                einstellungen.mischen(vec![("gesperrt".into(), JsonWert::Liste(gesperrt.iter().map(|pfad| JsonWert::Text((*pfad).into())).collect()))]);
                einstellungen
            }

            fn werft(name: &str) -> (PathBuf, Vorschau<Bauhof, Pforte>) {
                let wurzel = crate::fundament::tests::ordner(&format!("vorschau-{name}"));
                for ordner in ["srv/vorschau/projekte", "srv/auftrag/vorschau", "srv/seite", "etc/systemd/system"] {
                    fs::create_dir_all(wurzel.join(ordner)).expect("Ordner");
                }
                fs::write(wurzel.join("srv/seite/projekte.json"), LISTE).expect("Liste");
                let tagebuch = Tagebuch { ziel: Some(wurzel.join("tagebuch.jsonl")), quellen: vec![wurzel.join("tagebuch.jsonl")] };
                let bauhof = Bauhof { aufrufe: RefCell::new(Vec::new()), fassung: RefCell::new(("demo-alt", true)), scheitern: None };
                let pforte = Pforte { code: wurzel.join("srv/vorschau/projekte") };
                let mut vorschau = Vorschau::mit(wurzel.clone(), &einstellungen(&["/srv/geheim"]), PYTHON.into(), Some(tagebuch), bauhof, pforte);
                vorschau.uhr = || 1_796_807_730.5;
                vorschau.root = || true;
                vorschau.warten = Duration::from_millis(40);
                vorschau.nochmal = Duration::from_millis(40);
                vorschau.takt = Duration::from_millis(5);
                (wurzel, vorschau)
            }

            fn projekt(vorschau: &Vorschau<Bauhof, Pforte>, kennung: &str) -> Projekt {
                let liste = Projektliste::oeffnen(&vorschau.ort(Ort::PROJEKTLISTE));
                Projekt::aus(&liste, kennung, &vorschau.ort(Ort::PROJEKTE), &vorschau.ort(Ort::REGELN), PathBuf::from("/opt/strecke/werft"))
            }

            fn feld(vorschau: &Vorschau<Bauhof, Pforte>, kennung: &str, name: &str) -> String {
                Projektliste::wort(vorschau.eintrag(kennung).expect("Eintrag").feld(name))
            }

            fn aufrufe(vorschau: &Vorschau<Bauhof, Pforte>) -> Vec<Vec<String>> {
                vorschau.prozess.aufrufe.borrow_mut().drain(..).collect()
            }

            fn kern(aufruf: &[String]) -> Vec<String> {
                match aufruf.iter().position(|teil| !teil.starts_with("--") && teil != "systemd-run") {
                    Some(stelle) if aufruf[0] == "systemd-run" => aufruf[stelle..].to_vec(),
                    _ => aufruf.to_vec(),
                }
            }

            #[test]
            fn regeln_mit_gegenprobe() {
                let (wurzel, vorschau) = werft("regeln");
                let gut = Vorschaubrief::aus(&projekt(&vorschau, "demo"), true);
                assert!(gut.broken().is_empty(), "Gegenprobe: alles erfüllt");
                assert_eq!(Vorschaubrief::aus(&projekt(&vorschau, "demo"), false).broken(), vec!["Das Einspielen läuft als root"]);
                for kennung in ["ohne", "fremd", "werft"] {
                    assert_eq!(Vorschaubrief::aus(&projekt(&vorschau, kennung), true).broken(), vec!["Der Brief nennt ein Projekt mit GitHub-Repo"], "{kennung}");
                }
                let mut selbst = Vorschaubrief::aus(&projekt(&vorschau, "demo"), true);
                selbst.selbst = true;
                assert_eq!(selbst.broken(), vec!["Der Brief nennt ein Projekt mit GitHub-Repo"]);
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn einheit_byte_fuer_byte_wie_python() {
                let (wurzel, mut vorschau) = werft("einheit");
                vorschau.gesperrt = vec!["/srv/geheim".into(), "/home/zweiter rechner".into()];
                assert_eq!(vorschau.einheit(), EINHEIT);
                let ohne = Vorschau::mit(wurzel.clone(), &einstellungen(&[]), PYTHON.into(), None, Prozess0, Netzattrappe::mit(Vec::new()));
                assert!(ohne.einheit().contains("\nInaccessiblePaths=/srv/pruef /srv/freigabe /srv/seite /srv/auftrag \nReadOnlyPaths=/srv/vorschau/werft\n"), "wie Python mit Leerzeichen am Ende");
                let mut zahl = Einstellungen::standard();
                zahl.mischen(vec![("gesperrt".into(), JsonWert::Liste(vec![JsonWert::Ganz("5".into())]))]);
                assert_eq!(Vorschau::mit(wurzel.clone(), &zahl, PYTHON.into(), None, Prozess0, Netzattrappe::mit(Vec::new())).gesperrt, vec!["5"]);
                let mut kaputt = Einstellungen::standard();
                kaputt.mischen(vec![("gesperrt".into(), JsonWert::Text("/x".into()))]);
                assert!(Vorschau::mit(wurzel.clone(), &kaputt, PYTHON.into(), None, Prozess0, Netzattrappe::mit(Vec::new())).gesperrt.is_empty());
                assert!(Vorschau::neu().einheit().contains(" zeigen %i\n"));
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            struct Prozess0;

            impl Part for Prozess0 {
                type Level = Tier<1>;
                const NAME: &'static str = "Prozess0";
            }

            impl Foundation for Prozess0 {}

            impl Prozess for Prozess0 {
                fn starten(&self, befehl: &Befehl) -> Result<Ausgabe, Fehlschlag> {
                    Err(Fehlschlag::Zeit { kopf: befehl.kopf(), wo: befehl.wo(), sekunden: befehl.zeit.as_secs() })
                }
            }

            #[test]
            fn einrichten_schreibt_nur_bei_aenderung() {
                let (wurzel, vorschau) = werft("einrichten");
                vorschau.einrichten().expect("einrichten");
                let datei = wurzel.join("etc/systemd/system/werft-vorschau@.service");
                assert_eq!(fs::read_to_string(&datei).expect("Einheit"), vorschau.einheit());
                assert_eq!(fs::metadata(&datei).expect("Recht").permissions().mode() & 0o777, 0o644);
                assert_eq!(aufrufe(&vorschau), vec![vec!["systemctl".to_string(), "daemon-reload".into()]]);
                vorschau.einrichten().expect("zweites Mal");
                assert!(aufrufe(&vorschau).is_empty(), "gleicher Text: kein daemon-reload");
                fs::write(&datei, "alt").expect("verändern");
                vorschau.einrichten().expect("drittes Mal");
                assert_eq!(aufrufe(&vorschau).len(), 1, "Gegenprobe: geänderter Text wird erneuert");
                assert!(!wurzel.join("etc/systemd/system/.werft-vorschau@.service.neu").exists());
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            static SCHRITT: AtomicUsize = AtomicUsize::new(0);

            fn python_uhr() -> f64 {
                [1_796_807_730.25, 1_796_807_731.5, 1_796_807_790.125, 1_796_807_800.0, 1_796_807_801.0][SCHRITT.fetch_add(1, Ordering::SeqCst)]
            }

            #[test]
            fn standdatei_byte_fuer_byte_wie_python() {
                let (wurzel, mut vorschau) = werft("stand");
                vorschau.uhr = python_uhr;
                let text = |wert: &str| JsonWert::Text(wert.into());
                vorschau.merken("demo", vec![("port", JsonWert::Ganz("9001".into())), ("zustand", text("baut")), ("meldung", text(""))]).expect("merken");
                vorschau.merken("demo", vec![("art", text("rust")), ("programm", text("demo-server"))]).expect("merken");
                vorschau.merken("demo", vec![("zustand", text("läuft")), ("sha", text("abc1234")), ("meldung", text(""))]).expect("merken");
                vorschau
                    .merken("seite", vec![("port", JsonWert::Ganz("9002".into())), ("zustand", text("fehler")), ("meldung", text("Die neue Fassung antwortet nicht, die alte läuft weiter \"x\""))])
                    .expect("merken");
                vorschau.merken("weg", vec![("port", JsonWert::Ganz("9003".into())), ("zustand", text("baut")), ("meldung", text(""))]).expect("merken");
                vorschau.vergessen("weg").expect("vergessen");
                let datei = wurzel.join("srv/vorschau/werft/stand.json");
                assert_eq!(fs::read(&datei).expect("Stand"), STAND);
                assert_eq!(fs::metadata(&datei).expect("Recht").permissions().mode() & 0o777, 0o644);
                assert_eq!(fs::metadata(datei.parent().expect("Ordner")).expect("Recht").permissions().mode() & 0o777, 0o755);
                let gelesen = Vorschau::<Bauhof, Pforte>::mit(wurzel.clone(), &einstellungen(&[]), PYTHON.into(), None, vorschau.prozess, vorschau.anfrage);
                assert_eq!(JsonSchreiber::DATEI.text(&JsonWert::Tafel(gelesen.stand())).as_bytes(), STAND, "Rundreise");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn portwahl_aus_neun_tausend_eins_bis_zwanzig() {
                let (wurzel, vorschau) = werft("port");
                let datei = wurzel.join("srv/vorschau/werft/stand.json");
                fs::create_dir_all(datei.parent().expect("Ordner")).expect("Ordner");
                assert_eq!(vorschau.port("demo"), Ok(9001));
                fs::write(&datei, r#"{"a": {"port": 9001}, "b": {"port": 9002.0}, "c": {"port": "9003"}, "demo": {"port": 9100}, "d": 5}"#).expect("Stand");
                assert_eq!(vorschau.port("demo"), Ok(9003), "eigener Port außerhalb des Bereichs zählt nicht, Text belegt nichts");
                assert_eq!(vorschau.port("a"), Ok(9001), "eigener Port bleibt");
                assert_eq!(vorschau.port("b"), Ok(9003), "Kommazahl ist kein eigener Port, belegt aber");
                let voll: Vec<String> = (9001..=9020).map(|port| format!("\"p{port}\": {{\"port\": {port}}}")).collect();
                fs::write(&datei, format!("{{{}}}", voll.join(", "))).expect("Stand");
                assert_eq!(vorschau.port("neu"), Err("Alle 20 Vorschau-Ports sind belegt".into()));
                assert_eq!(vorschau.port("p9020"), Ok(9020));
                fs::write(&datei, "[1, 2]").expect("Stand");
                assert_eq!(vorschau.port("neu"), Ok(9001), "kaputter Stand gilt als leer");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn art_und_programm_erkennen() {
                let wurzel = crate::fundament::tests::ordner("vorschau-art");
                let leer = |name: &str| {
                    let ordner = wurzel.join(name);
                    fs::create_dir_all(&ordner).expect("Ordner");
                    ordner
                };
                type V = Vorschau<Prozess0, Netzattrappe>;
                let rust = leer("rust");
                fs::write(rust.join("Cargo.toml"), "[package]\nname = \"server\"\n").expect("Manifest");
                assert_eq!(V::art(&rust), None, "ohne src/main.rs kein Rust-Server");
                fs::create_dir_all(rust.join("src")).expect("Ordner");
                fs::write(rust.join("src/main.rs"), "").expect("Quelle");
                assert_eq!(V::art(&rust), Some("rust"));
                assert_eq!(V::programm(&rust), Ok("server".into()));
                let python = leer("python");
                fs::write(python.join("pyproject.toml"), "").expect("Projekt");
                assert_eq!(V::art(&python), None);
                fs::write(python.join("main.py"), "").expect("Programm");
                assert_eq!(V::art(&python), Some("python"));
                let statisch = leer("statisch");
                fs::create_dir_all(statisch.join("static")).expect("Ordner");
                fs::write(statisch.join("static/index.html"), "").expect("Seite");
                assert_eq!(V::art(&statisch), Some("statisch"));
                let flach = leer("flach");
                fs::write(flach.join("index.html"), "").expect("Seite");
                assert_eq!(V::art(&flach), Some("statisch"));
                assert_eq!(V::art(&leer("nichts")), None);
                let fehlt = Err("Cargo.toml nennt kein Paket, das sich starten lässt".to_string());
                assert_eq!(V::programm(&python), fehlt);
                for kaputt in ["[package]\n", "[package\nname = 1", "name = \"x\"\n"] {
                    fs::write(rust.join("Cargo.toml"), kaputt).expect("Manifest");
                    assert_eq!(V::programm(&rust), fehlt, "{kaputt:?}");
                }
                fs::write(rust.join("Cargo.toml"), "[package]\nname = 5\n").expect("Manifest");
                assert_eq!(V::programm(&rust), Ok("5".into()), "wie Pythons str()");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn bauen_als_vorschau_mit_zeitgrenze_und_schutz() {
                let (wurzel, mut vorschau) = werft("als");
                let ordner = wurzel.join("srv/vorschau/projekte/demo.neu");
                fs::create_dir_all(&ordner).expect("Ordner");
                fs::write(ordner.join("uv.lock"), "").expect("Sperre");
                vorschau.bauen("python", &ordner).expect("bauen");
                let aufruf = aufrufe(&vorschau).remove(0);
                let mut erwartet: Vec<String> = ["systemd-run", "--quiet", "--wait", "--pipe", "--collect", "--uid=vorschau", "--gid=vorschau"].map(String::from).to_vec();
                erwartet.push(format!("--working-directory={}", ordner.display()));
                erwartet.extend(vorschau.schutz().into_iter().map(|zeile| format!("--property={zeile}")));
                erwartet.extend(Vorschau::<Bauhof, Pforte>::UMGEBUNG.iter().map(|(name, wert)| format!("--setenv={name}={wert}")));
                assert_eq!(aufruf[..erwartet.len()], erwartet[..]);
                assert!(aufruf[erwartet.len()].ends_with("uv"), "{aufruf:?}");
                assert_eq!(aufruf[erwartet.len() + 1..], ["sync", "--quiet", "--frozen"]);
                assert!(erwartet.contains(&"--property=InaccessiblePaths=/srv/pruef /srv/freigabe /srv/seite /srv/auftrag -/srv/geheim".to_string()));
                assert_eq!(Vorschau::<Bauhof, Pforte>::finden("/bin/ein programm"), "/bin/ein programm");
                assert_eq!(Vorschau::<Bauhof, Pforte>::finden("gibt-es-nicht-werft"), "gibt-es-nicht-werft");
                vorschau.prozess.scheitern = Some("build");
                let fehler = vorschau.bauen("rust", &ordner).expect_err("scheitert");
                assert!(fehler.starts_with("cargo build --release scheiterte: "), "{fehler}");
                assert_eq!(fehler.chars().count(), "cargo build --release scheiterte: ".chars().count() + 800);
                assert!(fehler.ends_with("xkaputt"), "{fehler}");
                vorschau.prozess.scheitern = None;
                fs::write(ordner.join("Cargo.toml"), "[package]\nname = \"anders\"\n").expect("Manifest");
                assert_eq!(vorschau.bauen("rust", &ordner), Err("Nach dem Bauen fehlt das Programm".into()));
                assert_eq!(vorschau.bauen("statisch", &ordner), Ok(()));
                let langsam = Vorschau::mit(wurzel.clone(), &einstellungen(&[]), PYTHON.into(), None, Prozess0, Netzattrappe::mit(Vec::new()));
                let zeit = langsam.bauen("python", &ordner).expect_err("Zeitgrenze");
                assert!(zeit.contains("Zeitlimit 1800 s"), "{zeit}");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn antwort_abwarten() {
                let wurzel = crate::fundament::tests::ordner("vorschau-antwort");
                let mut vorschau = Vorschau::mit(wurzel.clone(), &einstellungen(&[]), PYTHON.into(), None, Prozess0, Netzattrappe::mit(vec![Netzattrappe::antwort(500, b"")]));
                vorschau.takt = Duration::from_millis(1);
                assert!(vorschau.antwortet(9005, Duration::from_millis(30)), "jede HTTP-Antwort zählt, auch 500");
                assert!(!vorschau.antwortet(9005, Duration::from_millis(30)), "ohne Antwort bis zur Grenze");
                assert!(!vorschau.antwortet(9005, Duration::ZERO));
                let gesuche = vorschau.anfrage.gesuche();
                assert!(gesuche.len() >= 2);
                assert!(gesuche.iter().all(|gesuch| gesuch.adresse == "http://127.0.0.1:9005/" && gesuch.methode == "GET"));
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn einspielen_und_rueckfall_auf_den_alten_stand() {
                let (wurzel, vorschau) = werft("einspielen");
                let code = wurzel.join("srv/vorschau/projekte");
                let demo = projekt(&vorschau, "demo");
                vorschau.einspielen(&demo);
                assert_eq!(feld(&vorschau, "demo", "zustand"), "läuft");
                assert_eq!(feld(&vorschau, "demo", "sha"), "abc1234");
                assert_eq!(feld(&vorschau, "demo", "port"), "9001");
                assert_eq!(feld(&vorschau, "demo", "art"), "rust");
                assert_eq!(feld(&vorschau, "demo", "programm"), "demo-alt");
                assert!(code.join("demo/gut").is_file() && !code.join("demo.neu").exists());
                let erste: Vec<Vec<String>> = aufrufe(&vorschau).iter().map(|aufruf| kern(aufruf)).collect();
                let ziel = code.join("demo.neu").display().to_string();
                assert!(erste[0][0].ends_with("mkdir"), "{:?}", erste[0]);
                assert_eq!(erste[0][1..], ["-p".to_string(), code.display().to_string(), wurzel.join("srv/vorschau/daten/demo").display().to_string()]);
                assert_eq!(erste[1][1..], ["clone", "--quiet", "--depth", "1", "https://github.com/beispiel/demo.git", ziel.as_str()]);
                assert_eq!(erste[2][1..], ["build", "--release", "--quiet"]);
                assert_eq!(erste[3][1..], ["-C", ziel.as_str(), "rev-parse", "--short", "HEAD"]);
                assert_eq!(
                    erste[4..],
                    [["systemctl", "enable", "--quiet", "werft-vorschau@demo.service"].map(String::from).to_vec(), ["systemctl", "restart", "werft-vorschau@demo.service"].map(String::from).to_vec()]
                );
                *vorschau.prozess.fassung.borrow_mut() = ("demo-neu", false);
                vorschau.einspielen(&demo);
                assert_eq!(feld(&vorschau, "demo", "zustand"), "läuft", "die alte Fassung antwortet");
                assert_eq!(feld(&vorschau, "demo", "meldung"), "Die neue Fassung antwortet nicht, die alte läuft weiter");
                assert_eq!(feld(&vorschau, "demo", "programm"), "demo-alt", "Stand zeigt wieder auf das alte Programm");
                assert_eq!(feld(&vorschau, "demo", "sha"), "abc1234");
                assert!(code.join("demo/gut").is_file(), "alter Stand wieder eingesetzt");
                assert!(code.join("demo.kaputt/target/release/demo-neu").is_file(), "neue Fassung beiseite gelegt");
                assert!(!code.join("demo.alt").exists() && !code.join("demo.neu").exists());
                let zweite: Vec<Vec<String>> = aufrufe(&vorschau).iter().map(|aufruf| kern(aufruf)).collect();
                let neustarts = zweite.iter().filter(|aufruf| aufruf[..] == ["systemctl", "restart", "werft-vorschau@demo.service"]).count();
                assert_eq!(neustarts, 2, "neu starten, dann alt zurück starten");
                let tagebuch = fs::read_to_string(wurzel.join("tagebuch.jsonl")).expect("Tagebuch");
                assert!(tagebuch.contains("\"art\": \"vorschau\", \"projekt\": \"demo\", \"text\": \"Demo: Vorschau läuft auf Port 9001 (abc1234)\""), "{tagebuch}");
                assert!(tagebuch.contains("Demo: Vorschau nicht erneuert: Die neue Fassung antwortet nicht, die alte läuft weiter"), "{tagebuch}");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn erster_start_ohne_antwort_ist_fehler_ohne_rueckfall() {
                let (wurzel, vorschau) = werft("erstfehler");
                *vorschau.prozess.fassung.borrow_mut() = ("demo-neu", false);
                vorschau.einspielen(&projekt(&vorschau, "demo"));
                assert_eq!(feld(&vorschau, "demo", "zustand"), "fehler");
                assert_eq!(feld(&vorschau, "demo", "meldung"), "Die neue Fassung antwortet nicht");
                let code = wurzel.join("srv/vorschau/projekte");
                assert!(code.join("demo/src/main.rs").is_file() && !code.join("demo.kaputt").exists(), "nichts zum Zurückfallen");
                let (wurzel2, mut kaputt) = werft("klonfehler");
                kaputt.prozess.scheitern = Some("clone");
                kaputt.einspielen(&projekt(&kaputt, "demo"));
                assert_eq!(feld(&kaputt, "demo", "zustand"), "fehler");
                assert!(feld(&kaputt, "demo", "meldung").starts_with("git clone --quiet scheiterte: "));
                assert_eq!(feld(&kaputt, "demo", "meldung").chars().count(), 600, "auf 600 Zeichen gekürzt");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
                fs::remove_dir_all(&wurzel2).expect("aufräumen");
            }

            #[test]
            fn ohne_server_und_seite_keine_vorschau() {
                let (wurzel, vorschau) = werft("keine");
                let code = wurzel.join("srv/vorschau/projekte");
                fs::create_dir_all(code.join("demo.neu")).expect("Rest");
                struct Leer;
                impl Part for Leer {
                    type Level = Tier<1>;
                    const NAME: &'static str = "Leer";
                }
                impl Foundation for Leer {}
                impl Prozess for Leer {
                    fn starten(&self, befehl: &Befehl) -> Result<Ausgabe, Fehlschlag> {
                        if befehl.argumente.iter().any(|teil| teil == "clone") {
                            fs::create_dir_all(befehl.argumente.last().expect("Ziel")).expect("Ordner");
                        }
                        Ok(Ausgabe { code: 0, aus: String::new(), fehler: String::new() })
                    }
                }
                let demo = projekt(&vorschau, "demo");
                let leer = Vorschau::mit(wurzel.clone(), &einstellungen(&[]), PYTHON.into(), None, Leer, vorschau.anfrage);
                leer.einspielen(&demo);
                let eintrag = JsonLeser::datei_tafel::<Leer>(&wurzel.join("srv/vorschau/werft/stand.json")).expect("Stand");
                let eintrag = JsonWert::Tafel(eintrag);
                let demo = eintrag.feld("demo").expect("demo");
                assert_eq!(Projektliste::wort(demo.feld("zustand")), "keine");
                assert_eq!(Projektliste::wort(demo.feld("meldung")), "Kein Server und keine Seite zum Zeigen.");
                assert_eq!(Projektliste::wort(demo.feld("art")), "");
                assert!(!code.join("demo.neu").exists());
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn briefe_aus_dem_vorschau_briefkasten() {
                let (wurzel, mut vorschau) = werft("briefe");
                let kasten = wurzel.join("srv/auftrag/vorschau");
                let briefe = [
                    ("20261209-000001-1-1.json", r#"{"projekt": "demo", "sha": "alt"}"#),
                    ("20261209-000002-1-1.json", r#"{"projekt": "fremd"}"#),
                    ("20261209-000003-1-1.json", r#"{"projekt": "Böse/../x"}"#),
                    ("20261209-000004-1-1.json", "kaputt"),
                    ("20261209-000005-1-1.json", r#"{"projekt": "ohne"}"#),
                    ("20261209-000006-1-1.json", r#"{"projekt": "werft"}"#),
                    ("20261209-000007-1-1.json", r#"{"projekt": "demo", "sha": "neu"}"#),
                    ("20261209-000008-1-1.json", r#"{"projekt": "weg", "art": "entfernen"}"#),
                    (".versteckt.json", r#"{"projekt": "demo"}"#),
                ];
                let schreiben = || {
                    for (name, inhalt) in briefe {
                        fs::write(kasten.join(name), inhalt).expect("Brief");
                    }
                };
                let code = wurzel.join("srv/vorschau/projekte");
                for ordner in ["weg", "weg.neu", "weg.alt", "weg.kaputt"] {
                    fs::create_dir_all(code.join(ordner)).expect("Ordner");
                }
                fs::create_dir_all(wurzel.join("srv/vorschau/daten/weg")).expect("Daten");
                vorschau.merken("weg", vec![("port", JsonWert::Ganz("9002".into()))]).expect("merken");
                vorschau.root = || false;
                schreiben();
                assert_eq!(vorschau.alle(), 0);
                let ohne_root = aufrufe(&vorschau);
                assert!(!ohne_root.iter().any(|aufruf| aufruf.iter().any(|teil| teil == "clone")), "ohne root wird nichts eingespielt");
                assert!(ohne_root.contains(&["systemctl", "disable", "--now", "werft-vorschau@weg.service"].map(String::from).to_vec()));
                assert!(!code.join("weg").exists() && !code.join("weg.kaputt").exists() && !wurzel.join("srv/vorschau/daten/weg").exists());
                assert!(vorschau.eintrag("weg").is_none(), "aus dem Stand entfernt");
                let rest: Vec<String> = fs::read_dir(&kasten).expect("Kasten").map(|eintrag| eintrag.expect("Eintrag").file_name().to_string_lossy().into_owned()).collect();
                assert_eq!(rest, vec![".versteckt.json"], "jeder sichtbare Brief gelöscht");
                vorschau.root = || true;
                schreiben();
                assert_eq!(vorschau.alle(), 0);
                let klone: Vec<Vec<String>> = aufrufe(&vorschau).into_iter().map(|aufruf| kern(&aufruf)).filter(|aufruf| aufruf.get(1).is_some_and(|teil| teil == "clone")).collect();
                assert_eq!(klone.len(), 1, "Gegenprobe als root: nur demo, und nur einmal trotz zwei Briefen");
                assert!(klone[0].contains(&"https://github.com/beispiel/demo.git".to_string()));
                assert_eq!(feld(&vorschau, "demo", "zustand"), "läuft");
                let tagebuch = fs::read_to_string(wurzel.join("tagebuch.jsonl")).expect("Tagebuch");
                assert!(tagebuch.contains("\"projekt\": \"weg\", \"text\": \"Vorschau entfernt\""), "{tagebuch}");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn ohne_einheit_kein_lauf() {
                let (wurzel, vorschau) = werft("ohneeinheit");
                fs::remove_dir_all(wurzel.join("etc")).expect("löschen");
                fs::write(wurzel.join("srv/auftrag/vorschau/20261209-000001-1-1.json"), r#"{"projekt": "demo"}"#).expect("Brief");
                assert_eq!(vorschau.alle(), 1);
                assert!(wurzel.join("srv/auftrag/vorschau/20261209-000001-1-1.json").is_file(), "Brief bleibt für den nächsten Lauf");
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn zeigen_startet_je_art() {
                let (wurzel, vorschau) = werft("zeigen");
                let code = wurzel.join("srv/vorschau/projekte");
                let datei = wurzel.join("srv/vorschau/werft/stand.json");
                fs::create_dir_all(datei.parent().expect("Ordner")).expect("Ordner");
                fs::write(
                    &datei,
                    r#"{"r": {"port": 9001, "art": "rust", "programm": "server"}, "p": {"port": 9002, "art": "python"}, "s": {"port": 9003, "art": "statisch"}, "f": {"port": 9004, "art": "flach"}, "x": {"port": 9100, "art": "rust"}, "k": {"port": 9005, "art": "statisch"}}"#,
                )
                .expect("Stand");
                fs::create_dir_all(code.join("p")).expect("Ordner");
                fs::write(code.join("p/uv.lock"), "").expect("Sperre");
                fs::create_dir_all(code.join("s/static")).expect("Ordner");
                let teile = |befehl: &Befehl| befehl.argumente.iter().map(|teil| teil.to_string_lossy().into_owned()).collect::<Vec<_>>();
                let rust = vorschau.zeigen("r").expect("rust");
                assert_eq!(teile(&rust), vec![code.join("r/target/release/server").display().to_string()]);
                assert_eq!(rust.ordner.as_deref(), Some(code.join("r").as_path()));
                let umgebung = rust.umgebung.as_ref().expect("Umgebung");
                let wert = |name: &str| umgebung.iter().filter(|(bekannt, _)| bekannt == name).map(|(_, wert)| wert.to_string_lossy().into_owned()).collect::<Vec<_>>();
                assert_eq!(wert("APP_HOST"), vec!["0.0.0.0"]);
                assert_eq!(wert("APP_PORT"), vec!["9001"]);
                assert_eq!(wert("APP_ENV"), vec!["development"]);
                assert_eq!(wert("APP_DB"), vec![wurzel.join("srv/vorschau/daten/r/daten.sqlite").display().to_string()]);
                assert!(!wert("PATH").is_empty(), "übrige Umgebung bleibt");
                assert_eq!(teile(&vorschau.zeigen("p").expect("python")), ["uv", "run", "--quiet", "--frozen", "main.py"]);
                let statisch = ["python3", "-m", "http.server", "9003", "--bind", "0.0.0.0", "--directory"].map(String::from);
                assert_eq!(teile(&vorschau.zeigen("s").expect("statisch")), [&statisch[..], &[code.join("s/static").display().to_string()]].concat());
                assert_eq!(teile(&vorschau.zeigen("k").expect("flach")).last(), Some(&code.join("k").display().to_string()));
                assert_eq!(vorschau.zeigen("f").err(), Some("f hat nichts zum Zeigen".into()));
                assert_eq!(vorschau.zeigen("x").err(), Some("Für x ist keine Vorschau eingerichtet".into()));
                assert_eq!(vorschau.zeigen("fehlt").err(), Some("Für fehlt ist keine Vorschau eingerichtet".into()));
                assert_eq!(vorschau.zeigen("../r").err(), Some("Für ../r ist keine Vorschau eingerichtet".into()));
                assert_eq!(vorschau.zeigen("r\n").err(), Some("Für r\n ist keine Vorschau eingerichtet".into()));
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn werft_kennt_vorschau_und_zeigen() {
                assert!(Werft.broken().is_empty());
                assert!(Werft::suchen("vorschau").is_some() && Werft::suchen("zeigen").is_some());
                assert_eq!(Werft::ausfuehren(&["vorschau".into(), "x".into()], &mut Vec::new()).expect("Befehl"), Err(VorschauBefehl::ALLE.to_string()));
                assert_eq!(Werft::ausfuehren(&["zeigen".into(), "a".into(), "b".into()], &mut Vec::new()).expect("Befehl"), Err(VorschauBefehl::ZEIGEN.to_string()));
                let mut aus = Vec::new();
                assert_eq!(Werft::ausfuehren(&["zeigen".into(), "../kaputt".into()], &mut aus).expect("Befehl"), Ok(2));
                assert_eq!(String::from_utf8_lossy(&aus), "Für ../kaputt ist keine Vorschau eingerichtet\n");
                let gescheitert = Befehl::neu(["/gibt/es/nicht/werft"]).ersetzen().to_string();
                assert!(gescheitert.starts_with("/gibt/es/nicht/werft ließ sich nicht starten: "), "{gescheitert}");
                assert!(Befehl::neu(Vec::<String>::new()).ersetzen().to_string().contains("Ein Programm ist angegeben"));
            }
        }

        mod lauf {
            use std::{cell::RefCell, collections::VecDeque, fs, path::PathBuf, rc::Rc, time::Duration};

            use super::super::{Kiattrappe, Netzattrappe, ordner};
            use crate::{
                Ausgabe, Befehl, Briefkasten, Fehlschlag, Foundation, JsonLeser, JsonSchreiber, JsonWert, KiHilfe, Kiorte, Lauf, LaufBefehl, Melder, Part, Prozess, Roadmap, Tagebuch, Tier, Uhr,
                Warteschlange, Werft,
            };

            const JETZT: f64 = 1_796_807_730.5;
            const NTFY: &str = "https://ntfy.example/werft-geheim";
            const SCHLUESSEL: &str = "sk-ant-api03-LaufAttrappe0123456789";
            const REGELN: &str = "# Regeln\n\n- Immer testen.\n- Keine Kommentare im Code.\n";
            const EINSCHAETZUNG: &str = "<einschaetzung>{\"titel\": \"Suche\", \"vorhanden\": \"nein\", \"wo\": \"\", \"nutzen\": \"Finden.\", \"aufwand\": \"klein\", \"risiko\": \"Gering.\", \"empfehlung\": \"bauen\", \"grund\": \"Nützlich.\", \"besser\": \"\", \"konflikte\": []}</einschaetzung>";
            const GOLD_AUFTRAG: &str = "{\n \"chat\": {\n  \"auftrag\": {\n   \"id\": \"eca2960265\",\n   \"text\": \"Baue eine Suche für den Chat bitte\",\n   \"zeit\": 1796807730.5,\n   \"status\": \"eingeschätzt\",\n   \"teile\": [],\n   \"weggelassen\": [],\n   \"grund\": \"\",\n   \"ziel\": {\n    \"name\": \"Suche\",\n    \"abschnitt\": 2,\n    \"von\": 5,\n    \"titel\": \"Teil zwei\"\n   },\n   \"einschaetzung\": {\n    \"vorhanden\": \"nein\",\n    \"aufwand\": \"klein\",\n    \"empfehlung\": \"bauen\",\n    \"titel\": \"Suche\",\n    \"wo\": \"\",\n    \"nutzen\": \"Finden.\",\n    \"risiko\": \"Gering.\",\n    \"grund\": \"Nützlich.\",\n    \"besser\": \"\",\n    \"konflikte\": [],\n    \"status\": \"fertig\",\n    \"kosten\": 0.123\n   }\n  }\n }\n}";
            const GOLD_SCHLANGE: &str =
                "{\n \"chat\": [\n  {\n   \"projekt\": \"chat\",\n   \"text\": \"Zweiter Auftrag für später\",\n   \"sofort\": true,\n   \"zeit\": 1796807730.5,\n   \"ziel\": null\n  }\n ]\n}";
            const GOLD_VERWORFEN: &str = "{\n \"chat\": {\n  \"erledigt\": [\n   {\n    \"id\": \"eca2960265\",\n    \"text\": \"Baue eine Suche für den Chat bitte\",\n    \"zeit\": 1796807730.5,\n    \"status\": \"verworfen\",\n    \"teile\": [],\n    \"weggelassen\": [],\n    \"grund\": \"Nach der Einschätzung verworfen.\",\n    \"ziel\": {\n     \"name\": \"Suche\",\n     \"abschnitt\": 2,\n     \"von\": 5,\n     \"titel\": \"Teil zwei\"\n    },\n    \"einschaetzung\": {\n     \"vorhanden\": \"nein\",\n     \"aufwand\": \"klein\",\n     \"empfehlung\": \"bauen\",\n     \"titel\": \"Suche\",\n     \"wo\": \"\",\n     \"nutzen\": \"Finden.\",\n     \"risiko\": \"Gering.\",\n     \"grund\": \"Nützlich.\",\n     \"besser\": \"\",\n     \"konflikte\": [],\n     \"status\": \"fertig\",\n     \"kosten\": 0.123\n    },\n    \"ende\": 1796807730.5\n   }\n  ]\n }\n}";
            const GOLD_TAGEBUCH: &str = "{\"zeit\": 1796807730.5, \"art\": \"auftrag\", \"projekt\": \"chat\", \"text\": \"wird eingeschätzt: Baue eine Suche für den Chat bitte\"}\n{\"zeit\": 1796807730.5, \"art\": \"auftrag\", \"projekt\": \"chat\", \"text\": \"eingeschätzt: Empfehlung bauen\"}\n{\"zeit\": 1796807730.5, \"art\": \"auftrag\", \"projekt\": \"chat\", \"text\": \"freigegeben, wird beim nächsten grünen Lauf geplant und gebaut\"}\n{\"zeit\": 1796807730.5, \"art\": \"auftrag\", \"projekt\": \"chat\", \"text\": \"in die Warteschlange gestellt (Platz 1): Zweiter Auftrag für später\"}\n{\"zeit\": 1796807730.5, \"art\": \"auftrag\", \"projekt\": \"chat\", \"text\": \"nach der Einschätzung verworfen\"}\n";

            type Aufrufe = Rc<RefCell<Vec<Vec<String>>>>;
            type Antworten = Rc<RefCell<Vec<(Vec<String>, String)>>>;
            type Pruefungen = Rc<RefCell<VecDeque<(i32, String)>>>;

            #[derive(Clone)]
            struct Prozessattrappe {
                aufrufe: Aufrufe,
                antworten: Antworten,
                pruefung: Pruefungen,
            }

            impl Part for Prozessattrappe {
                type Level = Tier<1>;
                const NAME: &'static str = "Prozessattrappe";
            }

            impl Foundation for Prozessattrappe {}

            impl Prozess for Prozessattrappe {
                fn starten(&self, befehl: &Befehl) -> Result<Ausgabe, Fehlschlag> {
                    if befehl.argumente.first().is_some_and(|programm| programm == "/x") {
                        let (code, aus) = self.pruefung.borrow_mut().pop_front().unwrap_or((0, String::new()));
                        self.aufrufe.borrow_mut().push(vec!["pruefung".to_owned()]);
                        return Ok(Ausgabe { code, aus, fehler: String::new() });
                    }
                    let argumente: Vec<String> = befehl.argumente.iter().skip(3).map(|teil| teil.to_string_lossy().into_owned()).collect();
                    let aus = self.antworten.borrow().iter().find(|(schluessel, _)| *schluessel == argumente).map(|(_, aus)| aus.clone()).unwrap_or_default();
                    self.aufrufe.borrow_mut().push(argumente);
                    Ok(Ausgabe { code: 0, aus, fehler: String::new() })
                }
            }

            impl Prozessattrappe {
                fn setzen(&self, argumente: &[&str], aus: &str) {
                    self.antworten.borrow_mut().push((argumente.iter().map(|teil| (*teil).to_owned()).collect(), aus.to_owned()));
                }

                fn aufgerufen(&self, argumente: &[&str]) -> bool {
                    self.aufrufe.borrow().iter().any(|aufruf| aufruf.iter().map(String::as_str).eq(argumente.iter().copied()))
                }
            }

            struct Aufbau {
                wurzel: PathBuf,
                lauf: Lauf<Kiattrappe, Prozessattrappe, Netzattrappe>,
                git: Prozessattrappe,
            }

            fn aufbau(name: &str, antworten: &[(&str, f64)], zustand: &str) -> Aufbau {
                let wurzel = ordner(name);
                for teil in [
                    "srv/seite",
                    "srv/auftrag/wunsch",
                    "srv/auftrag/vorschlag",
                    "srv/pruef/strecke/regeln",
                    "srv/pruef/projekte/chat",
                    "srv/pruef/projekte/rep",
                    "srv/pruef/berichte",
                    "srv/pruef/ki",
                    "srv/pruef/.config/pruef",
                ] {
                    fs::create_dir_all(wurzel.join(teil)).expect("Ordner");
                }
                let schreiben = |teil: &str, inhalt: &str| fs::write(wurzel.join(teil), inhalt).expect("Datei");
                schreiben(
                    "srv/seite/projekte.json",
                    "{\"projekte\": {\"chat\": {\"titel\": \"Chat\", \"budget\": 1000}, \"rep\": {\"titel\": \"Rep\", \"budget\": 1000, \"github\": \"o/rep\"}}, \"chat_budget\": 1000.0}",
                );
                schreiben("srv/pruef/.config/pruef/anthropic-key", &format!("{SCHLUESSEL}\n"));
                schreiben("srv/pruef/.config/ntfy.conf", &format!("NTFY_URL={NTFY}\n"));
                schreiben("srv/pruef/strecke/regeln/chat.md", REGELN);
                schreiben("srv/pruef/strecke/zustand.json", zustand);
                let git = Prozessattrappe { aufrufe: Rc::new(RefCell::new(Vec::new())), antworten: Rc::new(RefCell::new(Vec::new())), pruefung: Rc::new(RefCell::new(VecDeque::new())) };
                let orte = Kiorte {
                    pruef: wurzel.join("srv/pruef"),
                    berichte: wurzel.join("srv/pruef/berichte"),
                    kopien: wurzel.join("srv/pruef/ki"),
                    moment: wurzel.join("srv/pruef/strecke/moment"),
                    roadmap: wurzel.join("srv/pruef/strecke/roadmap"),
                    anweisungen: wurzel.join("srv/seite/anweisungen.json"),
                    stand: wurzel.join("srv/auftrag/stand.json"),
                    strecke: wurzel.join("srv/pruef/strecke"),
                    heim: wurzel.join("srv/pruef"),
                };
                let hilfe = KiHilfe::mit(Kiattrappe::mit(antworten), wurzel.join("srv/pruef/.config/pruef/anthropic-key"), wurzel.join("srv/pruef/strecke/anthropic-sperre.json"), || JETZT)
                    .mit_werkstatt(git.clone(), orte);
                let melder = Melder::mit(wurzel.join("srv/pruef/.config/ntfy.conf"), Netzattrappe::mit((0..8).map(|_| Netzattrappe::antwort(200, b"")).collect()));
                let tagebuch = Tagebuch { ziel: Some(wurzel.join("srv/pruef/strecke/tagebuch.jsonl")), quellen: vec![wurzel.join("srv/pruef/strecke/tagebuch.jsonl")] };
                let lauf = Lauf::mit(wurzel.clone(), PathBuf::from("/x"), hilfe, melder, tagebuch);
                Aufbau { wurzel, lauf, git }
            }

            fn json(text: &str) -> JsonWert {
                JsonLeser::lesen(text.as_bytes()).expect("JSON")
            }

            fn lesen(a: &Aufbau, teil: &str) -> String {
                fs::read_to_string(a.wurzel.join(teil)).unwrap_or_default()
            }

            fn tagebuch(a: &Aufbau) -> String {
                lesen(a, "srv/pruef/strecke/tagebuch.jsonl")
            }

            fn zustand(a: &Aufbau, kennung: &str) -> JsonWert {
                let alles = json(&lesen(a, "srv/pruef/strecke/zustand.json"));
                alles.feld(kennung).cloned().unwrap_or(JsonWert::Tafel(Vec::new()))
            }

            fn feld(wert: &JsonWert, name: &str) -> String {
                wert.feld(name).map_or_else(|| "fehlt".to_owned(), |wert| JsonSchreiber::ZEILE.text(wert))
            }

            fn einwerfen(a: &Aufbau, sekunde: u64, text: &str) {
                Briefkasten::neu(a.wurzel.join("srv/auftrag/wunsch")).einwerfen_um(Duration::from_secs(1_796_807_000 + sekunde), &json(text)).expect("einwerfen");
            }

            fn vorschlaege(a: &Aufbau) -> Vec<String> {
                Briefkasten::neu(a.wurzel.join("srv/auftrag/vorschlag")).briefe().expect("Briefe").iter().map(|brief| fs::read_to_string(&brief.pfad).expect("Brief")).collect()
            }

            fn wuensche(a: &Aufbau) -> usize {
                fs::read_dir(a.wurzel.join("srv/auftrag/wunsch")).expect("Ordner").count()
            }

            fn auftrag(status: &str, teil: &str) -> String {
                format!(
                    "{{\"chat\": {{\"auftrag\": {{\"id\": \"a1\", \"text\": \"Baue es\", \"zeit\": 1796800000.0, \"status\": \"{status}\", \"teile\": [{teil}], \"aktuell\": 0, \"weggelassen\": [], \"grund\": \"\"}}}}}}"
                )
            }

            #[test]
            fn einschaetzung_baut_ohne_rueckfrage_und_uebernimmt_regelaenderungen() {
                let konflikt = EINSCHAETZUNG.replace(
                    "\"konflikte\": []",
                    "\"konflikte\": [{\"regel\": \"Keine Kommentare im Code.\", \"warum\": \"Der Auftrag braucht welche.\", \"neu\": \"Kommentare nur an Schnittstellen.\"}]",
                );
                let mut a = aufbau("lauf-ohne-rueckfrage", &[(&konflikt, 0.1)], "{}");
                a.lauf.annehmen(&json("{\"art\": \"bauen\", \"projekt\": \"chat\", \"text\": \"Baue eine Suche für den Chat bitte\"}"));
                assert!(feld(&zustand(&a, "chat"), "auftrag").contains("\"status\": \"neu\""), "ohne Klick und ohne sofort-Flagge gebaut");
                let regeln = lesen(&a, "srv/pruef/strecke/regeln/chat.md");
                assert!(regeln.contains("- Kommentare nur an Schnittstellen.") && !regeln.contains("- Keine Kommentare im Code."), "{regeln}");
                assert!(tagebuch(&a).contains("1 Regel für den Auftrag angepasst") && tagebuch(&a).contains("freigegeben, wird beim nächsten grünen Lauf geplant und gebaut"));
                let mut b = aufbau("lauf-ohne-konflikt", &[(EINSCHAETZUNG, 0.1)], "{}");
                b.lauf.annehmen(&json("{\"art\": \"bauen\", \"projekt\": \"chat\", \"text\": \"Baue eine Suche für den Chat bitte\"}"));
                assert_eq!(lesen(&b, "srv/pruef/strecke/regeln/chat.md"), REGELN, "Gegenprobe: ohne Konflikt bleiben die Regeln");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
                fs::remove_dir_all(&b.wurzel).expect("aufräumen");
            }

            #[test]
            fn gescheiterte_einschaetzung_haelt_den_auftrag_nicht_an() {
                let mut a = aufbau("lauf-einschaetzung-kaputt", &[("keine Einschätzung", 0.1)], "{}");
                a.lauf.annehmen(&json("{\"art\": \"bauen\", \"projekt\": \"chat\", \"text\": \"Baue eine Suche für den Chat bitte\"}"));
                let auftrag = feld(&zustand(&a, "chat"), "auftrag");
                assert!(auftrag.contains("\"status\": \"neu\"") && auftrag.contains("\"status\": \"gescheitert\""), "{auftrag}");
                assert!(tagebuch(&a).contains("eingeschätzt: Empfehlung –, Einschätzung gescheitert, es wird trotzdem gebaut"), "{}", tagebuch(&a));
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn abschlussmeldung_nennt_abschnitt_und_endziel() {
                let antworten = [("Fertig.", 0.0), ("Fertig.", 0.0)];
                let mut a = aufbau("lauf-abschluss", &antworten, "{}");
                let projekt = a.lauf.projekt("chat");
                let mitten =
                    json("{\"id\": \"a1\", \"text\": \"Baue es\", \"teile\": [{\"version\": \"0.2.0\"}], \"ziel\": {\"name\": \"Suche\", \"abschnitt\": 2, \"von\": 5, \"titel\": \"Teil zwei\"}}");
                a.lauf.beenden(&projekt, mitten, "fertig", "Alles gebaut.");
                assert!(
                    tagebuch(&a).contains("fertig: Alles gebaut. Das ist Abschnitt 2 von 5 „Teil zwei“ im Endziel „Suche“, das Endziel ist noch nicht erreicht. Veröffentlicht: 0.2.0."),
                    "{}",
                    tagebuch(&a)
                );
                let letzter = json("{\"id\": \"a2\", \"text\": \"Baue es\", \"teile\": [], \"ziel\": {\"name\": \"Suche\", \"abschnitt\": 5, \"von\": 5, \"titel\": \"Teil fünf\"}}");
                a.lauf.beenden(&projekt, letzter, "fertig", "Alles gebaut.");
                assert!(tagebuch(&a).contains("Das ist Abschnitt 5 von 5 „Teil fünf“ im Endziel „Suche“, das Endziel ist damit erreicht. Veröffentlicht: nichts."), "{}", tagebuch(&a));
                let ohne = json("{\"id\": \"a3\", \"text\": \"Baue es\", \"teile\": []}");
                a.lauf.beenden(&projekt, ohne, "abgebrochen", "Abgebrochen.");
                assert!(tagebuch(&a).contains("abgebrochen: Abgebrochen. Veröffentlicht: nichts.\"}"), "Gegenprobe: ohne Endziel kein Abschnitt");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn roadmap_wird_nur_nach_dem_letzten_teil_neu_eingeschaetzt() {
                let teile = |aktuell: i64, anzahl: usize| json(&format!("{{\"aktuell\": {aktuell}, \"teile\": [{}]}}", vec!["{}"; anzahl].join(", ")));
                assert!(Lauf::<Kiattrappe, Prozessattrappe, Netzattrappe>::letzter_teil(None), "ohne Auftrag");
                assert!(!Lauf::<Kiattrappe, Prozessattrappe, Netzattrappe>::letzter_teil(Some(&teile(0, 3))), "Teil 1 von 3");
                assert!(!Lauf::<Kiattrappe, Prozessattrappe, Netzattrappe>::letzter_teil(Some(&teile(1, 3))), "Teil 2 von 3");
                assert!(Lauf::<Kiattrappe, Prozessattrappe, Netzattrappe>::letzter_teil(Some(&teile(2, 3))), "Teil 3 von 3");
                assert!(Lauf::<Kiattrappe, Prozessattrappe, Netzattrappe>::letzter_teil(Some(&teile(0, 1))), "einziger Teil");
                assert!(Lauf::<Kiattrappe, Prozessattrappe, Netzattrappe>::letzter_teil(Some(&teile(0, 0))), "ohne Teile");
            }

            #[test]
            fn auftragsdatei_warteschlange_und_tagebuch_byte_fuer_byte_wie_python() {
                let mut a = aufbau("lauf-gold", &[(EINSCHAETZUNG, 0.1234)], "{}");
                a.lauf.annehmen(&json("{\"art\": \"bauen\", \"projekt\": \"chat\", \"text\": \"  Baue eine Suche für den Chat bitte \", \"ziel\": {\"name\": \"Suche\", \"abschnitt\": 2, \"von\": 5, \"titel\": \"Teil zwei\"}}"));
                assert_eq!(lesen(&a, "srv/pruef/strecke/zustand.json"), GOLD_AUFTRAG.replace("\"eingeschätzt\"", "\"neu\""), "nach der Einschätzung ohne Rückfrage freigegeben (2026-12-09)");
                a.lauf.annehmen(&json("{\"projekt\": \"chat\", \"text\": \"Zweiter Auftrag für später\", \"sofort\": 1}"));
                assert_eq!(lesen(&a, "srv/pruef/strecke/warteschlange.json"), GOLD_SCHLANGE);
                assert_eq!(a.lauf.ki.ki.fragen().len(), 1, "die Warteschlange fragt die KI nicht");
                let mut zurueck = a.lauf.auftrag("chat").1.expect("Auftrag");
                zurueck.setzen("status", JsonWert::Text("eingeschätzt".into()));
                a.lauf.sichern("chat", &zurueck);
                assert_eq!(lesen(&a, "srv/pruef/strecke/zustand.json"), GOLD_AUFTRAG);
                a.lauf.auftrag_verwerfen(&json("{\"projekt\": \"chat\"}"));
                assert_eq!(lesen(&a, "srv/pruef/strecke/zustand.json"), GOLD_VERWORFEN);
                assert_eq!(tagebuch(&a), GOLD_TAGEBUCH);
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            const PY_ZUSTAND: &[u8] = include_bytes!("../tests/beispiele/ki-auftrag/auftrag-zustand.json");
            const PY_SCHLANGE: &[u8] = include_bytes!("../tests/beispiele/ki-auftrag/auftrag-warteschlange.json");
            const PY_REGELN: &[u8] = include_bytes!("../tests/beispiele/ki-auftrag/regeln-vorschlag.json");
            const PY_VERLAUF: &[u8] = include_bytes!("../tests/beispiele/ki-auftrag/verlauf.jsonl");
            const PY_ROADMAP: &[u8] = include_bytes!("../tests/beispiele/ki-moment/roadmap.json");
            const PY_ROADMAP_MD: &[u8] = include_bytes!("../tests/beispiele/ki-moment/roadmap.md");

            fn gelesen(roh: &[u8]) -> JsonWert {
                JsonLeser::lesen(roh).expect("Beispiel lesbar")
            }

            #[test]
            fn python_beispiele_ueberstehen_leser_und_schreiber_byte_fuer_byte() {
                for (name, roh, schreiber) in [
                    ("auftrag-zustand", PY_ZUSTAND, JsonSchreiber::DATEI),
                    ("auftrag-warteschlange", PY_SCHLANGE, JsonSchreiber::DATEI),
                    ("regeln-vorschlag", PY_REGELN, JsonSchreiber::DATEI),
                    ("roadmap", PY_ROADMAP, JsonSchreiber::ZEILE),
                ] {
                    assert_eq!(schreiber.text(&gelesen(roh)).as_bytes(), roh, "{name}");
                }
                let mut neu = String::new();
                for zeile in PY_VERLAUF.split_inclusive(|&byte| byte == b'\n') {
                    neu.push_str(&JsonSchreiber::ZEILE.text(&gelesen(zeile.strip_suffix(b"\n").expect("Zeilenende"))));
                    neu.push('\n');
                }
                assert_eq!(neu.as_bytes(), PY_VERLAUF, "Verlauf");
                let anders = String::from_utf8_lossy(PY_ZUSTAND).replacen("\"versuche\": 2", "\"versuche\": 3", 1);
                assert_ne!(JsonSchreiber::DATEI.text(&gelesen(anders.as_bytes())).as_bytes(), PY_ZUSTAND, "Gegenprobe: eine Änderung bleibt nicht unbemerkt");
            }

            #[test]
            fn lauf_schreibt_auftrag_schlange_regeln_verlauf_und_roadmap_wie_python() {
                let mut a = aufbau("lauf-python", &[], &String::from_utf8_lossy(PY_ZUSTAND));
                let zustand_vorher = lesen(&a, "srv/pruef/strecke/zustand.json");
                let eintrag = zustand(&a, "chat");
                a.lauf.speichern("chat", eintrag);
                assert_eq!(lesen(&a, "srv/pruef/strecke/zustand.json").as_bytes(), PY_ZUSTAND);
                assert_eq!(zustand_vorher.as_bytes(), PY_ZUSTAND);

                let schlange = Warteschlange::oeffnen(&a.wurzel.join("srv/pruef/strecke/warteschlange.json"));
                for brief in gelesen(PY_SCHLANGE).feld("chat").map_or(Vec::new(), |liste| Warteschlange::liste(Some(liste))) {
                    schlange.anhaengen("chat", brief).expect("anhängen");
                }
                assert_eq!(lesen(&a, "srv/pruef/strecke/warteschlange.json").as_bytes(), PY_SCHLANGE);
                assert_eq!(schlange.nehmen("chat").expect("nehmen").map(|brief| feld(&brief, "id")), Some("\"zz99\"".to_owned()));

                let mut vorschlag = gelesen(PY_REGELN);
                if let JsonWert::Tafel(paare) = &mut vorschlag {
                    paare.retain(|(name, _)| name != "zeit");
                }
                a.lauf.regeln_merken("chat", vorschlag).expect("Vorschlag ablegen");
                assert_eq!(lesen(&a, "srv/pruef/strecke/regeln/chat.json").as_bytes(), PY_REGELN);

                let verlauf = a.wurzel.join("srv/pruef/strecke/verlauf.jsonl");
                for zeile in PY_VERLAUF.split(|&byte| byte == b'\n').filter(|zeile| !zeile.is_empty()) {
                    JsonSchreiber::anhaengen(&verlauf, &gelesen(zeile)).expect("anhängen");
                }
                assert_eq!(fs::read(&verlauf).expect("Verlauf"), PY_VERLAUF);
                let tagebuch = Tagebuch { ziel: None, quellen: vec![verlauf] };
                assert_eq!(tagebuch.lesen(10, Some(&["du", "antwort", "neu"])).len(), 3);
                assert_eq!(tagebuch.lesen(10, Some(&["antwort"])).len(), 1);

                let roadmap = Roadmap { ordner: a.wurzel.join("srv/pruef/strecke/roadmap") };
                roadmap.merken("chat", &gelesen(PY_ROADMAP)).expect("Roadmap");
                assert_eq!(lesen(&a, "srv/pruef/strecke/roadmap/chat.json").as_bytes(), PY_ROADMAP);
                assert_eq!(lesen(&a, "srv/pruef/strecke/roadmap/chat.md").as_bytes(), PY_ROADMAP_MD);
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn auftrag_ueber_teile_bis_zur_rueckmeldung_der_freigabe() {
                let plan = "Plan:\n{\"teile\": [\"Erster Teil\", \"Zweiter Teil\"], \"weggelassen\": [\"Später\"]}";
                let eins = "Fertig.\nTITEL: Erster Teil\nERGEBNIS: GRÜN";
                let zwei = "Fertig.\nTITEL: Zweiter Teil\nERGEBNIS: GRÜN";
                let aufnahme = ("keine Aufnahme", 0.0);
                let antworten = [(EINSCHAETZUNG, 0.1), (plan, 0.2), (eins, 0.3), ("Punkte:\n- Eins.", 0.0), aufnahme, aufnahme, (zwei, 0.3), ("Punkte:\n- Zwei.", 0.0), aufnahme, aufnahme];
                let mut a = aufbau("lauf-kette", &antworten, "{\"rep\": {\"code\": 0}}");
                nur_rep(&a, "1000");
                a.git.setzen(&["diff", "--cached", "--binary", "HEAD"], "diff --git a/x b/x\n+neu\n");
                pruefung(&a, &[(0, "grün"), (0, "grün")]);
                einwerfen(&a, 1, "{\"art\": \"bauen\", \"projekt\": \"rep\", \"text\": \"Baue eine Suche für das Repo bitte\"}");
                a.lauf.wuensche(false);
                assert!(feld(&zustand(&a, "rep"), "auftrag").contains("\"status\": \"neu\""), "nach der Einschätzung ohne Rückfrage freigegeben");
                let projekt = a.lauf.projekt("rep");
                a.lauf.bauen(&projekt);
                let erster = feld(&zustand(&a, "rep"), "auftrag");
                assert!(erster.contains("\"status\": \"veröffentlicht gerade\"") && erster.contains("\"weggelassen\": [\"Später\"]") && erster.contains("\"aktuell\": 0"), "{erster}");
                assert_eq!(vorschlaege(&a).len(), 1, "Teil 1 geht als Vorschlag an die Freigabe");
                a.lauf.melden(&json("{\"projekt\": \"rep\", \"auftrag\": \"fremd\", \"ok\": true, \"version\": \"0.2.0\"}"));
                assert!(feld(&zustand(&a, "rep"), "auftrag").contains("\"aktuell\": 0"), "Gegenprobe: fremde Auftragsnummer ändert nichts");
                let id = feld(&json(&erster), "id").trim_matches('"').to_owned();
                a.lauf.melden(&json(&format!("{{\"projekt\": \"rep\", \"auftrag\": \"{id}\", \"ok\": true, \"version\": \"0.2.0\"}}")));
                let zweiter = feld(&zustand(&a, "rep"), "auftrag");
                assert!(zweiter.contains("\"aktuell\": 1") && zweiter.contains("\"version\": \"0.2.0\"") && zweiter.contains("\"status\": \"baut\""), "{zweiter}");
                a.lauf.bauen(&projekt);
                assert_eq!(vorschlaege(&a).len(), 2, "Teil 2 geht als zweiter Vorschlag an die Freigabe");
                a.lauf.melden(&json(&format!("{{\"projekt\": \"rep\", \"auftrag\": \"{id}\", \"ok\": true, \"version\": \"0.3.0\"}}")));
                a.lauf.bauen(&projekt);
                let eintrag = zustand(&a, "rep");
                let ende = feld(&eintrag, "erledigt");
                assert_eq!(feld(&eintrag, "auftrag"), "fehlt");
                assert!(ende.contains("\"status\": \"fertig\"") && ende.contains("\"aktuell\": 2") && ende.contains("\"version\": \"0.3.0\""), "{ende}");
                let fragen = a.lauf.ki.ki.fragen();
                let modelle: Vec<&str> = fragen.iter().map(|frage| frage.0.as_str()).collect();
                assert_eq!(
                    modelle,
                    ["sonnet", "opus", "haiku", "haiku", "sonnet", "sonnet", "haiku", "haiku", "sonnet", "haiku"],
                    "Einschätzung, Plan, je Teil Bauen und Chronik, nach jeder Rückmeldung die Momentaufnahme, am Ende die Roadmap"
                );
                assert!(fragen.iter().all(|frage| frage.3 == SCHLUESSEL), "jeder Aufruf mit dem Schlüssel aus dem Tresor");
                let protokoll = tagebuch(&a);
                for stelle in ["geplant: 2 Teile", "Teil 1 ist grün und wird veröffentlicht", "Teil 1 veröffentlicht als 0.2.0", "Teil 2 veröffentlicht als 0.3.0"] {
                    assert!(protokoll.contains(stelle), "{stelle}: {protokoll}");
                }
                assert!(a.lauf.melder.anfrage.gesuche().is_empty(), "ein glatter Durchlauf ist keine Eilmeldung");
                assert!(!protokoll.contains(SCHLUESSEL));
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn annehmen_lehnt_ab_ohne_aenderung() {
                let mut a = aufbau("lauf-ablehnen", &[], "{}");
                for brief in ["{\"projekt\": \"fremd\", \"text\": \"Baue eine Suche für den Chat bitte\"}", "{\"projekt\": \"chat\", \"text\": \"zu kurz\"}", "{\"projekt\": \"chat\"}", "{}"] {
                    a.lauf.annehmen(&json(brief));
                }
                assert_eq!(lesen(&a, "srv/pruef/strecke/zustand.json"), "{}");
                assert!(a.lauf.ki.ki.fragen().is_empty());
                let voll = auftrag("baut", "");
                let mut b = aufbau("lauf-voll", &[], &voll);
                for nummer in 0..22 {
                    b.lauf.annehmen(&json(&format!("{{\"projekt\": \"chat\", \"text\": \"Noch ein Auftrag Nummer {nummer}\"}}")));
                }
                let schlange = json(&lesen(&b, "srv/pruef/strecke/warteschlange.json"));
                assert!(matches!(schlange.feld("chat"), Some(JsonWert::Liste(liste)) if liste.len() == 20), "höchstens 20 wie Lauf.WARTESCHLANGE");
                assert_eq!(tagebuch(&b).matches("die Warteschlange ist voll (20)").count(), 2);
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
                fs::remove_dir_all(&b.wurzel).expect("aufräumen");
            }

            #[test]
            fn briefe_bauen_freigeben_abbrechen_und_nur_schnell() {
                let mut a = aufbau("lauf-briefe", &[(EINSCHAETZUNG, 0.1), (EINSCHAETZUNG, 0.1)], "{}");
                einwerfen(&a, 1, "{\"art\": \"bauen\", \"projekt\": \"chat\", \"text\": \"Baue eine Suche für den Chat bitte\"}");
                einwerfen(&a, 2, "{\"art\": \"pruefen\", \"projekt\": \"chat\"}");
                einwerfen(&a, 3, "{\"art\": \"auftrag-bauen\", \"projekt\": \"chat\"}");
                let (erzwingen, voll) = a.lauf.wuensche(true);
                assert!(erzwingen.is_empty() && !voll, "nur_schnell: die Prüfung bleibt liegen");
                assert_eq!(wuensche(&a), 1);
                assert!(feld(&zustand(&a, "chat"), "auftrag").contains("\"status\": \"neu\""));
                einwerfen(&a, 4, "{\"art\": \"reparieren\", \"projekt\": \"chat\"}");
                einwerfen(&a, 5, "{\"art\": \"abbrechen\", \"projekt\": \"chat\"}");
                let (erzwingen, voll) = a.lauf.wuensche(false);
                assert_eq!(erzwingen, ["chat"]);
                assert!(voll);
                assert_eq!(wuensche(&a), 0);
                let eintrag = zustand(&a, "chat");
                assert_eq!(feld(&eintrag, "auftrag"), "fehlt");
                assert!(feld(&eintrag, "erledigt").contains("\"status\": \"abgebrochen\""));
                let protokoll = tagebuch(&a);
                assert!(protokoll.contains("Prüfung startet auf deinen Wunsch (pruefen)") && protokoll.contains("Prüfung startet auf deinen Wunsch (reparieren)"));
                assert!(protokoll.contains("abgebrochen: Du hast den Auftrag abgebrochen. Veröffentlicht: nichts."));
                assert!(a.lauf.melder.anfrage.gesuche().is_empty(), "abgebrochen ist keine Eilmeldung");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn ergebnis_brief_setzt_den_teil_fort_und_scheitert_mit_neuem_versuch() {
                let teil = "{\"text\": \"T\", \"status\": \"wird veröffentlicht\", \"versuche\": 0, \"bericht\": \"chat-b1\", \"titel\": \"Titel\", \"gesendet\": 1796800000.0}";
                let mut a = aufbau("lauf-ergebnis", &[], &auftrag("veröffentlicht gerade", teil));
                a.lauf.melden(&json("{\"projekt\": \"chat\", \"auftrag\": \"fremd\", \"ok\": true, \"version\": \"0.9.0\"}"));
                assert!(feld(&zustand(&a, "chat"), "auftrag").contains("veröffentlicht gerade"), "fremde Auftragsnummer ändert nichts");
                a.lauf.melden(&json("{\"projekt\": \"chat\", \"auftrag\": \"a1\", \"ok\": false, \"grund\": \"Check rot\"}"));
                let laufend = zustand(&a, "chat");
                let auftrag_text = feld(&laufend, "auftrag");
                assert!(auftrag_text.contains("\"versuche\": 1") && auftrag_text.contains("\"grund\": \"Check rot\"") && auftrag_text.contains("\"status\": \"baut\""), "{auftrag_text}");
                let mut b = aufbau("lauf-ergebnis-ok", &[], &auftrag("veröffentlicht gerade", teil));
                b.lauf.melden(&json("{\"projekt\": \"chat\", \"auftrag\": \"a1\", \"ok\": true, \"version\": \"0.9.0\"}"));
                let fertig = feld(&zustand(&b, "chat"), "auftrag");
                assert!(
                    fertig.contains("\"status\": \"veröffentlicht\"") && fertig.contains("\"version\": \"0.9.0\"") && fertig.contains("\"aktuell\": 1") && fertig.contains("\"status\": \"baut\""),
                    "{fertig}"
                );
                assert!(tagebuch(&b).contains("Teil 1 veröffentlicht als 0.9.0"));
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
                fs::remove_dir_all(&b.wurzel).expect("aufräumen");
            }

            #[test]
            fn regel_briefe_vorschlag_uebernehmen_speichern_verwerfen_und_anpassen() {
                let antwort = "<aenderungen>\n- Neu\n</aenderungen>\n<claude>\n# Regeln neu\n\n- Immer testen.\n- Nie unnötig kommentieren, nur wenn es nötig ist.\n</claude>";
                let mut a = aufbau("lauf-regeln", &[(antwort, 0.05)], "{}");
                einwerfen(&a, 1, "{\"art\": \"regeln\", \"projekt\": \"chat\", \"hinweis\": \" Mehr \"}");
                a.lauf.wuensche(false);
                let erwartet = "{\n \"status\": \"vorschlag\",\n \"aenderungen\": [\n  \"Neu\"\n ],\n \"text\": \"# Regeln neu\\n\\n- Immer testen.\\n- Nie unnötig kommentieren, nur wenn es nötig ist.\\n\",\n \"kosten\": 0.05,\n \"hinweis\": \"Mehr\",\n \"zeit\": 1796807730.5\n}";
                assert_eq!(lesen(&a, "srv/pruef/strecke/regeln/chat.json"), erwartet);
                assert!(tagebuch(&a).contains("Vorschlag für eine bessere CLAUDE.md liegt bereit"));
                einwerfen(&a, 2, "{\"art\": \"regeln-uebernehmen\", \"projekt\": \"chat\"}");
                a.lauf.wuensche(false);
                assert_eq!(lesen(&a, "srv/pruef/strecke/regeln/chat.md"), "# Regeln neu\n\n- Immer testen.\n- Nie unnötig kommentieren, nur wenn es nötig ist.\n");
                assert_eq!(lesen(&a, "srv/pruef/projekte/chat/CLAUDE.md"), lesen(&a, "srv/pruef/strecke/regeln/chat.md"));
                assert_eq!(lesen(&a, "srv/pruef/strecke/regeln/chat.json"), "", "der Vorschlag ist übernommen");
                let sicherung = format!("srv/pruef/strecke/regeln/chat-{}.md", Uhr::stempel(JETZT as i64));
                assert_eq!(lesen(&a, &sicherung), REGELN, "die alte Fassung liegt als Sicherung bereit");
                let vorher = lesen(&a, "srv/pruef/strecke/regeln/chat.md");
                einwerfen(&a, 3, "{\"art\": \"regeln-speichern\", \"projekt\": \"chat\", \"text\": \"kurz\"}");
                a.lauf.wuensche(false);
                assert_eq!(lesen(&a, "srv/pruef/strecke/regeln/chat.md"), vorher, "zu kurz: nichts geschrieben");
                assert!(tagebuch(&a).contains("CLAUDE.md nicht gespeichert: Text zu kurz oder zu lang"));
                einwerfen(&a, 4, "{\"art\": \"regeln-speichern\", \"projekt\": \"chat\", \"text\": \"# Meine Regeln\\n\\n- Eigene Regel mit genug Text.\"}");
                a.lauf.wuensche(false);
                assert_eq!(lesen(&a, "srv/pruef/strecke/regeln/chat.md"), "# Meine Regeln\n\n- Eigene Regel mit genug Text.\n");
                fs::write(a.wurzel.join("srv/pruef/strecke/regeln/chat.json"), "{}").expect("Vorschlag");
                einwerfen(&a, 5, "{\"art\": \"regeln-verwerfen\", \"projekt\": \"chat\"}");
                a.lauf.wuensche(false);
                assert!(!a.wurzel.join("srv/pruef/strecke/regeln/chat.json").exists());
                fs::write(a.wurzel.join("srv/pruef/strecke/regeln/chat.md"), REGELN).expect("Regeln");
                let konflikte = "[{\"regel\": \"Immer **testen**.\", \"warum\": \"x\", \"neu\": \"Meistens testen.\"}, {\"regel\": \"Keine Kommentare im Code.\", \"warum\": \"y\", \"neu\": \"\"}]";
                a.lauf.speichern("chat", json(&format!("{{\"auftrag\": {{\"id\": \"a1\", \"text\": \"Baue es\", \"status\": \"eingeschätzt\", \"einschaetzung\": {{\"konflikte\": {konflikte}}}}}}}")));
                einwerfen(&a, 6, "{\"art\": \"auftrag-bauen\", \"projekt\": \"chat\", \"regeln\": true}");
                a.lauf.wuensche(false);
                assert_eq!(lesen(&a, "srv/pruef/strecke/regeln/chat.md"), "# Regeln\n\n- Meistens testen.\n");
                assert!(tagebuch(&a).contains("2 Regeln für den Auftrag angepasst"));
                assert!(feld(&zustand(&a, "chat"), "auftrag").contains("\"status\": \"neu\""));
                assert!(a.lauf.melder.anfrage.gesuche().is_empty(), "Regeln sind keine Eilmeldung");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn regeln_ohne_schluessel_oder_antwort_scheitern_sichtbar() {
                let mut a = aufbau("lauf-regeln-leer", &[("keine Fassung", 0.05)], "{}");
                a.lauf.regeln(&json("{\"projekt\": \"chat\"}"));
                let datei = lesen(&a, "srv/pruef/strecke/regeln/chat.json");
                assert!(datei.contains("\"status\": \"gescheitert\"") && datei.contains("Die KI hat keine neue Fassung geliefert.") && datei.contains("\"hinweis\": \"\""), "{datei}");
                fs::remove_file(a.wurzel.join("srv/pruef/.config/pruef/anthropic-key")).expect("Schlüssel weg");
                a.lauf.regeln(&json("{\"projekt\": \"chat\"}"));
                assert!(lesen(&a, "srv/pruef/strecke/regeln/chat.json").contains("kein API-Schlüssel"));
                assert!(tagebuch(&a).contains("CLAUDE.md nicht überarbeitet: kein API-Schlüssel"));
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn chronik_und_auslagern_legen_vorschlaege_an_und_gegenprobe() {
                let mut a = aufbau("lauf-git", &[("# Changelog\n\n## 0.1.0 (2026-12-01)\n\n- Start.\n", 0.01)], "{}");
                let projekt = a.wurzel.join("srv/pruef/projekte/rep");
                fs::write(projekt.join(".gitignore"), "CHANGELOG.md\n*.log\n").expect("gitignore");
                a.git.setzen(&["log", "-300", "--format=%cs %s"], "2026-12-01 Rep 0.1.0: Start");
                a.git.setzen(&["diff", "--cached", "--binary"], "diff --git a/CHANGELOG.md b/CHANGELOG.md\n+# Changelog");
                einwerfen(&a, 1, "{\"art\": \"chronik\", \"projekt\": \"rep\"}");
                a.lauf.wuensche(false);
                assert_eq!(lesen(&a, "srv/pruef/projekte/rep/.gitignore"), "*.log\n");
                assert!(!projekt.join("CHANGELOG.md").exists());
                assert!(a.git.aufgerufen(&["add", ".gitignore"]) && a.git.aufgerufen(&["add", "CHANGELOG.md"]) && a.git.aufgerufen(&["reset", "--quiet", "--hard", "HEAD"]));
                let briefe = vorschlaege(&a);
                assert_eq!(briefe.len(), 1);
                let stempel = Uhr::stempel(JETZT as i64);
                assert_eq!(briefe[0], format!("{{\"art\": \"neu\", \"projekt\": \"rep\", \"bericht\": \"rep-{stempel}-chronik\", \"titel\": \"CHANGELOG.md mit allen bisherigen Versionen\"}}"));
                assert_eq!(lesen(&a, &format!("srv/pruef/berichte/rep-{stempel}-chronik/reparatur.patch")), "diff --git a/CHANGELOG.md b/CHANGELOG.md\n+# Changelog\n");
                a.git.setzen(&["ls-files", "CHANGELOG.md"], "CHANGELOG.md");
                a.lauf.chronik_einrichten(&json("{\"projekt\": \"rep\"}"));
                assert_eq!(vorschlaege(&a).len(), 1, "der CHANGELOG liegt schon auf GitHub: kein zweiter Vorschlag");
                assert!(tagebuch(&a).contains("der CHANGELOG liegt schon auf GitHub"));
                a.git.setzen(&["ls-files"], "CLAUDE.md\nsrc/main.rs\ndocs/claude.md");
                einwerfen(&a, 2, "{\"art\": \"regeln-auslagern\", \"projekt\": \"rep\"}");
                a.lauf.wuensche(false);
                assert_eq!(lesen(&a, "srv/pruef/projekte/rep/.gitignore"), "*.log\nCLAUDE.md\n");
                assert!(a.git.aufgerufen(&["rm", "--cached", "--quiet", "--", "CLAUDE.md", "docs/claude.md"]));
                let briefe = vorschlaege(&a);
                assert_eq!(briefe.len(), 2);
                assert!(briefe.iter().any(|brief| brief.contains("\"titel\": \"CLAUDE.md nur noch auf dem Tower\"")));
                assert!(lesen(&a, &format!("srv/pruef/berichte/rep-{stempel}-regeln/bericht.md")).ends_with("Entfernt: CLAUDE.md, docs/claude.md\n"));
                a.git.antworten.borrow_mut().retain(|(schluessel, _)| schluessel != &["ls-files"]);
                a.lauf.regeln_auslagern(&json("{\"projekt\": \"rep\"}"));
                assert_eq!(vorschlaege(&a).len(), 2, "schon ausgelagert: nichts Neues");
                assert!(tagebuch(&a).contains("die CLAUDE.md liegt schon nur auf dem Tower"));
                a.lauf.chronik_einrichten(&json("{\"projekt\": \"chat\"}"));
                a.lauf.regeln_auslagern(&json("{\"projekt\": \"fremd\"}"));
                assert_eq!(vorschlaege(&a).len(), 2, "ohne Repo oder unbekannt ändert sich nichts");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn moment_und_roadmap_briefe_werden_verbraucht_und_schreiben_den_stand() {
                let bild = "<moment>{\"kurz\": \"Ein Chat.\", \"kann\": [\"Senden\"], \"teile\": [], \"stand\": \"Läuft.\", \"offen\": []}</moment>";
                let plan = "<roadmap>{\"einschaetzung\": \"Gut.\", \"reife\": 70, \"staerken\": [\"Klar\"], \"schwaechen\": [], \"gabelungen\": [], \"naechste\": [\"Testen\"]}</roadmap>";
                let mut a = aufbau("lauf-moment", &[(bild, 0.1), (plan, 0.1), (plan, 0.1)], "{}");
                einwerfen(&a, 1, "{\"art\": \"moment\", \"projekt\": \"chat\"}");
                einwerfen(&a, 2, "{\"art\": \"roadmap\", \"projekt\": \"fremd\"}");
                a.lauf.wuensche(false);
                assert_eq!(wuensche(&a), 0);
                let aufnahme = lesen(&a, "srv/pruef/strecke/moment/chat.json");
                assert!(aufnahme.contains("\"kurz\": \"Ein Chat.\"") && aufnahme.contains("\"status\": \"fertig\""), "{aufnahme}");
                assert!(lesen(&a, "srv/pruef/strecke/roadmap/chat.json").contains("\"reife\""), "die Roadmap folgt der Momentaufnahme");
                assert!(a.lauf.ki.ki.fragen().len() <= 3);
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn heilen_nach_haengendem_veroeffentlichen_in_allen_drei_zweigen() {
                let mit_bericht = "{\"text\": \"T\", \"status\": \"wird veröffentlicht\", \"versuche\": 0, \"bericht\": \"chat-b1\", \"titel\": \"Titel\", \"gesendet\": 1796800000.0}";
                let ohne_bericht = "{\"text\": \"T\", \"status\": \"wird veröffentlicht\", \"versuche\": 0, \"gesendet\": 1796800000.0}";
                let mut a = aufbau("lauf-heilen-vorschlag", &[], &auftrag("veröffentlicht gerade", mit_bericht));
                a.lauf.heilen();
                let briefe = vorschlaege(&a);
                assert_eq!(briefe, ["{\"art\": \"neu\", \"projekt\": \"chat\", \"bericht\": \"chat-b1\", \"titel\": \"Titel\", \"auftrag\": \"a1\"}"]);
                assert!(feld(&zustand(&a, "chat"), "auftrag").contains("\"gesendet\": 1796807730.5"));
                a.lauf.heilen();
                assert_eq!(vorschlaege(&a).len(), 1, "der Vorschlag ist offen: nicht doppelt schicken");
                assert!(tagebuch(&a).matches("Veröffentlichen hing, Vorschlag neu an die Freigabe geschickt").count() == 1);
                let mut b = aufbau("lauf-heilen-neu", &[], &auftrag("veröffentlicht gerade", ohne_bericht));
                b.lauf.heilen();
                let eintrag = feld(&zustand(&b, "chat"), "auftrag");
                assert!(eintrag.contains("\"status\": \"baut\"") && eintrag.contains("\"status\": \"wartet\""), "{eintrag}");
                assert!(vorschlaege(&b).is_empty());
                assert!(tagebuch(&b).contains("Veröffentlichen hing ohne Bericht, der Teil wird neu gebaut"));
                let mut c = aufbau("lauf-heilen-stand", &[], &auftrag("veröffentlicht gerade", mit_bericht));
                fs::write(c.wurzel.join("srv/auftrag/stand.json"), "{\"chat\": {\"auftrag\": \"a1\", \"status\": \"veröffentlicht\", \"version\": \"0.2.0\", \"zeit\": 1796805000.0}}").expect("Stand");
                c.lauf.heilen();
                let eintrag = feld(&zustand(&c, "chat"), "auftrag");
                assert!(
                    eintrag.contains("\"status\": \"veröffentlicht\"") && eintrag.contains("\"version\": \"0.2.0\"") && eintrag.contains("\"aktuell\": 1") && eintrag.contains("\"status\": \"baut\""),
                    "{eintrag}"
                );
                assert!(vorschlaege(&c).is_empty());
                assert!(tagebuch(&c).contains("Rückmeldung der Freigabe fehlte, aus ihrem Stand nachgeholt"));
                let jung = mit_bericht.replace("1796800000.0", "1796807700.0");
                let mut d = aufbau("lauf-heilen-jung", &[], &auftrag("veröffentlicht gerade", &jung));
                d.lauf.heilen();
                assert!(vorschlaege(&d).is_empty() && tagebuch(&d).is_empty(), "unter einer Stunde wird nicht geheilt");
                let mut e = aufbau("lauf-heilen-laeuft", &[], &auftrag("veröffentlicht gerade", mit_bericht));
                fs::write(e.wurzel.join("srv/auftrag/stand.json"), "{\"chat\": {\"auftrag\": \"a1\", \"status\": \"läuft\", \"zeit\": 1796805000.0}}").expect("Stand");
                e.lauf.heilen();
                assert!(vorschlaege(&e).is_empty() && tagebuch(&e).is_empty(), "die Freigabe arbeitet noch");
                for aufbau in [a, b, c, d, e] {
                    fs::remove_dir_all(&aufbau.wurzel).expect("aufräumen");
                }
            }

            #[test]
            fn heilen_haengende_einschaetzung_baut_ohne_sie_und_gegenprobe() {
                let mut a = aufbau("lauf-heilen-prueft", &[], &auftrag("prüft", ""));
                a.lauf.heilen();
                let eintrag = feld(&zustand(&a, "chat"), "auftrag");
                assert!(eintrag.contains("\"status\": \"neu\""), "{eintrag}");
                assert!(eintrag.contains("\"einschaetzung\": {\"status\": \"gescheitert\", \"grund\": \"Die Einschätzung wurde unterbrochen.\"}"), "{eintrag}");
                assert!(tagebuch(&a).contains("Einschätzung hing, der Auftrag wird ohne sie gebaut") && tagebuch(&a).contains("freigegeben, wird beim nächsten grünen Lauf geplant und gebaut"));
                let mut b = aufbau("lauf-heilen-eingeschaetzt", &[], &auftrag("eingeschätzt", ""));
                b.lauf.heilen();
                assert!(feld(&zustand(&b, "chat"), "auftrag").contains("\"status\": \"neu\""), "eingeschätzt wird sofort freigegeben");
                let jung = auftrag("prüft", "").replace("1796800000.0", "1796807700.0");
                let mut c = aufbau("lauf-heilen-jung-prueft", &[], &jung);
                c.lauf.heilen();
                assert!(feld(&zustand(&c, "chat"), "auftrag").contains("\"status\": \"prüft\"") && tagebuch(&c).is_empty(), "unter einer Stunde wird eine laufende Einschätzung nicht angefasst");
                let mut d = aufbau("lauf-heilen-baut", &[], &auftrag("baut", ""));
                d.lauf.heilen();
                assert!(feld(&zustand(&d, "chat"), "auftrag").contains("\"status\": \"baut\"") && tagebuch(&d).is_empty(), "andere Stände bleiben unberührt");
                for aufbau in [a, b, c, d] {
                    fs::remove_dir_all(&aufbau.wurzel).expect("aufräumen");
                }
            }

            #[test]
            fn gescheiterte_reparatur_ohne_auftrag_wird_wieder_versucht_und_gegenprobe() {
                let mut a = aufbau("lauf-reparatur-ohne-auftrag", &[], "{\"chat\": {\"code\": 1}}");
                a.lauf.melden(&json("{\"projekt\": \"chat\", \"ok\": false, \"auftrag\": \"\", \"grund\": \"rot\"}"));
                let eintrag = zustand(&a, "chat");
                assert_eq!((feld(&eintrag, "ki_offen"), feld(&eintrag, "code")), ("true".to_owned(), "1".to_owned()), "der Eintrag bleibt, ki_offen kommt dazu");
                let mut b = aufbau("lauf-reparatur-mit-auftrag", &[], "{\"chat\": {\"code\": 1}}");
                b.lauf.melden(&json("{\"projekt\": \"chat\", \"ok\": false, \"auftrag\": \"a1\", \"grund\": \"rot\"}"));
                assert_eq!(feld(&zustand(&b, "chat"), "ki_offen"), "fehlt", "mit Auftrag gilt die Rückmeldung dem Auftrag");
                b.lauf.melden(&json("{\"projekt\": \"fremd\", \"ok\": false, \"auftrag\": \"\", \"grund\": \"rot\"}"));
                assert_eq!(feld(&zustand(&b, "fremd"), "ki_offen"), "fehlt", "unbekannte Projekte werden nicht angelegt");
                for aufbau in [a, b] {
                    fs::remove_dir_all(&aufbau.wurzel).expect("aufräumen");
                }
            }

            #[test]
            fn lauf_aendert_den_zustand_nur_frisch_gelesen_und_gegenprobe() {
                let mut a = aufbau("lauf-frisch", &[], "{}");
                a.lauf.speichern("chat", json("{\"code\": 1}"));
                let datei = a.wurzel.join("srv/pruef/strecke/zustand.json");
                let mut anderer = crate::Zustand::oeffnen(&datei);
                anderer.setzen("rep", json("{\"code\": 0}")).expect("fremder Schreiber");
                anderer.setzen("chat", json("{\"code\": 1, \"ki_offen\": true}")).expect("fremder Schreiber");
                assert_eq!(feld(&a.lauf.eintrag("chat"), "ki_offen"), "true", "der Eintrag wird frisch aus der Datei gelesen");
                a.lauf.sichern("chat", &json("{\"id\": \"a1\"}"));
                let eintrag = zustand(&a, "chat");
                assert_eq!((feld(&eintrag, "ki_offen"), feld(&eintrag, "auftrag")), ("true".to_owned(), "{\"id\": \"a1\"}".to_owned()), "fremde Änderung bleibt beim Sichern");
                assert_eq!(feld(&zustand(&a, "rep"), "code"), "0", "ein Eintrag eines anderen Schreibers geht nicht verloren");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn pausieren_nach_signal_nur_bei_laufendem_bauen() {
                let teil = "{\"text\": \"T\", \"status\": \"in Arbeit\", \"versuche\": 0}";
                let mut a = aufbau("lauf-signal", &[], &auftrag("baut", teil));
                a.lauf.unterbrochen();
                assert!(feld(&zustand(&a, "chat"), "auftrag").contains("\"status\": \"baut\""), "ohne aktives Projekt ändert sich nichts");
                a.lauf.aktiv_setzen(Some("chat".to_owned()));
                a.lauf.unterbrochen();
                let eintrag = feld(&zustand(&a, "chat"), "auftrag");
                assert!(eintrag.contains("\"status\": \"pausiert\"") && eintrag.contains("\"status\": \"wartet\"") && eintrag.contains("Nach dem Start geht es von selbst weiter."), "{eintrag}");
                assert!(tagebuch(&a).contains("pausiert: Der Server hat die Werft beendet (Neustart oder Update)."));
                let vorher = lesen(&a, "srv/pruef/strecke/zustand.json");
                a.lauf.unterbrochen();
                assert_eq!(lesen(&a, "srv/pruef/strecke/zustand.json"), vorher, "pausiert ist nicht baut: nichts geschieht doppelt");
                assert!(a.lauf.melder.anfrage.gesuche().is_empty(), "Pausieren ist keine Eilmeldung");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn eilmeldung_nur_bei_alarmstufe_rot_mit_gegenprobe() {
                let a = aufbau("lauf-alarm", &[], "{}");
                let projekt = a.lauf.projekt("chat");
                a.lauf.stillstand(&projekt, "", "Das Limit in der Claude Console ist erreicht.");
                let gesuche = a.lauf.melder.anfrage.gesuche();
                assert_eq!(gesuche.len(), 1);
                assert_eq!((gesuche[0].methode.as_str(), gesuche[0].adresse.as_str()), ("POST", NTFY));
                assert_eq!(gesuche[0].kopfwert("Priority"), Some("high"));
                assert_eq!(gesuche[0].kopfwert("Tags"), Some("rotating_light"));
                assert_eq!(gesuche[0].kopfwert("Title"), Some(format!("=?UTF-8?B?{}?=", crate::Secret::base64("Werft steht: Chat".as_bytes())).as_str()));
                assert_eq!(gesuche[0].inhalt.as_deref(), Some("Das Limit in der Claude Console ist erreicht. Die Werft macht von selbst weiter, sobald das behoben ist.".as_bytes()));
                a.lauf.stillstand(&projekt, "Das Limit.", "Das Limit.");
                a.lauf.stillstand(&projekt, "", "Tagesgeld verbraucht, morgen geht es weiter");
                a.lauf.stillstand(&projekt, "", "Wochengeld verbraucht, Montag geht es weiter");
                assert_eq!(a.lauf.melder.anfrage.gesuche().len(), 1, "gleicher Grund und Selbstheilung melden nichts");
                for stufe in ["default", "low", "min"] {
                    assert!(!a.lauf.melder.senden("t", "x", stufe, "m"));
                }
                assert!(a.lauf.melder.senden("t", "x", "urgent", "m"));
                assert_eq!(a.lauf.melder.anfrage.gesuche().len(), 2);
                fs::remove_file(a.wurzel.join("srv/pruef/.config/ntfy.conf")).expect("Kanal weg");
                assert!(!a.lauf.melder.senden("t", "x", "high", "m"), "ohne Kanal keine Meldung");
                assert_eq!(a.lauf.melder.anfrage.gesuche().len(), 2);
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn melder_sendet_gekuerzt_und_meldet_fehlschlaege_ohne_abbruch() {
                let wurzel = ordner("lauf-melder");
                let datei = wurzel.join("ntfy.conf");
                fs::write(&datei, "# Kanal\nNTFY_URL = falsch\nNTFY_URL=  https://ntfy.example/x  \nNTFY_URL=https://ntfy.example/zweiter\n").expect("Kanal");
                let netz = vec![Netzattrappe::antwort(200, b""), Netzattrappe::antwort(500, b"kaputt"), Err(crate::Netzfehler::Verbindung { wo: "POST".into(), grund: "weg".into() })];
                let melder = Melder::mit(datei, Netzattrappe::mit(netz));
                assert_eq!(melder.kanal().as_deref(), Some("https://ntfy.example/x"));
                assert!(melder.senden("Ünï", &"ä".repeat(4_000), "high", "memo"));
                assert!(!melder.senden("t", "x", "high", "m"), "Code 500 ist gescheitert");
                assert!(!melder.senden("t", "x", "urgent", "m"), "Netzfehler ist gescheitert");
                let gesuche = melder.anfrage.gesuche();
                assert_eq!(gesuche.len(), 3);
                assert_eq!(gesuche[0].inhalt.as_ref().map(|inhalt| String::from_utf8_lossy(inhalt).chars().count()), Some(3_500));
                assert_eq!(gesuche[0].kopfwert("Title"), Some(format!("=?UTF-8?B?{}?=", crate::Secret::base64("Ünï".as_bytes())).as_str()));
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn raeumer_loescht_nur_passende_laeufe_und_dateien_und_folgt_keinem_link() {
                let wurzel = ordner("lauf-raeumer");
                let basis = wurzel.join("basis");
                let fremd = wurzel.join("fremd");
                fs::create_dir_all(&fremd).expect("Ordner");
                fs::write(fremd.join("x"), "x").expect("Datei");
                for ordner in [
                    "chat-20261209-142819",
                    "chat-20261209-142819-regeln",
                    "chat-20261209-142819-Regeln",
                    "chat-2026120-142819",
                    "chatx-20261209-142819",
                    "chat",
                    "other-20261209-142819",
                    "chat-20261209-142819-",
                ] {
                    fs::create_dir_all(basis.join(ordner)).expect("Ordner");
                }
                fs::write(basis.join("chat-20261208-101500"), "x").expect("Datei");
                std::os::unix::fs::symlink(&fremd, basis.join("chat-20261207-101500")).expect("Link");
                let raeumer = crate::Raeumer { kennung: "chat".into(), bekannt: false };
                assert_eq!(raeumer.laeufe(&basis).expect("laeufe"), 3);
                assert!(fremd.join("x").is_file() && basis.join("chat-20261207-101500").is_symlink(), "ein Link wird nie verfolgt");
                assert!(basis.join("chat-20261209-142819-Regeln").is_dir() && basis.join("chatx-20261209-142819").is_dir() && basis.join("chat").is_dir());
                assert_eq!(raeumer.laeufe(&wurzel.join("fehlt")).expect("fehlender Ordner"), 0);
                let regeln = wurzel.join("regeln");
                fs::create_dir_all(&regeln).expect("Ordner");
                for datei in ["chat.json", "chat.md", "chat.tmp", "chat-20261209-142819.md", "chat.txt", "chat-x.json", "chatx.json", "other.json", "chat-20261209-142819.txt"] {
                    fs::write(regeln.join(datei), "x").expect("Datei");
                }
                assert_eq!(raeumer.dateien(&regeln, &["json", "md", "tmp"]).expect("dateien"), 4);
                let mut rest: Vec<String> = fs::read_dir(&regeln).expect("Ordner").map(|eintrag| eintrag.expect("Eintrag").file_name().to_string_lossy().into_owned()).collect();
                rest.sort();
                assert_eq!(rest, ["chat-20261209-142819.txt", "chat-x.json", "chat.txt", "chatx.json", "other.json"]);
                fs::remove_dir_all(&wurzel).expect("aufräumen");
            }

            #[test]
            fn eigenschaft_ziel_und_aufzaehlung_panikieren_nie_und_halten_ihre_grenzen() {
                let zeichen: Vec<char> = "ab-*• 0123456789.\t\n\"{}[]äß".chars().collect();
                let mut dice = crate::Dice::new(0x5EED_6001);
                for _ in 0..crate::Dice::rounds(20_000) {
                    let laenge = usize::try_from(dice.zahl() % 12).unwrap_or(0);
                    let text: String = (0..laenge).map(|_| zeichen[usize::try_from(dice.zahl() % zeichen.len() as u64).unwrap_or(0)]).collect();
                    if let Some(ende) = Lauf::<Kiattrappe, Prozessattrappe, Netzattrappe>::aufzaehlung(&text) {
                        assert!(text.is_char_boundary(ende) && text[..ende].ends_with(char::is_whitespace), "{text:?}");
                    }
                    let roh = JsonLeser::lesen(text.as_bytes()).ok();
                    let ziel = Lauf::<Kiattrappe, Prozessattrappe, Netzattrappe>::ziel(roh.as_ref());
                    assert!(matches!(ziel, JsonWert::Nichts | JsonWert::Tafel(_)), "{text:?}");
                }
                let gut = json("{\"name\": \" Suche \", \"abschnitt\": 2, \"von\": 5}");
                assert_eq!(JsonSchreiber::ZEILE.text(&Lauf::<Kiattrappe, Prozessattrappe, Netzattrappe>::ziel(Some(&gut))), "{\"name\": \"Suche\", \"abschnitt\": 2, \"von\": 5, \"titel\": \"\"}");
                for schlecht in [
                    "{\"name\": \"\", \"abschnitt\": 1, \"von\": 1}",
                    "{\"name\": \"x\", \"abschnitt\": 0, \"von\": 1}",
                    "{\"name\": \"x\", \"abschnitt\": 3, \"von\": 2}",
                    "{\"name\": \"x\", \"abschnitt\": 1, \"von\": 51}",
                    "{\"name\": \"x\", \"abschnitt\": true, \"von\": 1}",
                    "{\"name\": \"x\", \"abschnitt\": 1.0, \"von\": 1}",
                    "{\"name\": \"x\", \"abschnitt\": 1, \"von\": 99999999999999999999999}",
                    "[1]",
                ] {
                    assert!(matches!(Lauf::<Kiattrappe, Prozessattrappe, Netzattrappe>::ziel(Some(&json(schlecht))), JsonWert::Nichts), "{schlecht}");
                }
            }

            #[test]
            fn echte_verdrahtung_zeigt_auf_die_festen_orte() {
                let ort = crate::Ort::aus(Some("/srv/pruef".into()), None, PathBuf::from("/opt/strecke")).expect("Ort");
                assert_eq!(Melder::neu(&ort).ntfy, PathBuf::from("/srv/pruef/.config/ntfy.conf"));
                let lauf = Lauf::neu(&ort);
                assert_eq!(lauf.wurzel, PathBuf::from("/"));
                assert!(lauf.aktiv.lock().expect("Sperre").is_none() && lauf.broken().is_empty());
            }

            #[test]
            fn kaputte_briefe_aendern_nichts() {
                let mut a = aufbau("lauf-kaputt", &[], "{}");
                let wunsch = a.wurzel.join("srv/auftrag/wunsch");
                for (name, inhalt) in [
                    ("a.json", "{"),
                    ("b.json", "[]"),
                    ("c.json", "{}"),
                    ("d.json", "\"x\""),
                    ("e.json", "{\"art\": [1], \"projekt\": 5}"),
                    ("f.json", "{\"art\": \"bauen\"}"),
                    ("g.json", "{\"art\": \"regeln\", \"projekt\": \"fremd\"}"),
                ] {
                    fs::write(wunsch.join(name), inhalt).expect("Brief");
                }
                let (erzwingen, voll) = a.lauf.wuensche(false);
                assert!(erzwingen.is_empty() && voll);
                assert_eq!(wuensche(&a), 0, "jeder Brief ist verbraucht");
                assert_eq!(lesen(&a, "srv/pruef/strecke/zustand.json"), "{}");
                assert!(vorschlaege(&a).is_empty() && a.lauf.ki.ki.fragen().is_empty());
                assert!(!a.wurzel.join("srv/pruef/strecke/regeln/fremd.json").exists());
                assert!(a.lauf.melder.anfrage.gesuche().is_empty());
                fs::write(wunsch.join("h.json"), "{\"art\": \"neu-unbekannt\"}").expect("Brief");
                fs::write(wunsch.join("i.json"), "{").expect("Brief");
                let (_, voll) = a.lauf.wuensche(true);
                assert_eq!(wuensche(&a), 1, "nur_schnell lässt unbekannte Arten liegen, kaputte werden verbraucht");
                assert!(voll);
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn entfernen_raeumt_nur_von_der_liste_genommene_projekte() {
                let mut a = aufbau("lauf-entfernen", &[], &auftrag("baut", ""));
                let stempel = "20261209-142819";
                for pfad in [
                    "srv/pruef/projekte/alt/x.txt".to_owned(),
                    format!("srv/pruef/ki/alt-{stempel}/x.txt"),
                    format!("srv/pruef/berichte/alt-{stempel}-regeln/bericht.md"),
                    "srv/pruef/projekte/chat/x.txt".to_owned(),
                ] {
                    fs::create_dir_all(a.wurzel.join(&pfad).parent().expect("Ordner")).expect("Ordner");
                    fs::write(a.wurzel.join(pfad), "x").expect("Datei");
                }
                for pfad in ["srv/pruef/strecke/regeln/alt.json", "srv/pruef/strecke/regeln/alt.md", "srv/pruef/strecke/regeln/alt.tmp", "srv/pruef/strecke/regeln/alt.txt"] {
                    fs::write(a.wurzel.join(pfad), "x").expect("Datei");
                }
                a.lauf.entfernen(&json("{\"projekt\": \"chat\"}"));
                a.lauf.entfernen(&json("{\"projekt\": \"../projekte\"}"));
                assert!(a.wurzel.join("srv/pruef/projekte/chat/x.txt").is_file(), "ein Projekt auf der Liste wird nie geräumt");
                assert!(feld(&zustand(&a, "chat"), "auftrag") != "fehlt");
                a.lauf.entfernen(&json("{\"projekt\": \"alt\"}"));
                assert!(
                    !a.wurzel.join("srv/pruef/projekte/alt").exists()
                        && !a.wurzel.join(format!("srv/pruef/ki/alt-{stempel}")).exists()
                        && !a.wurzel.join(format!("srv/pruef/berichte/alt-{stempel}-regeln")).exists()
                );
                assert!(
                    !a.wurzel.join("srv/pruef/strecke/regeln/alt.json").exists()
                        && !a.wurzel.join("srv/pruef/strecke/regeln/alt.md").exists()
                        && !a.wurzel.join("srv/pruef/strecke/regeln/alt.tmp").exists()
                );
                assert!(a.wurzel.join("srv/pruef/strecke/regeln/alt.txt").exists());
                assert!(tagebuch(&a).contains("vom Tower entfernt: Prüfordner, KI-Kopien, Berichte, Regeln (6 Teile)"), "{}", tagebuch(&a));
                assert!(a.lauf.melder.anfrage.gesuche().is_empty(), "Entfernen ist keine Eilmeldung");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            type Probe = Lauf<Kiattrappe, Prozessattrappe, Netzattrappe>;

            fn nur_rep(a: &Aufbau, budget: &str) {
                let liste = format!("{{\"projekte\": {{\"rep\": {{\"titel\": \"Rep\", \"budget\": {budget}, \"github\": \"o/rep\"}}}}, \"chat_budget\": 1000.0}}");
                fs::write(a.wurzel.join("srv/seite/projekte.json"), liste).expect("Liste");
                fs::write(a.wurzel.join("srv/pruef/strecke/regeln/rep.md"), REGELN).expect("Regeln");
            }

            fn pruefung(a: &Aufbau, ergebnisse: &[(i32, &str)]) {
                a.git.pruefung.borrow_mut().extend(ergebnisse.iter().map(|(code, aus)| (*code, (*aus).to_owned())));
            }

            fn pruefungen(a: &Aufbau) -> usize {
                a.git.aufrufe.borrow().iter().filter(|aufruf| aufruf.as_slice() == ["pruefung"]).count()
            }

            fn alarme(a: &Aufbau, titel: &str) -> usize {
                let kopf = format!("=?UTF-8?B?{}?=", crate::Secret::base64(titel.as_bytes()));
                a.lauf.melder.anfrage.gesuche().iter().filter(|gesuch| gesuch.kopfwert("Title") == Some(kopf.as_str())).count()
            }

            fn rep_zustand(status: &str, teil: &str, code: i32) -> String {
                format!(
                    "{{\"rep\": {{\"code\": {code}, \"auftrag\": {{\"id\": \"a1\", \"text\": \"Baue es\", \"zeit\": 1796800000.0, \"status\": \"{status}\", \"teile\": [{teil}], \"aktuell\": 0, \"weggelassen\": [], \"grund\": \"\"}}}}}}"
                )
            }

            fn teil(versuche: u32) -> String {
                format!("{{\"text\": \"Teil T\", \"status\": \"wartet\", \"versuche\": {versuche}, \"grund\": \"alt\"}}")
            }

            const ROT: &str = "Leider nicht fertig.\nERGEBNIS: ROT";

            #[test]
            fn roter_lauf_fuehrt_zur_reparatur_und_zum_vorschlag_an_die_freigabe() {
                let antworten = [("{\"art\": \"code\", \"schwer\": false, \"grund\": \"Test rot\"}", 0.01), ("Repariert.\nTITEL: Fix\nERGEBNIS: GRÜN", 0.2), ("Punkte:\n- Neu ist X.", 0.01)];
                let mut a = aufbau("lauf-rot", &antworten, "{}");
                nur_rep(&a, "1000");
                a.git.setzen(&["diff", "--cached", "--binary", "HEAD"], "diff --git a/x b/x\n+neu\n");
                pruefung(&a, &[(1, "x: rot\n"), (0, "alles grün")]);
                assert_eq!(a.lauf.durchlauf(), 0);
                let fragen = a.lauf.ki.ki.fragen();
                assert_eq!(fragen.iter().take(3).map(|frage| frage.0.as_str()).collect::<Vec<_>>(), ["haiku", "sonnet", "haiku"], "Sichten, Reparatur, Chronik");
                assert_eq!(pruefungen(&a), 2, "Lauf und Nachprüfung der Reparatur");
                let briefe = vorschlaege(&a);
                assert_eq!(briefe.len(), 1);
                let brief = json(&briefe[0]);
                assert_eq!((feld(&brief, "art").as_str(), feld(&brief, "projekt").as_str(), feld(&brief, "titel").as_str()), ("\"neu\"", "\"rep\"", "\"Test rot\""));
                assert!(feld(&brief, "bericht").starts_with("\"rep-"));
                let eintrag = zustand(&a, "rep");
                assert_eq!((feld(&eintrag, "code").as_str(), feld(&eintrag, "bericht").as_str()), ("1", "\"x: rot\""));
                assert!(feld(&eintrag, "rot_spur") != "fehlt" && feld(&eintrag, "ki_bericht") != "fehlt" && feld(&eintrag, "ki_zeit") != "fehlt" && feld(&eintrag, "ki_offen") == "fehlt");
                let protokoll = tagebuch(&a);
                assert!(protokoll.contains("Reparatur ist grün und geht als Vorschlag an GitHub (rep-") && protokoll.contains("rot, Code 1, Dauer"), "{protokoll}");
                assert!(!lesen(&a, "srv/pruef/strecke/tagebuch.jsonl").contains(SCHLUESSEL));
                let kasse = lesen(&a, "srv/pruef/strecke/ki-kasse.json");
                assert!(kasse.contains("\"rep\"") && !kasse.contains("\"bauten\""), "Reparaturen zählen als Reparatur, nicht als Bau");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn gleiche_spur_ruft_die_ki_nicht_erneut_erzwingen_schon() {
                let antworten = [("{\"art\": \"umgebung\", \"schwer\": false, \"grund\": \"Netz\"}", 0.01), ("{\"art\": \"umgebung\", \"schwer\": false, \"grund\": \"Netz\"}", 0.01)];
                let mut a = aufbau("lauf-spur", &antworten, "{}");
                nur_rep(&a, "1000");
                pruefung(&a, &[(1, "a: rot\n"), (1, "a: rot\n"), (1, "a: rot\n")]);
                let projekt = a.lauf.projekt("rep");
                a.lauf.einer(&projekt, false);
                let sichtungen = |a: &Aufbau| a.lauf.ki.ki.fragen().iter().filter(|frage| frage.0 == "haiku" && frage.2.contains("Du sortierst einen roten Bericht")).count();
                assert_eq!(sichtungen(&a), 1);
                assert!(tagebuch(&a).contains("Nur ein Problem des Towers: Netz"));
                a.lauf.einer(&projekt, false);
                assert_eq!(sichtungen(&a), 1, "gleiche Spur, keine neue Hilfe");
                a.lauf.einer(&projekt, true);
                assert_eq!(sichtungen(&a), 2, "Gegenprobe: erzwungen ruft die KI");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn offener_vorschlag_haelt_die_reparatur_zurueck_und_gruen_nach_rot_meldet() {
                let mut a = aufbau("lauf-offen", &[], "{}");
                nur_rep(&a, "1000");
                fs::write(a.wurzel.join("srv/auftrag/stand.json"), "{\"rep\": {\"status\": \"wartet\"}}").expect("Stand");
                pruefung(&a, &[(1, "a: rot\n"), (0, "ok")]);
                let projekt = a.lauf.projekt("rep");
                a.lauf.einer(&projekt, false);
                assert!(a.lauf.ki.ki.fragen().iter().all(|frage| !frage.2.contains("Du sortierst einen roten Bericht")), "keine Hilfe, solange ein Vorschlag offen ist");
                let eintrag = zustand(&a, "rep");
                assert_eq!(feld(&eintrag, "ki_offen"), "true");
                assert!(tagebuch(&a).contains("wartet, bis der offene Vorschlag veröffentlicht ist"));
                a.lauf.einer(&projekt, false);
                let eintrag = zustand(&a, "rep");
                assert_eq!((feld(&eintrag, "code").as_str(), feld(&eintrag, "rot_spur").as_str(), feld(&eintrag, "ki_offen").as_str()), ("0", "fehlt", "fehlt"));
                assert!(tagebuch(&a).contains("grün, Code 0"));
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn teil_bleibt_nach_dem_zehnten_roten_versuch_in_arbeit_mit_genau_einer_eilmeldung() {
                let mut a = aufbau("lauf-zehn", &[(ROT, 0.5)], &rep_zustand("baut", &teil(9), 0));
                nur_rep(&a, "0.5");
                let projekt = a.lauf.projekt("rep");
                a.lauf.bauen(&projekt);
                let fragen = a.lauf.ki.ki.fragen();
                assert_eq!(fragen.len(), 1, "der elfte Versuch wird vom Budget gehalten");
                assert_eq!(fragen[0].0, "opus", "ab dem siebten Versuch Opus");
                let auftrag_text = feld(&zustand(&a, "rep"), "auftrag");
                assert!(
                    auftrag_text.contains("\"versuche\": 10")
                        && auftrag_text.contains("\"aktuell\": 0")
                        && auftrag_text.contains("\"status\": \"pausiert\"")
                        && auftrag_text.contains("\"gemeldet\": 10"),
                    "{auftrag_text}"
                );
                assert!(auftrag_text.contains("\"status\": \"wartet\""), "der Teil wartet, er wird nie übersprungen: {auftrag_text}");
                assert_eq!(alarme(&a, "Werft: Rep hängt an Teil 1"), 1);
                let gesuche = a.lauf.melder.anfrage.gesuche();
                assert!(gesuche.iter().all(|gesuch| gesuch.kopfwert("Priority") == Some("high")));
                assert!(tagebuch(&a).contains("Teil 1 von 1 ist nach 10 Versuchen noch nicht grün. Die Werft baut weiter daran, bis er grün ist, und überspringt ihn nie."));
                let vorher = gesuche.len();
                a.lauf.bauen(&projekt);
                assert_eq!(alarme(&a, "Werft: Rep hängt an Teil 1"), 1, "kein zweiter Alarm für dieselben zehn Versuche");
                assert_eq!(a.lauf.melder.anfrage.gesuche().len(), vorher, "auch der Stillstand meldet denselben Grund nicht noch einmal");
                assert_eq!(a.lauf.ki.ki.fragen().len(), 1);
                let mut b = aufbau("lauf-neun", &[(ROT, 0.5)], &rep_zustand("baut", &teil(8), 0));
                nur_rep(&b, "0.5");
                let projekt = b.lauf.projekt("rep");
                b.lauf.bauen(&projekt);
                assert_eq!(alarme(&b, "Werft: Rep hängt an Teil 1"), 0, "Gegenprobe: nach neun Versuchen gibt es keinen Alarm");
                assert!(feld(&zustand(&b, "rep"), "auftrag").contains("\"versuche\": 9"));
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
                fs::remove_dir_all(&b.wurzel).expect("aufräumen");
            }

            #[test]
            fn budgetsperre_haelt_an_meldet_einmal_und_plant_danach_weiter() {
                let plan = "Plan:\n{\"teile\": [\"Erster Teil\"], \"weggelassen\": []}";
                let mut a = aufbau("lauf-budget", &[(plan, 1.0)], &rep_zustand("neu", "", 0));
                nur_rep(&a, "0");
                let projekt = a.lauf.projekt("rep");
                a.lauf.bauen(&projekt);
                let auftrag_text = feld(&zustand(&a, "rep"), "auftrag");
                assert!(auftrag_text.contains("\"status\": \"neu\"") && auftrag_text.contains("Monatsbudget von 0 $ verbraucht"), "{auftrag_text}");
                assert!(a.lauf.ki.ki.fragen().is_empty(), "die Sperre hält die KI an");
                assert_eq!(alarme(&a, "Werft steht: Rep"), 1);
                a.lauf.bauen(&projekt);
                assert_eq!(alarme(&a, "Werft steht: Rep"), 1, "derselbe Grund meldet nichts noch einmal");
                assert!(a.lauf.ki.ki.fragen().is_empty());
                nur_rep(&a, "1");
                a.lauf.bauen(&projekt);
                let auftrag_text = feld(&zustand(&a, "rep"), "auftrag");
                assert!(auftrag_text.contains("\"text\": \"Erster Teil\"") && auftrag_text.contains("\"status\": \"pausiert\""), "geplant, danach vom Budget gehalten: {auftrag_text}");
                assert!(tagebuch(&a).contains("geplant: 1 Teile"));
                assert_eq!(a.lauf.ki.ki.fragen().len(), 1, "nur die Planung lief");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn gruener_teil_geht_als_vorschlag_an_die_freigabe_und_ohne_aenderung_weiter() {
                let gruen = "Fertig.\nTITEL: Neuer Teil\nERGEBNIS: GRÜN";
                let mut a = aufbau("lauf-gruen", &[(gruen, 0.1), ("Punkte:\n- Neu.", 0.0)], &rep_zustand("baut", &teil(0), 0));
                nur_rep(&a, "1000");
                a.git.setzen(&["diff", "--cached", "--binary", "HEAD"], "diff --git a/x b/x\n+neu\n");
                pruefung(&a, &[(0, "alles grün")]);
                let projekt = a.lauf.projekt("rep");
                a.lauf.bauen(&projekt);
                let auftrag_text = feld(&zustand(&a, "rep"), "auftrag");
                assert!(
                    auftrag_text.contains("\"status\": \"veröffentlicht gerade\"")
                        && auftrag_text.contains("\"status\": \"wird veröffentlicht\"")
                        && auftrag_text.contains("\"titel\": \"Neuer Teil\""),
                    "{auftrag_text}"
                );
                let briefe = vorschlaege(&a);
                assert_eq!(briefe.len(), 1);
                assert_eq!(feld(&json(&briefe[0]), "auftrag"), "\"a1\"");
                assert!(feld(&json(&briefe[0]), "bericht").starts_with("\"rep-"));
                assert!(tagebuch(&a).contains("Teil 1 ist grün und wird veröffentlicht"));
                let kasse = lesen(&a, "srv/pruef/strecke/ki-kasse.json");
                assert!(kasse.contains("\"bauten\"") && kasse.contains("\"sonnet\": 1"), "das Bauen zählt je Modell: {kasse}");
                assert_eq!(a.lauf.ki.ki.fragen()[0].0, "sonnet", "mittlerer Aufwand und erster Versuch: Sonnet");
                let mut b = aufbau("lauf-nichts", &[(gruen, 0.1)], &rep_zustand("baut", &teil(0), 0));
                nur_rep(&b, "1000");
                pruefung(&b, &[(0, "alles grün")]);
                let projekt = b.lauf.projekt("rep");
                b.lauf.bauen(&projekt);
                let ende = feld(&zustand(&b, "rep"), "erledigt");
                assert!(ende.contains("\"status\": \"fertig\"") && ende.contains("\"status\": \"nichts zu ändern\"") && ende.contains("\"aktuell\": 1"), "{ende}");
                assert!(vorschlaege(&b).is_empty(), "Gegenprobe: ohne Änderung kein Vorschlag");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
                fs::remove_dir_all(&b.wurzel).expect("aufräumen");
            }

            #[test]
            fn geplanter_neustart_pausiert_den_auftrag_ohne_ki() {
                let mut a = aufbau("lauf-neustart", &[], &rep_zustand("baut", &teil(0), 0));
                nur_rep(&a, "1000");
                let projekt = a.lauf.projekt("rep");
                fs::create_dir_all(a.wurzel.join("run/systemd/shutdown")).expect("Ordner");
                fs::write(a.wurzel.join("run/systemd/shutdown/scheduled"), format!("USEC={}\nWALL_MESSAGE=x\n", ((JETZT + 600.0) * 1e6) as i64)).expect("geplant");
                a.lauf.bauen(&projekt);
                let auftrag_text = feld(&zustand(&a, "rep"), "auftrag");
                assert!(auftrag_text.contains("\"status\": \"pausiert\"") && auftrag_text.contains("Der Server startet um "), "{auftrag_text}");
                assert!(a.lauf.ki.ki.fragen().is_empty());
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn zweiter_lauf_bei_gehaltener_sperre_endet_mit_null_und_tut_nichts() {
                let mut a = aufbau("lauf-sperre", &[], "{}");
                nur_rep(&a, "1000");
                pruefung(&a, &[(0, "grün"), (0, "grün")]);
                let gehalten = fs::OpenOptions::new().write(true).create(true).truncate(true).open(a.wurzel.join("srv/pruef/strecke/lauf.lock")).expect("Sperrdatei");
                gehalten.lock().expect("halten");
                assert_eq!(a.lauf.durchlauf(), 0);
                assert_eq!(a.lauf.nacharbeiten(), 0);
                assert_eq!(pruefungen(&a), 0);
                assert_eq!(lesen(&a, "srv/pruef/strecke/zustand.json"), "{}");
                drop(gehalten);
                assert_eq!(a.lauf.durchlauf(), 0);
                assert_eq!(pruefungen(&a), 1, "Gegenprobe: ohne gehaltene Sperre läuft die Prüfung");
                assert_eq!(feld(&zustand(&a, "rep"), "code"), "0");
                assert_eq!(a.lauf.nacharbeiten(), 0);
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn takt_von_110_minuten_je_projekt_und_wunsch_erzwingt_die_pruefung() {
                for (alter, laeuft) in [(100.0, false), (6_600.0, false), (6_601.0, true), (86_400.0, true)] {
                    let zustand_text = format!("{{\"rep\": {{\"beginn\": {}, \"code\": 0}}}}", JETZT - alter);
                    let mut a = aufbau("lauf-takt", &[], &zustand_text);
                    nur_rep(&a, "1000");
                    einwerfen(&a, 1, "{\"art\": \"bauen\", \"projekt\": \"fremd\", \"text\": \"zu kurz\"}");
                    assert_eq!(a.lauf.pruefen(), 0);
                    assert_eq!(pruefungen(&a) == 1, laeuft, "Alter {alter} s");
                    fs::remove_dir_all(&a.wurzel).expect("aufräumen");
                }
                let mut a = aufbau("lauf-takt-wunsch", &[], &format!("{{\"rep\": {{\"beginn\": {}, \"code\": 0}}}}", JETZT - 10.0));
                nur_rep(&a, "1000");
                einwerfen(&a, 1, "{\"art\": \"pruefen\", \"projekt\": \"rep\"}");
                assert_eq!(a.lauf.pruefen(), 0);
                assert_eq!(pruefungen(&a), 1, "ein Prüfwunsch ignoriert den Takt");
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
            }

            #[test]
            fn nacharbeit_schickt_nachlauf_oder_frage_und_merkt_die_runde() {
                let stand = "{\"rep\": {\"status\": \"nacharbeit\", \"runde\": 2, \"zweig\": \"werft/x\", \"version\": \"0.2.0\", \"titel\": \"T\", \"bericht\": \"rep-alt\", \"ablehnungen\": [{\"grund\": \"zu groß\"}]}}";
                let mut a = aufbau("lauf-nach", &[("Gemacht.\nERGEBNIS: GRÜN", 0.2), ("Punkte:\n- Neu.", 0.0), ("Meldung", 0.0)], "{}");
                nur_rep(&a, "1000");
                fs::write(a.wurzel.join("srv/auftrag/stand.json"), stand).expect("Stand");
                a.git.setzen(&["diff", "--cached", "--binary", "HEAD"], "diff --git a/x b/x\n+neu\n");
                pruefung(&a, &[(0, "alles grün")]);
                assert_eq!(a.lauf.nacharbeiten(), 0);
                let briefe = vorschlaege(&a);
                assert_eq!(briefe.len(), 1);
                let brief = json(&briefe[0]);
                assert_eq!((feld(&brief, "art").as_str(), feld(&brief, "runde").as_str()), ("\"nacharbeit\"", "2"));
                assert_eq!(feld(&zustand(&a, "rep"), "nacharbeit_runde"), "2");
                let fragen = a.lauf.ki.ki.fragen().len();
                assert_eq!(a.lauf.nacharbeiten(), 0);
                assert_eq!(a.lauf.ki.ki.fragen().len(), fragen, "dieselbe Runde wird nicht noch einmal bearbeitet");
                assert_eq!(vorschlaege(&a).len(), 1);
                let mut b = aufbau("lauf-nach-frage", &[("Nicht geschafft.\nERGEBNIS: ROT", 0.2)], "{}");
                nur_rep(&b, "1000");
                fs::write(b.wurzel.join("srv/auftrag/stand.json"), stand).expect("Stand");
                assert_eq!(b.lauf.nacharbeiten(), 0);
                let brief = json(&vorschlaege(&b)[0]);
                assert_eq!(
                    (feld(&brief, "art").as_str(), feld(&brief, "grund").as_str()),
                    ("\"frage\"", "\"Die KI ist nach deiner Ablehnung nicht weitergekommen.\""),
                    "Gegenprobe: rot fragt den Nutzer"
                );
                fs::remove_dir_all(&a.wurzel).expect("aufräumen");
                fs::remove_dir_all(&b.wurzel).expect("aufräumen");
            }

            #[test]
            fn spur_und_rote_wie_python_re() {
                let text = "  - foo.bar: rot\nbaz: rot\nx: rotten\n- 7y: rot extra\ntest a::b ... FAILED\ntest c d ... FAILED\nkaputt: rot";
                assert_eq!(Probe::rote(text), ["7y", "a::b", "baz", "foo.bar", "kaputt"]);
                assert_eq!(Probe::spur("a: rot\nb: rot"), Probe::spur("b: rot 12\n a: rot\nzeit 5"), "nur die roten Namen zählen");
                assert!(Probe::spur("a: rot") != Probe::spur("b: rot"));
                assert_eq!(Probe::spur("Fehler 12 bei 7"), Probe::spur("Fehler 99 bei 1"), "ohne rote Namen zählen die letzten 500 Zeichen ohne Ziffern");
                assert!(Probe::spur("Fehler 12") != Probe::spur("Anderer Fehler 12"));
                assert_eq!(Probe::spur("x").len(), 16);
            }

            #[test]
            fn eigenschaft_spur_ignoriert_ziffern_und_panikiert_nie() {
                let zeichen: Vec<char> = "ab :-.rot\n0123456789äß\t".chars().collect();
                let mut dice = crate::Dice::new(0x5EED_6002);
                for _ in 0..crate::Dice::rounds(5_000) {
                    let laenge = usize::try_from(dice.zahl() % 40).unwrap_or(0);
                    let text: String = (0..laenge).map(|_| zeichen[usize::try_from(dice.zahl() % zeichen.len() as u64).unwrap_or(0)]).collect();
                    let spur = Probe::spur(&text);
                    assert_eq!(spur.len(), 16, "{text:?}");
                    let ziffernlos: String = text.chars().filter(|zeichen| !zeichen.is_ascii_digit()).collect();
                    if Probe::rote(&text).is_empty() && Probe::rote(&ziffernlos).is_empty() {
                        assert_eq!(spur, Probe::spur(&ziffernlos), "{text:?}");
                    }
                    let mut rote = Probe::rote(&text);
                    let sortiert = rote.clone();
                    rote.sort();
                    rote.dedup();
                    assert_eq!(rote, sortiert, "{text:?}");
                }
            }

            #[test]
            fn befehle_im_register_mit_aufrufhilfe() {
                assert!(Werft.broken().is_empty());
                assert!(Werft::suchen("lauf").is_some() && Werft::suchen("nacharbeit").is_some());
                assert_eq!(Werft::ausfuehren(&["lauf".into(), "x".into()], &mut Vec::new()).expect("Befehl"), Err(LaufBefehl::LAUF.to_string()));
                assert_eq!(Werft::ausfuehren(&["nacharbeit".into(), "x".into()], &mut Vec::new()).expect("Befehl"), Err(LaufBefehl::NACHARBEIT.to_string()));
            }
        }
    }
}
