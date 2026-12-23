use std::{
    fs, io,
    net::IpAddr,
    path::{Path, PathBuf},
};

use axum::http::HeaderMap;

use crate::fundament::*;

pub(crate) struct TomlLeser {
    zeichen: Vec<char>,
    stelle: usize,
    tiefe: usize,
}

impl TomlLeser {
    pub(crate) const TIEFE: usize = 100;

    pub(crate) fn lesen(text: &str) -> Result<JsonWert, String> {
        let mut leser = Self { zeichen: text.chars().collect(), stelle: 0, tiefe: 0 };
        let mut wurzel = JsonWert::Tafel(Vec::new());
        let mut aktuell: Vec<String> = Vec::new();
        let mut kopfzeilen: Vec<Vec<String>> = Vec::new();
        let mut tabellenlisten: Vec<Vec<String>> = Vec::new();
        loop {
            leser.leerzeilen();
            match leser.zeichen() {
                None => return Ok(wurzel),
                Some('[') if leser.danach(1) == Some('[') => {
                    leser.stelle += 2;
                    let pfad = leser.schluessel()?;
                    leser.erwarten(']')?;
                    leser.erwarten(']')?;
                    Self::anhaengen(&mut wurzel, &pfad, tabellenlisten.contains(&pfad)).map_err(|grund| leser.fehler(&grund))?;
                    if !tabellenlisten.contains(&pfad) {
                        tabellenlisten.push(pfad.clone());
                    }
                    kopfzeilen.retain(|kopf| !kopf.starts_with(&pfad));
                    aktuell = pfad;
                }
                Some('[') => {
                    leser.stelle += 1;
                    let pfad = leser.schluessel()?;
                    leser.erwarten(']')?;
                    if kopfzeilen.contains(&pfad) {
                        return Err(leser.fehler("Tabelle doppelt"));
                    }
                    Self::tafel(&mut wurzel, &pfad)?;
                    kopfzeilen.push(pfad.clone());
                    aktuell = pfad;
                }
                Some(_) => {
                    let pfad = leser.schluessel()?;
                    leser.erwarten('=')?;
                    leser.leer();
                    let wert = leser.wert()?;
                    let mut voll = aktuell.clone();
                    voll.extend(pfad);
                    Self::setzen(&mut wurzel, &voll, wert).map_err(|grund| leser.fehler(&grund))?;
                }
            }
            leser.zeilenende()?;
        }
    }

    pub(crate) fn fehler(&self, was: &str) -> String {
        format!("{was} an Zeichen {}", self.stelle)
    }

    pub(crate) fn zeichen(&self) -> Option<char> {
        self.zeichen.get(self.stelle).copied()
    }

    pub(crate) fn danach(&self, weiter: usize) -> Option<char> {
        self.zeichen.get(self.stelle.saturating_add(weiter)).copied()
    }

    pub(crate) fn leer(&mut self) {
        while matches!(self.zeichen(), Some(' ' | '\t')) {
            self.stelle += 1;
        }
    }

    pub(crate) fn kommentar(&mut self) {
        if self.zeichen() == Some('#') {
            while self.zeichen().is_some_and(|zeichen| zeichen != '\n') {
                self.stelle += 1;
            }
        }
    }

    pub(crate) fn leerzeilen(&mut self) {
        loop {
            self.leer();
            self.kommentar();
            match self.zeichen() {
                Some('\n') => self.stelle += 1,
                Some('\r') if self.danach(1) == Some('\n') => self.stelle += 2,
                _ => return,
            }
        }
    }

    pub(crate) fn zeilenende(&mut self) -> Result<(), String> {
        self.leer();
        self.kommentar();
        match self.zeichen() {
            None | Some('\n') => Ok(()),
            Some('\r') if self.danach(1) == Some('\n') => Ok(()),
            Some(_) => Err(self.fehler("Zeilenende erwartet")),
        }
    }

    pub(crate) fn erwarten(&mut self, zeichen: char) -> Result<(), String> {
        self.leer();
        if self.zeichen() != Some(zeichen) {
            return Err(self.fehler(&format!("{zeichen} erwartet")));
        }
        self.stelle += 1;
        Ok(())
    }

    pub(crate) fn nackt(zeichen: char) -> bool {
        zeichen.is_ascii_alphanumeric() || zeichen == '_' || zeichen == '-'
    }

    pub(crate) fn schluessel(&mut self) -> Result<Vec<String>, String> {
        let mut teile = Vec::new();
        loop {
            self.leer();
            let teil = match self.zeichen() {
                Some('"') => self.einfacher_text()?,
                Some('\'') => self.woertlicher_text()?,
                Some(zeichen) if Self::nackt(zeichen) => {
                    let start = self.stelle;
                    while self.zeichen().is_some_and(Self::nackt) {
                        self.stelle += 1;
                    }
                    self.zeichen.get(start..self.stelle).unwrap_or_default().iter().collect()
                }
                _ => return Err(self.fehler("Schlüssel erwartet")),
            };
            teile.push(teil);
            self.leer();
            if self.zeichen() != Some('.') {
                return Ok(teile);
            }
            self.stelle += 1;
        }
    }

    pub(crate) fn wert(&mut self) -> Result<JsonWert, String> {
        match self.zeichen() {
            Some('"') if self.danach(1) == Some('"') && self.danach(2) == Some('"') => self.mehrzeilig('"').map(JsonWert::Text),
            Some('\'') if self.danach(1) == Some('\'') && self.danach(2) == Some('\'') => self.mehrzeilig('\'').map(JsonWert::Text),
            Some('"') => self.einfacher_text().map(JsonWert::Text),
            Some('\'') => self.woertlicher_text().map(JsonWert::Text),
            Some('[') => self.verschachtelt(Self::liste),
            Some('{') => self.verschachtelt(Self::inline),
            Some(_) => self.wort(),
            None => Err(self.fehler("Wert erwartet")),
        }
    }

    pub(crate) fn verschachtelt(&mut self, teil: fn(&mut Self) -> Result<JsonWert, String>) -> Result<JsonWert, String> {
        if self.tiefe >= Self::TIEFE {
            return Err(self.fehler("zu tief verschachtelt"));
        }
        self.tiefe += 1;
        self.stelle += 1;
        let wert = teil(self);
        self.tiefe -= 1;
        wert
    }

    pub(crate) fn liste(&mut self) -> Result<JsonWert, String> {
        let mut werte = Vec::new();
        loop {
            self.leerzeilen();
            if self.zeichen() == Some(']') {
                self.stelle += 1;
                return Ok(JsonWert::Liste(werte));
            }
            werte.push(self.wert()?);
            self.leerzeilen();
            match self.zeichen() {
                Some(',') => self.stelle += 1,
                Some(']') => {}
                _ => return Err(self.fehler(", oder ] erwartet")),
            }
        }
    }

    pub(crate) fn inline(&mut self) -> Result<JsonWert, String> {
        let mut tafel = JsonWert::Tafel(Vec::new());
        self.leer();
        if self.zeichen() == Some('}') {
            self.stelle += 1;
            return Ok(tafel);
        }
        loop {
            let pfad = self.schluessel()?;
            self.erwarten('=')?;
            self.leer();
            let wert = self.wert()?;
            Self::setzen(&mut tafel, &pfad, wert).map_err(|grund| self.fehler(&grund))?;
            self.leer();
            match self.zeichen() {
                Some(',') => self.stelle += 1,
                Some('}') => {
                    self.stelle += 1;
                    return Ok(tafel);
                }
                _ => return Err(self.fehler(", oder } erwartet")),
            }
        }
    }

    pub(crate) fn steuerzeichen(zeichen: char, mehrzeilig: bool) -> bool {
        zeichen.is_control() && zeichen != '\t' && !(mehrzeilig && zeichen == '\n') && !('\u{80}'..='\u{9f}').contains(&zeichen)
    }

    pub(crate) fn einfacher_text(&mut self) -> Result<String, String> {
        self.stelle += 1;
        let mut text = String::new();
        loop {
            match self.zeichen() {
                None => return Err(self.fehler("Text nicht beendet")),
                Some('"') => {
                    self.stelle += 1;
                    return Ok(text);
                }
                Some('\\') => text.push(self.maskiert()?),
                Some(zeichen) if Self::steuerzeichen(zeichen, false) => return Err(self.fehler("Steuerzeichen im Text")),
                Some(zeichen) => {
                    text.push(zeichen);
                    self.stelle += 1;
                }
            }
        }
    }

    pub(crate) fn woertlicher_text(&mut self) -> Result<String, String> {
        self.stelle += 1;
        let mut text = String::new();
        loop {
            match self.zeichen() {
                None => return Err(self.fehler("Text nicht beendet")),
                Some('\'') => {
                    self.stelle += 1;
                    return Ok(text);
                }
                Some(zeichen) if Self::steuerzeichen(zeichen, false) => return Err(self.fehler("Steuerzeichen im Text")),
                Some(zeichen) => {
                    text.push(zeichen);
                    self.stelle += 1;
                }
            }
        }
    }

    pub(crate) fn mehrzeilig(&mut self, ende: char) -> Result<String, String> {
        self.stelle += 3;
        if self.zeichen() == Some('\n') {
            self.stelle += 1;
        } else if self.zeichen() == Some('\r') && self.danach(1) == Some('\n') {
            self.stelle += 2;
        }
        let mut text = String::new();
        loop {
            match self.zeichen() {
                None => return Err(self.fehler("Text nicht beendet")),
                Some(zeichen) if zeichen == ende && self.danach(1) == Some(ende) && self.danach(2) == Some(ende) => {
                    self.stelle += 3;
                    for _ in 0..2 {
                        if self.zeichen() == Some(ende) {
                            text.push(ende);
                            self.stelle += 1;
                        }
                    }
                    return Ok(text);
                }
                Some('\\') if ende == '"' && self.zeilenfortsetzung() => {
                    self.stelle += 1;
                    while matches!(self.zeichen(), Some(' ' | '\t' | '\n' | '\r')) {
                        self.stelle += 1;
                    }
                }
                Some('\\') if ende == '"' => text.push(self.maskiert()?),
                Some('\r') if self.danach(1) == Some('\n') => {
                    text.push('\n');
                    self.stelle += 2;
                }
                Some(zeichen) if Self::steuerzeichen(zeichen, true) => return Err(self.fehler("Steuerzeichen im Text")),
                Some(zeichen) => {
                    text.push(zeichen);
                    self.stelle += 1;
                }
            }
        }
    }

    pub(crate) fn zeilenfortsetzung(&self) -> bool {
        let mut weiter = 1;
        while matches!(self.danach(weiter), Some(' ' | '\t')) {
            weiter += 1;
        }
        matches!(self.danach(weiter), Some('\n')) || (self.danach(weiter) == Some('\r') && self.danach(weiter + 1) == Some('\n'))
    }

    pub(crate) fn maskiert(&mut self) -> Result<char, String> {
        self.stelle += 1;
        let zeichen = self.zeichen().ok_or_else(|| self.fehler("Maskierung nicht beendet"))?;
        self.stelle += 1;
        let laenge = match zeichen {
            'b' => return Ok('\u{8}'),
            't' => return Ok('\t'),
            'n' => return Ok('\n'),
            'f' => return Ok('\u{c}'),
            'r' => return Ok('\r'),
            '"' => return Ok('"'),
            '\\' => return Ok('\\'),
            'u' => 4,
            'U' => 8,
            _ => return Err(self.fehler("unbekannte Maskierung")),
        };
        let ziffern: String = self.zeichen.get(self.stelle..self.stelle.saturating_add(laenge)).unwrap_or_default().iter().collect();
        if ziffern.chars().count() != laenge || !ziffern.chars().all(|ziffer| ziffer.is_ascii_hexdigit()) {
            return Err(self.fehler("Unicode-Maskierung ungültig"));
        }
        self.stelle += laenge;
        u32::from_str_radix(&ziffern, 16).ok().and_then(char::from_u32).ok_or_else(|| self.fehler("kein Unicode-Zeichen"))
    }

    pub(crate) fn wort(&mut self) -> Result<JsonWert, String> {
        let start = self.stelle;
        while self.zeichen().is_some_and(|zeichen| zeichen.is_ascii_alphanumeric() || "_+-.:".contains(zeichen)) {
            self.stelle += 1;
        }
        if self.stelle - start == 10 && self.zeichen() == Some(' ') && self.danach(1).is_some_and(|zeichen| zeichen.is_ascii_digit()) {
            self.stelle += 1;
            while self.zeichen().is_some_and(|zeichen| zeichen.is_ascii_alphanumeric() || "_+-.:".contains(zeichen)) {
                self.stelle += 1;
            }
        }
        let wort: String = self.zeichen.get(start..self.stelle).unwrap_or_default().iter().collect();
        Self::deuten(&wort).ok_or_else(|| {
            self.stelle = start;
            self.fehler("ungültiger Wert")
        })
    }

    pub(crate) fn deuten(wort: &str) -> Option<JsonWert> {
        match wort {
            "true" => return Some(JsonWert::Wahrheit(true)),
            "false" => return Some(JsonWert::Wahrheit(false)),
            "inf" | "+inf" => return Some(JsonWert::Komma(f64::INFINITY)),
            "-inf" => return Some(JsonWert::Komma(f64::NEG_INFINITY)),
            "nan" | "+nan" | "-nan" => return Some(JsonWert::Komma(f64::NAN)),
            _ => {}
        }
        if Self::zeitpunkt(wort) {
            return Some(JsonWert::Text(wort.to_string()));
        }
        for (praefix, basis) in [("0x", 16), ("0o", 8), ("0b", 2)] {
            if let Some(ziffern) = wort.strip_prefix(praefix) {
                let ziffern = Self::ohne_striche(ziffern, |zeichen| zeichen.is_digit(basis))?;
                return u64::from_str_radix(&ziffern, basis).ok().map(|zahl| JsonWert::Ganz(zahl.to_string()));
            }
        }
        let (vorzeichen, betrag) = match wort.strip_prefix('-') {
            Some(rest) => ("-", rest),
            None => ("", wort.strip_prefix('+').unwrap_or(wort)),
        };
        if betrag.chars().all(|zeichen| zeichen.is_ascii_digit() || zeichen == '_') {
            let ziffern = Self::ohne_striche(betrag, |zeichen| zeichen.is_ascii_digit())?;
            if ziffern.len() > 1 && ziffern.starts_with('0') {
                return None;
            }
            let zahl: i64 = format!("{vorzeichen}{ziffern}").parse().ok()?;
            return Some(JsonWert::Ganz(zahl.to_string()));
        }
        Self::kommazahl(betrag).map(|zahl| JsonWert::Komma(if vorzeichen == "-" { -zahl } else { zahl }))
    }

    pub(crate) fn kommazahl(betrag: &str) -> Option<f64> {
        let (vorne, hoch) = match betrag.split_once(['e', 'E']) {
            Some((vorne, hoch)) => (vorne, Some(hoch)),
            None => (betrag, None),
        };
        let (ganz, bruch) = match vorne.split_once('.') {
            Some((ganz, bruch)) => (ganz, Some(bruch)),
            None => (vorne, None),
        };
        if bruch.is_none() && hoch.is_none() {
            return None;
        }
        let ganz = Self::ohne_striche(ganz, |zeichen| zeichen.is_ascii_digit())?;
        if ganz.len() > 1 && ganz.starts_with('0') {
            return None;
        }
        let mut text = ganz;
        if let Some(bruch) = bruch {
            text.push('.');
            text.push_str(&Self::ohne_striche(bruch, |zeichen| zeichen.is_ascii_digit())?);
        }
        if let Some(hoch) = hoch {
            let (zeichen, ziffern) = match hoch.strip_prefix(['+', '-']) {
                Some(rest) => (hoch.get(..1).unwrap_or_default(), rest),
                None => ("", hoch),
            };
            text.push('e');
            text.push_str(zeichen);
            text.push_str(&Self::ohne_striche(ziffern, |zeichen| zeichen.is_ascii_digit())?);
        }
        text.parse().ok()
    }

    pub(crate) fn ohne_striche(text: &str, ziffer: impl Fn(char) -> bool) -> Option<String> {
        let gut = !text.is_empty() && !text.starts_with('_') && !text.ends_with('_') && !text.contains("__") && text.chars().all(|zeichen| zeichen == '_' || ziffer(zeichen));
        gut.then(|| text.replace('_', ""))
    }

    pub(crate) fn zeitpunkt(wort: &str) -> bool {
        let roh = wort.as_bytes();
        let datum = roh.len() >= 10 && roh.get(4) == Some(&b'-') && roh.get(7) == Some(&b'-');
        let zeit = roh.len() >= 8 && roh.get(2) == Some(&b':') && roh.get(5) == Some(&b':');
        (datum || zeit) && wort.chars().all(|zeichen| zeichen.is_ascii_digit() || "-:.+TtZz ".contains(zeichen))
    }

    pub(crate) fn tafel<'a>(wurzel: &'a mut JsonWert, pfad: &[String]) -> Result<&'a mut JsonWert, String> {
        let mut ort = wurzel;
        for teil in pfad {
            let JsonWert::Tafel(paare) = ort else { return Err(format!("{teil} liegt in keiner Tabelle")) };
            let stelle = match paare.iter().position(|(name, _)| name == teil) {
                Some(stelle) => stelle,
                None => {
                    paare.push((teil.clone(), JsonWert::Tafel(Vec::new())));
                    paare.len() - 1
                }
            };
            let (_, wert) = paare.get_mut(stelle).ok_or_else(|| format!("{teil} fehlt"))?;
            ort = match wert {
                JsonWert::Liste(liste) => liste.last_mut().ok_or_else(|| format!("{teil} ist eine leere Liste"))?,
                anders => anders,
            };
        }
        if matches!(ort, JsonWert::Tafel(_)) { Ok(ort) } else { Err("Schlüssel ist keine Tabelle".into()) }
    }

    pub(crate) fn anhaengen(wurzel: &mut JsonWert, pfad: &[String], tabellenliste: bool) -> Result<(), String> {
        let (letzter, eltern) = pfad.split_last().ok_or("leerer Schlüssel")?;
        let JsonWert::Tafel(paare) = Self::tafel(wurzel, eltern)? else { return Err("keine Tabelle".into()) };
        match paare.iter_mut().find(|(name, _)| name == letzter) {
            Some((_, JsonWert::Liste(liste))) if tabellenliste => liste.push(JsonWert::Tafel(Vec::new())),
            Some(_) => return Err(format!("{letzter} ist keine Liste von Tabellen")),
            None => paare.push((letzter.clone(), JsonWert::Liste(vec![JsonWert::Tafel(Vec::new())]))),
        }
        Ok(())
    }

    pub(crate) fn setzen(wurzel: &mut JsonWert, pfad: &[String], wert: JsonWert) -> Result<(), String> {
        let (letzter, eltern) = pfad.split_last().ok_or("leerer Schlüssel")?;
        let JsonWert::Tafel(paare) = Self::tafel(wurzel, eltern)? else { return Err("keine Tabelle".into()) };
        if paare.iter().any(|(name, _)| name == letzter) {
            return Err(format!("Schlüssel {letzter} doppelt"));
        }
        paare.push((letzter.clone(), wert));
        Ok(())
    }
}

pub(crate) struct Benutzerdatenbank {
    pub(crate) passwd: PathBuf,
    pub(crate) group: PathBuf,
}

impl Benutzerdatenbank {
    pub(crate) const PASSWD: &'static str = "etc/passwd";
    pub(crate) const GROUP: &'static str = "etc/group";

    pub(crate) fn unter(wurzel: &Path) -> Self {
        Self { passwd: wurzel.join(Self::PASSWD), group: wurzel.join(Self::GROUP) }
    }

    pub(crate) fn besitzer(&self, benutzer: &str) -> io::Result<(u32, u32)> {
        let fehlt = |was: &str| io::Error::new(io::ErrorKind::NotFound, format!("{was} fehlt in der Benutzerdatenbank: {benutzer}"));
        let kennung = Self::suchen(&fs::read(&self.passwd)?, benutzer).ok_or_else(|| fehlt("Benutzer"))?;
        let gruppe = Self::suchen(&fs::read(&self.group)?, benutzer).ok_or_else(|| fehlt("Gruppe"))?;
        Ok((kennung, gruppe))
    }

    pub(crate) fn suchen(roh: &[u8], name: &str) -> Option<u32> {
        if name.is_empty() {
            return None;
        }
        roh.split(|byte| *byte == b'\n').find_map(|zeile| {
            let mut felder = zeile.split(|byte| *byte == b':');
            if felder.next()? != name.as_bytes() {
                return None;
            }
            felder.next()?;
            let zahl = felder.next()?;
            if zahl.is_empty() || !zahl.iter().all(u8::is_ascii_digit) {
                return None;
            }
            std::str::from_utf8(zahl).ok()?.parse().ok()
        })
    }
}

pub(crate) struct Fassung;

impl Fassung {
    pub(crate) const VERSION: &'static str = "version = \"";

    pub(crate) fn datei(pfad: &Path) -> io::Result<String> {
        fs::read_to_string(pfad).map(|text| Self::zeilenenden(&text))
    }

    pub(crate) fn zeilenenden(text: &str) -> String {
        text.replace("\r\n", "\n").replace('\r', "\n")
    }

    pub(crate) fn zeilenanfaenge(text: &str) -> impl Iterator<Item = usize> + '_ {
        std::iter::once(0).chain(text.match_indices('\n').map(|(stelle, _)| stelle + 1))
    }

    pub(crate) fn lesen(text: &str) -> Option<String> {
        Self::zeilenanfaenge(text).find_map(|anfang| {
            let rest = text[anfang..].strip_prefix(Self::VERSION)?;
            rest.find('"').filter(|ende| *ende > 0).map(|ende| rest[..ende].to_string())
        })
    }

    pub(crate) fn ganzzahl(text: &str) -> Option<i128> {
        let text = text.trim();
        let (minus, ziffern) = match text.as_bytes().first() {
            Some(b'-') => (true, &text[1..]),
            Some(b'+') => (false, &text[1..]),
            _ => (false, text),
        };
        let gueltig = ziffern.starts_with(|zeichen: char| zeichen.is_ascii_digit())
            && ziffern.ends_with(|zeichen: char| zeichen.is_ascii_digit())
            && ziffern.bytes().all(|zeichen| zeichen.is_ascii_digit() || zeichen == b'_')
            && !ziffern.contains("__");
        if !gueltig {
            return None;
        }
        let betrag: i128 = ziffern.replace('_', "").parse().ok()?;
        Some(if minus { -betrag } else { betrag })
    }

    pub(crate) fn naechste(version: &str) -> Result<String, String> {
        let (vorn, letzte) = version.rsplit_once('.').map_or((None, version), |(vorn, letzte)| (Some(vorn), letzte));
        let zahl = Self::ganzzahl(letzte).ok_or_else(|| format!("invalid literal for int() with base 10: '{letzte}'"))?;
        let neu = zahl.checked_add(1).ok_or_else(|| format!("Version {version} ist zu groß"))?;
        Ok(vorn.map_or_else(|| neu.to_string(), |vorn| format!("{vorn}.{neu}")))
    }

    pub(crate) fn eigene(text: &str, alt: &str, neu: &str) -> String {
        let suche = format!("{}{alt}\"", Self::VERSION);
        match Self::zeilenanfaenge(text).find(|anfang| text[*anfang..].starts_with(&suche)) {
            Some(anfang) => format!("{}{}{neu}\"{}", &text[..anfang], Self::VERSION, &text[anfang + suche.len()..]),
            None => text.to_string(),
        }
    }

    pub(crate) fn abhaengigkeit(text: &str, paket: &str, alt: &str, neu: &str) -> String {
        let kopf = format!("{paket} = {{");
        let suche = format!("{}{alt}\"", Self::VERSION);
        let mut aus = String::with_capacity(text.len());
        let mut weiter = 0;
        for anfang in Self::zeilenanfaenge(text) {
            if anfang < weiter {
                continue;
            }
            let Some(rest) = text[anfang..].strip_prefix(&kopf) else { continue };
            let spanne = rest.find(['}', '\n']).unwrap_or(rest.len());
            let Some((stelle, _)) = rest.match_indices(&suche).take_while(|(stelle, _)| *stelle <= spanne).last() else { continue };
            let wert = anfang + kopf.len() + stelle + Self::VERSION.len();
            aus.push_str(&text[weiter..wert]);
            aus.push_str(neu);
            aus.push('"');
            weiter = wert + alt.len() + 1;
        }
        aus.push_str(&text[weiter..]);
        aus
    }

    pub(crate) fn manifest(text: &str, pakete: &[String], alt: &str, neu: &str) -> String {
        pakete.iter().fold(Self::eigene(text, alt, neu), |text, paket| Self::abhaengigkeit(&text, paket, alt, neu))
    }

    pub(crate) fn sperrdatei(text: &str, pakete: &[String], alt: &str, neu: &str) -> String {
        pakete.iter().fold(text.to_string(), |text, paket| text.replace(&format!("name = \"{paket}\"\nversion = \"{alt}\""), &format!("name = \"{paket}\"\nversion = \"{neu}\"")))
    }
}

pub(crate) struct Aenderung;

impl Aenderung {
    pub(crate) const VERBOTEN: &'static [&'static str] = &["diff --git a/.github/", "+++ b/.github/", "--- a/.github/"];

    pub(crate) fn verboten(patch: &str) -> bool {
        Fassung::zeilenanfaenge(patch).any(|anfang| Self::VERBOTEN.iter().any(|kopf| patch[anfang..].starts_with(kopf)))
    }
}

#[derive(Debug, PartialEq)]
pub(crate) enum Eintrag {
    Datei(PathBuf, Vec<u8>),
    Ordner(PathBuf),
}

pub(crate) struct Archiv;

impl Archiv {
    pub(crate) const BLOCK: usize = 512;
    pub(crate) const NAME: std::ops::Range<usize> = 0..100;
    pub(crate) const GROESSE: std::ops::Range<usize> = 124..136;
    pub(crate) const SUMME: std::ops::Range<usize> = 148..156;
    pub(crate) const ART: usize = 156;
    pub(crate) const MARKE: std::ops::Range<usize> = 257..262;
    pub(crate) const VORSILBE: std::ops::Range<usize> = 345..500;

    pub(crate) fn eintraege(roh: &[u8]) -> Result<Vec<Eintrag>, String> {
        let mut eintraege = Vec::new();
        let mut stelle = 0_usize;
        let mut langname: Option<String> = None;
        while stelle < roh.len() {
            let ende = stelle.checked_add(Self::BLOCK).filter(|ende| *ende <= roh.len()).ok_or("Das Archiv endet mitten in einem Kopf")?;
            let kopf = &roh[stelle..ende];
            if kopf.iter().all(|byte| *byte == 0) {
                break;
            }
            Self::pruefsumme(kopf)?;
            let groesse = Self::oktal(&kopf[Self::GROESSE]).ok_or("Die Größe im Kopf ist unlesbar")?;
            let schluss = ende.checked_add(groesse).filter(|schluss| *schluss <= roh.len()).ok_or("Ein Inhalt reicht über das Ende des Archivs")?;
            let inhalt = &roh[ende..schluss];
            stelle = schluss.saturating_add((Self::BLOCK - groesse % Self::BLOCK) % Self::BLOCK);
            let art = kopf[Self::ART];
            match art {
                b'g' => continue,
                b'x' => {
                    langname = Self::pax(inhalt)?.or(langname);
                    continue;
                }
                _ => {}
            }
            let name = match langname.take() {
                Some(name) => name,
                None => Self::name(kopf)?,
            };
            let pfad = Self::pfad(&name)?;
            match art {
                0 | b'0' | b'7' => eintraege.push(Eintrag::Datei(pfad, inhalt.to_vec())),
                b'5' => eintraege.push(Eintrag::Ordner(pfad)),
                anders => return Err(format!("{name}: Einträge der Art {} werden nicht ausgepackt", char::from(anders).escape_default())),
            }
        }
        Ok(eintraege)
    }

    pub(crate) fn text(feld: &[u8]) -> Result<&str, String> {
        let ende = feld.iter().position(|byte| *byte == 0).unwrap_or(feld.len());
        std::str::from_utf8(&feld[..ende]).map_err(|_| "Ein Name im Archiv ist kein UTF-8".to_string())
    }

    pub(crate) fn name(kopf: &[u8]) -> Result<String, String> {
        let name = Self::text(&kopf[Self::NAME])?;
        let vorsilbe = if &kopf[Self::MARKE] == b"ustar" { Self::text(&kopf[Self::VORSILBE])? } else { "" };
        Ok(if vorsilbe.is_empty() { name.to_string() } else { format!("{vorsilbe}/{name}") })
    }

    pub(crate) fn oktal(feld: &[u8]) -> Option<usize> {
        let text = std::str::from_utf8(feld).ok()?.trim_matches(|zeichen: char| zeichen == '\0' || zeichen == ' ');
        if text.is_empty() {
            return Some(0);
        }
        if !text.bytes().all(|byte| (b'0'..=b'7').contains(&byte)) {
            return None;
        }
        usize::from_str_radix(text, 8).ok()
    }

    pub(crate) fn pruefsumme(kopf: &[u8]) -> Result<(), String> {
        let erwartet = Self::oktal(&kopf[Self::SUMME]).ok_or("Die Prüfsumme im Kopf ist unlesbar")?;
        let summe: usize = kopf.iter().enumerate().map(|(stelle, byte)| if Self::SUMME.contains(&stelle) { usize::from(b' ') } else { usize::from(*byte) }).sum();
        if summe == erwartet { Ok(()) } else { Err("Die Prüfsumme eines Kopfs stimmt nicht".into()) }
    }

    pub(crate) fn pax(inhalt: &[u8]) -> Result<Option<String>, String> {
        let kaputt = || "Ein erweiterter Kopf ist kaputt".to_string();
        let mut pfad = None;
        let mut rest = inhalt;
        while !rest.is_empty() {
            let leer = rest.iter().position(|byte| *byte == b' ').ok_or_else(kaputt)?;
            let laenge: usize = std::str::from_utf8(&rest[..leer]).ok().and_then(|zahl| zahl.parse().ok()).filter(|laenge| *laenge > leer + 1 && *laenge <= rest.len()).ok_or_else(kaputt)?;
            let satz = rest[leer + 1..laenge].strip_suffix(b"\n").ok_or_else(kaputt)?;
            if let Some(wert) = satz.strip_prefix(b"path=") {
                pfad = Some(String::from_utf8(wert.to_vec()).map_err(|_| kaputt())?);
            }
            rest = &rest[laenge..];
        }
        Ok(pfad)
    }

    pub(crate) fn pfad(name: &str) -> Result<PathBuf, String> {
        let mut pfad = PathBuf::new();
        for teil in name.trim_start_matches('/').split('/') {
            match teil {
                "" | "." => {}
                ".." => return Err(format!("{name} zeigt aus dem Ziel heraus")),
                teil => pfad.push(teil),
            }
        }
        if pfad.as_os_str().is_empty() { Err(format!("{name} ist kein Pfad im Ziel")) } else { Ok(pfad) }
    }

    pub(crate) fn auspacken(roh: &[u8], ziel: &Path) -> Result<usize, String> {
        let eintraege = Self::eintraege(roh)?;
        let fehler = |pfad: &Path, grund: io::Error| format!("{} ließ sich nicht auspacken: {grund}", pfad.display());
        for eintrag in &eintraege {
            match eintrag {
                Eintrag::Ordner(pfad) => fs::create_dir_all(ziel.join(pfad)).map_err(|grund| fehler(pfad, grund))?,
                Eintrag::Datei(pfad, inhalt) => {
                    let datei = ziel.join(pfad);
                    if let Some(eltern) = datei.parent() {
                        fs::create_dir_all(eltern).map_err(|grund| fehler(pfad, grund))?;
                    }
                    if fs::symlink_metadata(&datei).is_ok_and(|art| !art.is_file()) {
                        return Err(format!("{} gibt es schon und ist keine Datei", pfad.display()));
                    }
                    fs::write(&datei, inhalt).map_err(|grund| fehler(pfad, grund))?;
                }
            }
        }
        Ok(eintraege.len())
    }
}

pub(crate) struct Weiterleitung;

impl Weiterleitung {
    pub(crate) const KOPF: &'static str = "x-forwarded-for";
    pub(crate) const GRENZE: usize = 2048;

    pub(crate) fn letzte(kopf: &HeaderMap) -> Option<IpAddr> {
        let mut laenge = 0_usize;
        let mut letzte = None;
        for wert in kopf.get_all(Self::KOPF) {
            laenge = laenge.saturating_add(wert.len());
            if laenge > Self::GRENZE {
                return None;
            }
            letzte = Some(wert.to_str().ok()?.rsplit(',').next().unwrap_or("").trim());
        }
        letzte?.parse().ok()
    }
}

parts!(Foundation = 1: TomlLeser, Benutzerdatenbank, Fassung, Aenderung, Eintrag, Archiv, Weiterleitung);

#[cfg(test)]
pub(crate) mod tests {
    use crate::fundament::tests::{BEISPIELE, TAGEBUCH, ordner};

    pub(crate) mod leser {
        use std::{collections::BTreeMap, ffi::OsStr, fs, io::Write as _, os::unix::ffi::OsStrExt};

        use super::{BEISPIELE, TAGEBUCH};
        use crate::{
            Antwort, Anweisungen, Benutzerdatenbank, Briefkasten, Crates, Dice, Einstellungen, GitHub, Https, JsonLeser, JsonSchreiber, JsonWert, KiKasse, Netz, Netzfehler, Part, Projektliste,
            Tagebuch, Warteschlange,
        };

        #[test]
        fn entbase64_und_paketname_bleiben_bei_beliebigen_eingaben_ruhig() {
            const ZEICHEN: &[u8] = b"AZaz09+/=\n \r-_\xc3\xa4";
            let mut dice = Dice::new(0x5EED_B640);
            for _ in 0..Dice::rounds(2_000) {
                let laenge = (dice.zahl() % 40) as usize;
                let roh: Vec<u8> = (0..laenge).map(|_| ZEICHEN[(dice.zahl() % ZEICHEN.len() as u64) as usize]).collect();
                let text = String::from_utf8_lossy(&roh).into_owned();
                if let Some(bytes) = crate::Secret::entbase64(&text) {
                    assert!(bytes.len() <= text.len(), "{text:?}");
                }
                let manifest = JsonWert::Tafel(vec![("package".into(), JsonWert::Tafel(vec![("name".into(), JsonWert::Text(text.clone()))]))]);
                assert_eq!(crate::Annahme::paketname(&manifest), (!text.is_empty()).then_some(text));
            }
            for kaputt in [
                JsonWert::Nichts,
                JsonWert::Liste(Vec::new()),
                JsonWert::Tafel(vec![("package".into(), JsonWert::Text("x".into()))]),
                JsonWert::Tafel(vec![("package".into(), JsonWert::Tafel(Vec::new()))]),
            ] {
                assert_eq!(crate::Annahme::paketname(&kaputt), None);
            }
        }

        mod kihilfe {
            use crate::{Chronist, Claude, Dice, KiHilfe, Kiergebnis, Kiorte, Prozesse, Vorlage};

            type Hilfe = KiHilfe<Claude, Prozesse>;

            const STUECKE: &[&str] = &[
                "{",
                "}",
                "{{",
                "}}",
                "\"",
                ":",
                ",",
                "[",
                "]",
                "\n",
                " ",
                "`",
                "-",
                "* ",
                "• ",
                "ü",
                "→ ",
                "/srv/pruef/",
                ".log",
                "TITEL:",
                "ERGEBNIS: GRÜN",
                "\"art\"",
                "\"umgebung\"",
                "\"schwer\"",
                "true",
                "null",
                "\"teile\"",
                "\"weggelassen\"",
                "<claude>",
                "</claude>",
                "<aenderungen>",
                "</aenderungen>",
                "Undefined Behavior",
                "diff --git a/",
                "x",
                "{bericht}",
                "{a}",
                "\t",
                "\r",
                "1.5",
            ];

            fn antwort(dice: &mut Dice) -> String {
                (0..dice.bis(60)).map(|_| STUECKE[dice.bis(STUECKE.len() as u64) as usize]).collect()
            }

            #[test]
            fn vorlage_haelt_auf_beliebigen_mustern() {
                let mut dice = Dice::new(0x4b69_0001);
                for _ in 0..Dice::rounds(400) {
                    let muster = antwort(&mut dice);
                    let wert = antwort(&mut dice);
                    let ohne = Vorlage::fuellen(&muster, &[]);
                    assert!(ohne.len() <= muster.len(), "ohne Werte wird nichts länger: {muster:?}");
                    let maskiert = muster.replace('{', "{{").replace('}', "}}");
                    assert_eq!(Vorlage::fuellen(&maskiert, &[("a", &wert)]), muster, "verdoppelte Klammern ergeben das Original");
                    assert_eq!(Vorlage::fuellen("{a}", &[("a", &wert)]), wert, "Werte werden nie erneut ausgewertet");
                    let zahl = dice.bis(200) as usize;
                    assert!(Vorlage::ende(&muster, zahl).chars().count() <= zahl && Vorlage::anfang(&muster, zahl).chars().count() <= zahl);
                }
            }

            #[test]
            fn antwort_leser_halten_auf_zufaelligen_und_verdorbenen_antworten() {
                let mut dice = Dice::new(0x4b69_0002);
                let hilfe = Hilfe::mit(Claude::neu(), "/x".into(), "/x".into(), || 0.0).mit_werkstatt(Prozesse, Kiorte::unter(std::path::Path::new("/srv/pruef")));
                for _ in 0..Dice::rounds(600) {
                    let text = antwort(&mut dice);
                    let protokolle = if dice.bis(2) == 0 { "Undefined Behavior" } else { "" };
                    let sichtung = Hilfe::sichtung(&text, protokolle, 0.5);
                    assert!(sichtung.kosten == 0.5 && (protokolle.is_empty() || sichtung.schwer));
                    if !text.contains('{') {
                        assert_eq!((sichtung.art.as_str(), sichtung.schwer, sichtung.grund.as_str()), ("code", !protokolle.is_empty(), "Sichtung unklar, wird als Codefehler behandelt."));
                    }
                    let (teile, weg) = Hilfe::plan(&text);
                    assert!(teile.len() <= 8 && teile.iter().all(|teil| !teil.is_empty() && teil.chars().count() <= 1500 && teil.trim() == teil));
                    assert!(weg.iter().all(|punkt| !punkt.is_empty() && punkt.chars().count() <= 300));
                    match Hilfe::regelvorschlag(&text, 0.125) {
                        Kiergebnis::Vorschlag { aenderungen, text: neu, kosten } => {
                            assert!(neu.ends_with('\n') && neu.trim().chars().count() >= 50 && aenderungen.len() <= 30 && aenderungen.iter().all(|punkt| !punkt.is_empty()));
                            assert!((kosten - 0.13).abs() < 1e-9 || (kosten - 0.12).abs() < 1e-9);
                        }
                        Kiergebnis::Gescheitert { grund, .. } => assert_eq!(grund, "Die KI hat keine neue Fassung geliefert."),
                        anders => panic!("unerwartet: {anders:?}"),
                    }
                    let titel = Hilfe::titel(&text, &text);
                    assert!(!titel.contains('\n'), "{titel:?}");
                    let pfade = hilfe.protokollpfade(&text);
                    assert!(
                        pfade.iter().all(|pfad| pfad.starts_with("/srv/pruef/") && pfad.ends_with(".log") && pfad.len() > "/srv/pruef/.log".len() && !pfad.contains(char::is_whitespace)),
                        "{pfade:?}"
                    );
                    assert!(pfade.iter().enumerate().all(|(stelle, pfad)| !pfade[..stelle].contains(pfad)), "jeder Pfad einmal wie dict.fromkeys");
                    let punkte = Chronist::punkte(&text);
                    assert!(punkte.len() <= 4 && punkte.iter().all(|punkt| punkt.chars().count() <= 220));
                    let auftrag = Chronist::auftrag("T", &text, &text);
                    assert!(auftrag.starts_with("Schreibe für den CHANGELOG") && !auftrag.contains("{dateien}"));
                }
            }

            #[test]
            fn antwort_leser_treffen_die_python_faelle() {
                let urteil = Hilfe::sichtung("Mein Urteil: {\"art\": \"umgebung\", \"schwer\": 1, \"grund\": \"Netz weg.\"} fertig", "", 0.01);
                assert_eq!((urteil.art.as_str(), urteil.schwer, urteil.grund.as_str()), ("umgebung", true, "Netz weg."));
                let liste = Hilfe::sichtung("[{\"art\": \"umgebung\"}]", "", 0.0);
                assert_eq!(liste.art, "umgebung", "re.search sucht von der ersten {{ bis zur letzten }}");
                assert_eq!(Hilfe::sichtung("{\"art\": null}", "", 0.0).art, "None", "Python setzt None ein, das ist nie umgebung");
                assert_eq!(Hilfe::sichtung("} {", "", 0.0).art, "code");
                assert_eq!(Hilfe::titel("a\nTITEL:\n  Zweite Zeile\nb", "t"), "Zweite Zeile", "\\s* geht wie Python über Zeilenenden");
                assert_eq!(Hilfe::titel("TITEL:  \n", "t"), "", "(.+) fängt Leerzeichen, strip macht es leer");
                assert_eq!(Hilfe::titel("TITEL:  \nx", "t"), "x", "\\s* zuerst gierig über das Zeilenende");
                assert_eq!(Hilfe::titel("xTITEL: nein\n", " erste\nzweite"), "erste");
                assert_eq!(Hilfe::titel("", ""), "");
                let hilfe = Hilfe::mit(Claude::neu(), "/x".into(), "/x".into(), || 0.0).mit_werkstatt(Prozesse, Kiorte::unter(std::path::Path::new("/srv/pruef")));
                assert_eq!(hilfe.protokollpfade("→ /srv/pruef/a.log, → /srv/pruef/b/c.log.log x → /srv/pruef/.log → /srv/pruef/a.log"), ["/srv/pruef/a.log", "/srv/pruef/b/c.log.log"]);
                assert_eq!(Chronist::punkte(" - eins \n-zwei\n- \u{a0}drei\n- 4\n- 5\n- 6"), ["eins", "drei", "4", "5"]);
                assert!(Chronist::auftrag("T", "diff --git a/src/x.rs b/src/x.rs\n diff --git a/nein\n", "B").contains("Geänderte Dateien:\nsrc/x.rs\n\n"));
                assert!(Chronist::auftrag("T", "", "B").contains("Geänderte Dateien:\nkeine\n\n"));
            }
        }

        fn kleinname(dice: &mut Dice) -> String {
            (0..1 + dice.bis(6)).map(|_| char::from(b'a' + dice.bis(4) as u8)).collect()
        }

        fn zufallstext(dice: &mut Dice, laenge: u64) -> String {
            const ZEICHEN: &[char] = &['a', 'Z', '0', '9', ':', ' ', '\t', '\n', '-', ',', '.', '@', '/', '`', '_', 'ü', '…', '{', '"', 'k', 'B'];
            (0..dice.bis(laenge)).map(|_| ZEICHEN[dice.bis(ZEICHEN.len() as u64) as usize]).collect()
        }

        type Leer = crate::fundament::tests::Netzattrappe;

        fn vorschauwert(dice: &mut Dice) -> String {
            match dice.bis(7) {
                0 => (9001 + dice.bis(24)).to_string(),
                1 => dice.bis(70_000).to_string(),
                2 => format!("{}.5", 9000 + dice.bis(25)),
                3 => format!("\"{}\"", 9001 + dice.bis(20)),
                4 => "null".into(),
                5 => "true".into(),
                _ => format!("[{}]", dice.bis(9)),
            }
        }

        fn vorschaustand(dice: &mut Dice) -> String {
            const ARTEN: &[&str] = &["\"rust\"", "\"python\"", "\"statisch\"", "\"\"", "5", "null", "{}"];
            let eintraege: Vec<String> = (0..dice.bis(24))
                .map(|stelle| {
                    let mut felder = Vec::new();
                    if dice.bis(5) > 0 {
                        felder.push(format!("\"port\": {}", vorschauwert(dice)));
                    }
                    if dice.bis(3) > 0 {
                        felder.push(format!("\"art\": {}", ARTEN[dice.bis(ARTEN.len() as u64) as usize]));
                    }
                    if dice.bis(2) > 0 {
                        felder.push(format!("\"programm\": {}", JsonSchreiber::ZEILE.text(&JsonWert::Text(zufallstext(dice, 12)))));
                    }
                    let eintrag = if dice.bis(9) == 0 { vorschauwert(dice) } else { format!("{{{}}}", felder.join(", ")) };
                    format!("\"{}{stelle}\": {eintrag}", kleinname(dice))
                })
                .collect();
            format!("{{{}}}", eintraege.join(", "))
        }

        #[test]
        fn vorschau_stand_leser_haelt_zufaellige_und_verdorbene_staende_aus() {
            type V = crate::Vorschau<crate::Prozesse, crate::fundament::tests::Netzattrappe>;
            let wurzel = crate::fundament::tests::ordner("leser-vorschau");
            let datei = wurzel.join("srv/vorschau/werft/stand.json");
            fs::create_dir_all(datei.parent().expect("Ordner")).expect("Ordner");
            let mut vorschau = V::mit(wurzel.clone(), &Einstellungen::standard(), "werft".into(), None, crate::Prozesse, crate::fundament::tests::Netzattrappe::mit(Vec::new()));
            vorschau.uhr = || 1_796_807_730.75;
            let mut dice = Dice::new(0x5EED_7005);
            for runde in 0..Dice::rounds(400) {
                let mut inhalt = vorschaustand(&mut dice).into_bytes();
                match dice.bis(4) {
                    0 => inhalt = (0..dice.bis(64)).map(|_| dice.bis(256) as u8).collect(),
                    1 if !inhalt.is_empty() => {
                        let stelle = dice.bis(inhalt.len() as u64) as usize;
                        inhalt[stelle] = dice.bis(256) as u8;
                    }
                    2 => inhalt.truncate(dice.bis(inhalt.len() as u64 + 1) as usize),
                    _ => {}
                }
                fs::write(&datei, &inhalt).expect("Stand");
                let vorher = vorschau.stand();
                let kennung =
                    if dice.bis(2) == 0 { vorher.get(dice.bis(vorher.len() as u64 + 1) as usize).map_or_else(|| kleinname(&mut dice), |(name, _)| name.clone()) } else { kleinname(&mut dice) };
                match vorschau.port(&kennung) {
                    Ok(port) => assert!((9001..=9020).contains(&port), "Runde {runde}: {port}"),
                    Err(fehler) => assert_eq!(fehler, "Alle 20 Vorschau-Ports sind belegt", "Runde {runde}"),
                }
                if let Ok(befehl) = vorschau.zeigen(&kennung) {
                    assert!(befehl.broken().is_empty(), "Runde {runde}");
                    assert!(befehl.ordner.as_deref().is_some_and(|ordner| ordner.ends_with(&kennung)), "Runde {runde}");
                }
                let zustand = zufallstext(&mut dice, 20);
                vorschau.merken(&kennung, vec![("zustand", JsonWert::Text(zustand.clone()))]).expect("merken");
                let geschrieben = fs::read(&datei).expect("lesen");
                let danach = vorschau.stand();
                assert_eq!(JsonSchreiber::DATEI.text(&JsonWert::Tafel(danach.clone())).into_bytes(), geschrieben, "Runde {runde}: Rundreise");
                assert_eq!(danach.len(), vorher.len() + usize::from(!vorher.iter().any(|(name, _)| *name == kennung)), "Runde {runde}: nichts geht verloren");
                let eintrag = vorschau.eintrag(&kennung).expect("Eintrag");
                assert!(matches!(eintrag.feld("zustand"), Some(JsonWert::Text(text)) if *text == zustand), "Runde {runde}");
                assert!(matches!(eintrag.feld("zeit"), Some(JsonWert::Komma(_))), "Runde {runde}");
                vorschau.vergessen(&kennung).expect("vergessen");
                assert!(vorschau.eintrag(&kennung).is_none() && vorschau.stand().len() + 1 == danach.len(), "Runde {runde}");
            }
            fs::remove_dir_all(&wurzel).expect("aufräumen");
        }

        fn zufallswert(dice: &mut Dice) -> String {
            match dice.bis(7) {
                0 => JsonSchreiber::ZEILE.text(&JsonWert::Text(zufallstext(dice, 16))),
                1 => dice.bis(1_000).to_string(),
                2 => "null".into(),
                3 => "true".into(),
                4 => format!("{}.25", dice.bis(99)),
                5 => format!("[{}]", dice.bis(9)),
                _ => format!("{{\"{}\": {}}}", kleinname(dice), dice.bis(9)),
            }
        }

        #[test]
        fn anweisungen_halten_zufaellige_und_verdorbene_dateien_aus() {
            let wurzel = crate::fundament::tests::ordner("leser-anweisungen");
            let datei = wurzel.join("anweisungen.json");
            let anweisungen = Anweisungen::oeffnen(&datei);
            let mut dice = Dice::new(0x5EED_A2E1);
            for runde in 0..Dice::rounds(300) {
                let eintraege: Vec<String> = (0..dice.bis(34))
                    .map(|stelle| {
                        if dice.bis(8) == 0 {
                            return zufallswert(&mut dice);
                        }
                        let text = if dice.bis(6) == 0 { zufallswert(&mut dice) } else { JsonSchreiber::ZEILE.text(&JsonWert::Text(zufallstext(&mut dice, 40))) };
                        format!("{{\"id\": \"{}{stelle}\", \"text\": {text}, \"zeit\": {}.5}}", kleinname(&mut dice), dice.bis(1_000_000))
                    })
                    .collect();
                let rein = format!("[{}]", eintraege.join(", ")).into_bytes();
                let inhalt = if dice.bis(3) == 0 { verderben(&mut dice, rein) } else { rein };
                fs::write(&datei, &inhalt).expect("Datei");
                let vorher = anweisungen.alle();
                let text = anweisungen.als_text();
                assert_eq!(text.is_empty(), text.lines().count() < 2, "Runde {runde}: Kopf nur mit Einträgen");
                let neu = zufallstext(&mut dice, 520);
                let gebrochen = anweisungen.pruefen(&neu);
                match anweisungen.hinzufuegen(&neu, 1_796_807_730.25 + runde as f64) {
                    Ok(eintrag) => {
                        assert!(gebrochen.is_empty(), "Runde {runde}");
                        let danach = anweisungen.alle();
                        assert_eq!(danach.len(), vorher.len() + 1, "Runde {runde}: nichts geht verloren");
                        assert_eq!(danach.last(), Some(&eintrag), "Runde {runde}");
                        assert_eq!(fs::read(&datei).expect("Datei"), JsonSchreiber::DATEI.text(&JsonWert::Liste(danach)).into_bytes(), "Runde {runde}: Rundreise");
                        let Some(JsonWert::Text(kennung)) = eintrag.feld("id") else { panic!("Runde {runde}: id") };
                        assert_eq!(kennung.len(), 10);
                        assert_eq!(anweisungen.entfernen(kennung).expect("entfernen"), Some(eintrag), "Runde {runde}");
                        assert_eq!(anweisungen.alle().len(), vorher.len(), "Runde {runde}");
                    }
                    Err(grund) => {
                        assert_eq!(grund, gebrochen.join("; "), "Runde {runde}");
                        assert_eq!(fs::read(&datei).expect("Datei"), inhalt, "Runde {runde}: abgewiesen ändert nichts");
                    }
                }
            }
            fs::remove_dir_all(&wurzel).expect("aufräumen");
        }

        #[test]
        fn warteschlange_haelt_zufaellige_und_verdorbene_dateien_aus() {
            let wurzel = crate::fundament::tests::ordner("leser-warteschlange");
            let datei = wurzel.join("warteschlange.json");
            let schlange = Warteschlange::oeffnen(&datei);
            let mut dice = Dice::new(0x5EED_5C11);
            for runde in 0..Dice::rounds(300) {
                let projekte: Vec<String> = (0..dice.bis(6))
                    .map(|stelle| {
                        let wert = if dice.bis(6) == 0 { zufallswert(&mut dice) } else { format!("[{}]", (0..dice.bis(24)).map(|_| zufallswert(&mut dice)).collect::<Vec<_>>().join(", ")) };
                        format!("\"{}{stelle}\": {wert}", kleinname(&mut dice))
                    })
                    .collect();
                let rein = if dice.bis(10) == 0 { zufallswert(&mut dice).into_bytes() } else { format!("{{{}}}", projekte.join(", ")).into_bytes() };
                let inhalt = if dice.bis(3) == 0 { verderben(&mut dice, rein) } else { rein };
                fs::write(&datei, &inhalt).expect("Datei");
                let vorher = schlange.lesen();
                let kennung = match vorher.get(dice.bis(vorher.len() as u64 + 1) as usize) {
                    Some((name, _)) if dice.bis(2) == 0 => name.clone(),
                    _ => kleinname(&mut dice),
                };
                let laenge = schlange.projekt(&kennung).len();
                let auftrag = JsonWert::Text(zufallstext(&mut dice, 30));
                let platz = schlange.anhaengen(&kennung, auftrag.clone()).expect("anhängen");
                let danach = schlange.lesen();
                assert_eq!(fs::read(&datei).expect("Datei"), JsonSchreiber::DATEI.text(&JsonWert::Tafel(danach.clone())).into_bytes(), "Runde {runde}: Rundreise");
                assert_eq!(danach.len(), vorher.len() + usize::from(!vorher.iter().any(|(name, _)| *name == kennung)), "Runde {runde}: kein Projekt geht verloren");
                for (name, wert) in &vorher {
                    if *name != kennung {
                        assert_eq!(danach.iter().find(|(anderer, _)| anderer == name).map(|(_, wert)| wert), Some(wert), "Runde {runde}: fremde Schlangen bleiben");
                    }
                }
                if laenge >= Warteschlange::GRENZE {
                    assert_eq!(platz, 0, "Runde {runde}");
                } else {
                    assert_eq!(platz, laenge + 1, "Runde {runde}");
                    assert_eq!(schlange.projekt(&kennung).last(), Some(&auftrag), "Runde {runde}");
                }
                let erster = schlange.projekt(&kennung).first().cloned();
                assert_eq!(schlange.nehmen(&kennung).expect("nehmen"), erster, "Runde {runde}");
            }
            fs::remove_dir_all(&wurzel).expect("aufräumen");
        }

        #[test]
        fn ki_strom_leser_haelt_zufaellige_ausgaben_aus() {
            let frage = crate::KiFrage::neu("bauen", "100", "Bau.", "/tmp").expect("Frage");
            let mut dice = Dice::new(0x5EED_C1A0);
            for runde in 0..Dice::rounds(400) {
                let zeilen: Vec<String> = (0..dice.bis(6))
                    .map(|_| match dice.bis(4) {
                        0 => zufallstext(&mut dice, 40),
                        1 => format!(
                            "{{\"type\": \"result\", \"subtype\": {}, \"is_error\": {}, \"result\": {}, \"total_cost_usd\": {}}}",
                            zufallswert(&mut dice),
                            zufallswert(&mut dice),
                            zufallswert(&mut dice),
                            zufallswert(&mut dice)
                        ),
                        2 => format!("{{\"type\": {}}}", zufallswert(&mut dice)),
                        _ => zufallswert(&mut dice),
                    })
                    .collect();
                let roh = verderben(&mut dice, zeilen.join("\n").into_bytes());
                let code = dice.bis(3) as i32;
                let antwort = crate::KiAntwort::strom(&String::from_utf8_lossy(&roh), code, &frage);
                assert!(!antwort.text.is_empty(), "Runde {runde}: nie eine leere Antwort");
                assert!(antwort.kosten.is_finite(), "Runde {runde}");
                if code != 0 {
                    assert!(antwort.gescheitert, "Runde {runde}");
                }
            }
        }

        #[test]
        fn ki_strom_schreibt_rohprotokoll_und_verlauf_fuer_zufaellige_zeilen() {
            let wurzel = crate::fundament::tests::ordner("leser-ki-strom");
            let frage = crate::KiFrage::neu("bauen", "100", "Bau.", "/tmp").expect("Frage");
            let mut dice = Dice::new(0x5EED_57A0);
            for runde in 0..Dice::rounds(150) {
                let verlauf = wurzel.join(format!("{runde}")).join("verlauf.jsonl");
                fs::create_dir_all(verlauf.parent().expect("Ordner")).expect("Ordner");
                let mut strom = crate::Strom::neu("opus", Some(&verlauf));
                let zeilen: Vec<String> = (0..dice.bis(8))
                    .map(|_| match dice.bis(5) {
                        0 => zufallstext(&mut dice, 60),
                        1 => format!("{{\"type\": \"assistant\", \"message\": {{\"content\": [{{\"type\": \"text\", \"text\": {}}}]}}}}", zufallswert(&mut dice)),
                        2 => format!(
                            "{{\"type\": \"assistant\", \"message\": {{\"content\": [{{\"type\": \"tool_use\", \"name\": {}, \"input\": {{\"file_path\": {}, \"todos\": {}}}}}]}}}}",
                            zufallswert(&mut dice),
                            zufallswert(&mut dice),
                            zufallswert(&mut dice)
                        ),
                        3 => format!("{{\"type\": \"assistant\", \"message\": {}}}", zufallswert(&mut dice)),
                        _ => format!("{{\"type\": \"result\", \"result\": {}, \"total_cost_usd\": {}, \"is_error\": {}}}", zufallswert(&mut dice), zufallswert(&mut dice), zufallswert(&mut dice)),
                    })
                    .collect::<Vec<String>>()
                    .into_iter()
                    .map(|zeile| String::from_utf8_lossy(&verderben(&mut dice, zeile.into_bytes())).replace(['\n', '\r'], " "))
                    .collect();
                for zeile in &zeilen {
                    strom.zeile(&format!("{zeile}\n"));
                }
                let roh = fs::read_to_string(verlauf.with_file_name("strom.jsonl")).expect("strom.jsonl");
                assert_eq!(roh.lines().count(), zeilen.len(), "Runde {runde}: eine Zeile je Ereignis wie Python");
                for (eintrag, zeile) in roh.lines().zip(&zeilen) {
                    let eintrag = JsonLeser::lesen(eintrag.as_bytes()).expect("gültiges JSON");
                    assert!(matches!(eintrag.feld("zeit"), Some(JsonWert::Komma(_))), "Runde {runde}");
                    assert_eq!(eintrag.feld("modell"), Some(&JsonWert::Text("opus".into())), "Runde {runde}");
                    match JsonLeser::lesen(zeile.as_bytes()) {
                        Ok(ereignis) => assert_eq!(eintrag.feld("ereignis"), Some(&ereignis), "Runde {runde}"),
                        Err(_) => assert_eq!(eintrag.feld("ereignis").and_then(|roh| roh.feld("roh")), Some(&JsonWert::Text(zeile.clone())), "Runde {runde}"),
                    }
                }
                for eintrag in fs::read_to_string(&verlauf).unwrap_or_default().lines() {
                    let eintrag = JsonLeser::lesen(eintrag.as_bytes()).expect("Verlauf ist JSON");
                    let Some(JsonWert::Text(text)) = eintrag.feld("text") else { panic!("Runde {runde}: Text im Verlauf") };
                    assert!(text.chars().count() <= 700, "Runde {runde}: höchstens 700 Zeichen");
                    assert!(matches!(eintrag.feld("art"), Some(JsonWert::Text(art)) if art == "denkt" || art == "tut"), "Runde {runde}");
                }
                let antwort = strom.antwort(Some(dice.bis(2) as i32), &frage);
                assert!(!antwort.text.is_empty() && antwort.kosten.is_finite(), "Runde {runde}");
                assert!(antwort.limit.is_none() || antwort.gescheitert, "Runde {runde}: Sperre nur bei Fehler");
                assert!(strom.antwort(None, &frage).gescheitert, "Runde {runde}: Zeitgrenze ist immer gescheitert");
            }
            fs::remove_dir_all(&wurzel).expect("aufräumen");
        }

        #[test]
        fn ki_limit_muster_wie_python_auf_zufaelligen_texten() {
            for (text, erwartet) in [
                ("Your credit balance is too low", true),
                ("USAGE LIMIT reached", true),
                ("spend limit", true),
                ("Spending Limit", true),
                ("You will regain access at 5pm", true),
                ("insufficientcredit", true),
                ("insufficient API credit", true),
                (&format!("insufficient{}credit", "x".repeat(20)), true),
                (&format!("insufficient{}credit", "x".repeat(21)), false),
                ("insufficient\ncredit", false),
                ("usage  limit", false),
                ("alles grün", false),
            ] {
                assert_eq!(crate::Strom::limit(text), erwartet, "{text:?}");
            }
            let mut dice = Dice::new(0x5EED_1131);
            for _ in 0..Dice::rounds(2_000) {
                let text = zufallstext(&mut dice, 80);
                let mit = format!("{text}usage limit{text}");
                assert!(crate::Strom::limit(&mit), "{mit:?}");
                let _ = crate::Strom::limit(&text);
            }
        }

        #[test]
        fn console_antwort_leser_haelt_zufaellige_antworten_aus() {
            let mut dice = Dice::new(0x5EED_0C01);
            for _ in 0..Dice::rounds(2_000) {
                let code = [200_u16, 204, 299, 400, 403, 404, 429, 500][dice.bis(8) as usize];
                let inhalt: Vec<u8> = match dice.bis(3) {
                    0 => (0..dice.bis(400)).map(|_| dice.zahl() as u8).collect(),
                    1 => zufallstext(&mut dice, 300).into_bytes(),
                    _ => format!(r#"{{"data": [], "has_more": {}}}"#, dice.bis(2) == 0).into_bytes(),
                };
                let ergebnis = crate::Console::<Leer>::antwort(&Antwort { code, inhalt: inhalt.clone() });
                if code >= 300 {
                    let fehler = ergebnis.expect_err("Fehlercode");
                    let kopf = format!("Console antwortet mit Code {code}: ");
                    assert!(fehler.starts_with(&kopf));
                    assert_eq!(fehler[kopf.len()..], *String::from_utf8_lossy(&inhalt[..inhalt.len().min(200)]));
                } else if let Ok(wert) = ergebnis {
                    assert!(matches!(wert, JsonWert::Tafel(_)), "nur Tafeln kommen durch");
                }
            }
        }

        #[test]
        fn console_seite_summiert_zufaellige_zeilen_wie_python() {
            let mut dice = Dice::new(0x5EED_0C02);
            let gruppen = ["k1", "k2", "", "ws-ü"];
            for _ in 0..Dice::rounds(500) {
                let mut zeilen = Vec::new();
                let mut erwartet: Vec<(String, f64, i64)> = Vec::new();
                for _ in 0..dice.bis(12) {
                    let gruppe = dice.bis(5);
                    let schluessel = gruppen.get(gruppe as usize).copied();
                    let cent = dice.bis(1_000_000) as f64 / 7.0;
                    let anfragen = dice.bis(1_000) as i64;
                    let betrag = match dice.bis(3) {
                        0 => JsonSchreiber::ZEILE.text(&JsonWert::Komma(cent)),
                        1 => format!("\"{}\"", JsonSchreiber::ZEILE.text(&JsonWert::Komma(cent))),
                        _ => format!("{}", cent.floor()),
                    };
                    let cent = if betrag.contains('.') || betrag.starts_with('"') { cent } else { cent.floor() };
                    let anzahl = if dice.bis(2) == 0 { anfragen.to_string() } else { format!("\"{anfragen}\"") };
                    let gruppe_text = schluessel.map_or_else(|| "null".to_string(), |text| format!("\"{text}\""));
                    zeilen.push(format!(r#"{{"group": {{"api_key_id": {gruppe_text}}}, "cost": {{"amount": {betrag}, "requests": {anzahl}}}}}"#));
                    let kennung = schluessel.filter(|text| !text.is_empty()).unwrap_or("ohne").to_string();
                    match erwartet.iter_mut().find(|(name, _, _)| *name == kennung) {
                        Some(posten) => {
                            posten.1 += cent / 100.0;
                            posten.2 += anfragen;
                        }
                        None => erwartet.push((kennung, cent / 100.0, anfragen)),
                    }
                }
                let seite = JsonLeser::lesen(format!(r#"{{"data": [{}]}}"#, zeilen.join(", ")).as_bytes()).expect("Seite");
                let mut summen = Vec::new();
                crate::Console::<Leer>::seite(&seite, Some("api_key_id"), &mut summen).expect("Seite");
                let gelesen: Vec<(String, f64, i64)> = summen.iter().map(|(kennung, kosten, anfragen)| (crate::Console::<Leer>::text(kennung), *kosten, *anfragen)).collect();
                assert_eq!(gelesen, erwartet);
                let mut verdorben = JsonSchreiber::ZEILE.text(&seite).into_bytes();
                for _ in 0..1 + dice.bis(4) {
                    if !verdorben.is_empty() {
                        let stelle = dice.bis(verdorben.len() as u64) as usize;
                        verdorben[stelle] = b"{}[],:\"0aZ"[dice.bis(10) as usize];
                    }
                }
                if let Ok(wert) = JsonLeser::lesen(&verdorben) {
                    let _ = crate::Console::<Leer>::seite(&wert, Some("api_key_id"), &mut Vec::new());
                    let _ = crate::Console::<Leer>::seite(&wert, None, &mut Vec::new());
                }
            }
        }

        #[test]
        fn proc_leser_halten_zufaellige_und_echte_eingaben_aus() {
            type Rechner = crate::Tower<crate::Prozesse>;
            let mut dice = Dice::new(0x5EED_0C03);
            for _ in 0..Dice::rounds(2_000) {
                let text = zufallstext(&mut dice, 120);
                let _ = Rechner::speicher(&text);
                let _ = Rechner::kerne(&text);
                let _ = Rechner::platten(&text);
                let _ = Rechner::zeitpunkt(&text);
                let _ = crate::Startpaket::effektiv(&text);
                let _ = crate::Startpaket::herkunft(&text);
                for (was, _) in Rechner::taetigkeiten(&text) {
                    assert!(!was.is_empty());
                }
                let werte: Vec<(String, u64)> = (0..1 + dice.bis(6)).map(|_| (kleinname(&mut dice), dice.bis(1 << 40))).collect();
                let meminfo: String = werte.iter().map(|(name, wert)| format!("{name}:{}{wert} kB\n", " ".repeat(1 + dice.bis(8) as usize))).collect();
                let gelesen = Rechner::speicher(&meminfo).expect("meminfo");
                assert_eq!(gelesen, werte.iter().map(|(name, wert)| (name.clone(), wert * 1024)).collect::<Vec<_>>());
                let mut kerne = 0;
                let mut teile = Vec::new();
                let mut anfang = 0;
                for _ in 0..1 + dice.bis(4) {
                    let breite = dice.bis(64);
                    teile.push(if breite == 0 { anfang.to_string() } else { format!("{anfang}-{}", anfang + breite) });
                    kerne += breite + 1;
                    anfang += breite + 2;
                }
                assert_eq!(Rechner::kerne(&format!("{}\n", teile.join(","))), Some(kerne));
                let platten = [(dice.zahl(), dice.zahl()), (dice.zahl(), dice.zahl())];
                let df = format!("1B-blocks Avail\n{} {}\n  {}   {}\n", platten[0].1, platten[0].0, platten[1].1, platten[1].0);
                assert_eq!(Rechner::platten(&df), Ok(platten));
                let sekunden = dice.bis(1 << 40);
                let bruch = dice.bis(1_000_000);
                assert_eq!(Rechner::zeitpunkt(&format!("@{sekunden}.{bruch:06}\n")), format!("{sekunden}.{bruch:06}").parse().ok());
                let uid = dice.zahl() as u32;
                assert_eq!(crate::Startpaket::effektiv(&format!("Name:\tx\nUid:\t{}\t{uid}\t0\t0\n", dice.zahl() as u32)), Some(uid));
                let dauer = dice.bis(1 << 30);
                let kopie = kleinname(&mut dice);
                let ps = format!("{dauer} {} claude -p --model sonnet /srv/pruef/ki/{kopie}/x\n", zufallstext(&mut dice, 20).replace(['\n', '\t'], " "));
                assert_eq!(Rechner::taetigkeiten(&ps), vec![(format!("KI Sonnet arbeitet in der Kopie {kopie}"), dauer)], "{ps}");
            }
        }

        #[test]
        fn benutzerdatenbank_findet_den_ersten_gueltigen_eintrag_in_zufaelligen_dateien() {
            let mut dice = Dice::new(0x5EED_0601);
            let fremd: &[u8] = b"ABCXYZ0123456789:#+-_. \t\r\x00\xff\xc3";
            let (mut gefunden, mut leer) = (0_u64, 0_u64);
            for runde in 0..Dice::rounds(2_000) {
                let mut roh = Vec::new();
                let mut erwartet: BTreeMap<String, u32> = BTreeMap::new();
                for _ in 0..dice.bis(10) {
                    match dice.bis(4) {
                        0 => {
                            let name = kleinname(&mut dice);
                            let zahl = dice.zahl() as u32;
                            let feld = if dice.bis(2) == 0 { "x" } else { "" };
                            roh.extend_from_slice(format!("{name}:{feld}:{zahl}:{}::/srv/{name}:/bin/sh", dice.zahl() as u32).as_bytes());
                            erwartet.entry(name).or_insert(zahl);
                        }
                        1 => roh.extend((0..dice.bis(30)).map(|_| fremd[dice.bis(fremd.len() as u64) as usize])),
                        2 => {
                            let falsch = ["", "-1", "+5", "4294967296", "1x", " 7", "٣"][dice.bis(7) as usize];
                            roh.extend_from_slice(format!("{}:x:{falsch}:0", kleinname(&mut dice)).as_bytes());
                        }
                        _ => roh.extend_from_slice(format!("{}:x", kleinname(&mut dice)).as_bytes()),
                    }
                    roh.push(b'\n');
                }
                for (name, zahl) in &erwartet {
                    assert_eq!(Benutzerdatenbank::suchen(&roh, name), Some(*zahl), "Runde {runde}: {name}");
                    gefunden += 1;
                }
                let gesucht = kleinname(&mut dice);
                let ergebnis = Benutzerdatenbank::suchen(&roh, &gesucht);
                assert_eq!(ergebnis, erwartet.get(&gesucht).copied(), "Runde {runde}: {gesucht}");
                leer += u64::from(ergebnis.is_none());
                assert_eq!(Benutzerdatenbank::suchen(&roh, ""), None);
                let mut kaputt = roh.clone();
                if !kaputt.is_empty() {
                    let stelle = dice.bis(kaputt.len() as u64) as usize;
                    kaputt[stelle] = fremd[dice.bis(fremd.len() as u64) as usize];
                }
                let _ = Benutzerdatenbank::suchen(&kaputt, &gesucht);
            }
            assert!(gefunden > 0 && leer > 0, "{gefunden} gefunden, {leer} leer");
        }

        #[test]
        fn benutzerdatenbank_liest_echte_formen() {
            let passwd = b"# Kommentar\nroot:x:0:0:root:/root:/bin/bash\nfreigabe:x:999:998::/srv/freigabe:/usr/sbin/nologin\nfreigabe:x:5:5::/:/bin/sh\nohne\n";
            assert_eq!(Benutzerdatenbank::suchen(passwd, "root"), Some(0));
            assert_eq!(Benutzerdatenbank::suchen(passwd, "freigabe"), Some(999));
            assert_eq!(Benutzerdatenbank::suchen(passwd, "frei"), None);
            assert_eq!(Benutzerdatenbank::suchen(passwd, "ohne"), None);
            assert_eq!(Benutzerdatenbank::suchen(b"seite:x:1003:\r\n", "seite"), Some(1003));
            assert_eq!(Benutzerdatenbank::suchen(b"", "root"), None);
        }

        const FORMEN: [JsonSchreiber; 3] = [JsonSchreiber::DATEI, JsonSchreiber::ZEILE, JsonSchreiber::KASSE];
        const BAUSTEINE: &[&[u8]] = &[
            b"{",
            b"}",
            b"[",
            b"]",
            b"\"",
            b":",
            b",",
            b"\\",
            b"\\u",
            b"\\ud83d",
            b"\\udea2",
            b"-",
            b"+",
            b".",
            b"e",
            b"E",
            b"0",
            b"7",
            b" ",
            b"\n",
            b"\t",
            b"null",
            b"true",
            b"false",
            b"NaN",
            b"Infinity",
            b"\xff",
            b"\xc3",
            b"\xc3\xa4",
            b"\xf0\x9f\x9a\xa2",
            b"\x00",
            b"\x1f",
            b"\x7f",
        ];

        fn text(dice: &mut Dice) -> String {
            let vorrat = ['a', 'Z', ' ', '~', '"', '\\', '/', '\n', '\t', '\0', '\u{1f}', '\u{7f}', 'ä', 'ß', '\u{2028}', '\u{feff}', '🚢'];
            (0..dice.bis(12)).map(|_| if dice.bis(4) == 0 { char::from_u32(dice.bis(0x11_0000) as u32).unwrap_or('?') } else { vorrat[dice.bis(vorrat.len() as u64) as usize] }).collect()
        }

        fn wert(dice: &mut Dice, tiefe: u32) -> JsonWert {
            match dice.bis(if tiefe >= 4 { 5 } else { 7 }) {
                0 => JsonWert::Nichts,
                1 => JsonWert::Wahrheit(dice.bis(2) == 0),
                2 if dice.bis(4) == 0 => JsonWert::Ganz(format!("{}{}", 1 + dice.bis(9), (0..dice.bis(40)).map(|_| char::from(b'0' + dice.bis(10) as u8)).collect::<String>())),
                2 => JsonWert::Ganz((dice.zahl() as i64).to_string()),
                3 => JsonWert::Komma(f64::from_bits(dice.zahl())),
                4 => JsonWert::Text(text(dice)),
                5 => JsonWert::Liste((0..dice.bis(5)).map(|_| wert(dice, tiefe + 1)).collect()),
                _ => {
                    let mut paare: Vec<(String, JsonWert)> = Vec::new();
                    for _ in 0..dice.bis(5) {
                        let name = text(dice);
                        if paare.iter().all(|(vorhanden, _)| *vorhanden != name) {
                            paare.push((name, wert(dice, tiefe + 1)));
                        }
                    }
                    JsonWert::Tafel(paare)
                }
            }
        }

        fn verderben(dice: &mut Dice, mut roh: Vec<u8>) -> Vec<u8> {
            for _ in 0..=dice.bis(4) {
                let stelle = dice.bis(roh.len() as u64 + 1) as usize;
                match dice.bis(5) {
                    0 if stelle < roh.len() => roh[stelle] = dice.zahl() as u8,
                    1 => roh.truncate(stelle),
                    2 => {
                        let ende = (stelle + 1 + dice.bis(8) as usize).min(roh.len());
                        roh.drain(stelle.min(ende)..ende);
                    }
                    3 => {
                        let ende = (stelle + dice.bis(16) as usize).min(roh.len());
                        let stueck = roh[stelle.min(ende)..ende].to_vec();
                        roh.splice(stelle..stelle, stueck);
                    }
                    _ => {
                        let baustein = BAUSTEINE[dice.bis(BAUSTEINE.len() as u64) as usize];
                        roh.splice(stelle..stelle, baustein.iter().copied());
                    }
                }
            }
            roh
        }

        fn stabil(wert: &JsonWert) {
            for form in FORMEN {
                let text = form.text(wert);
                let wieder = JsonLeser::lesen(text.as_bytes()).unwrap_or_else(|fehler| panic!("eigene Ausgabe unlesbar: {fehler}: {text:?}"));
                assert_eq!(form.text(&wieder), text);
            }
        }

        #[test]
        fn zufaellige_werte_ueberstehen_die_rundreise() {
            let mut dice = Dice::new(0x5EED_0101);
            for _ in 0..Dice::rounds(3_000) {
                stabil(&wert(&mut dice, 0));
            }
        }

        #[test]
        fn zufaellige_kommazahlen_lesen_sich_bitgleich_zurueck() {
            let mut dice = Dice::new(0x5EED_0102);
            for _ in 0..Dice::rounds(50_000) {
                let zahl = f64::from_bits(dice.zahl());
                let text = JsonSchreiber::ZEILE.text(&JsonWert::Komma(zahl));
                match JsonLeser::lesen(text.as_bytes()) {
                    Ok(JsonWert::Komma(gelesen)) => assert!(gelesen.to_bits() == zahl.to_bits() || (zahl.is_nan() && gelesen.is_nan()), "{text}"),
                    anders => panic!("{text}: {anders:?}"),
                }
            }
        }

        #[test]
        fn kaputte_eingaben_bringen_leser_und_schreiber_nie_in_panik() {
            let mut dice = Dice::new(0x5EED_0103);
            let mut gelesen = 0_u64;
            let runden = Dice::rounds(4_000);
            for _ in 0..runden {
                let vorlage = match dice.bis(4) {
                    0 => TAGEBUCH.to_vec(),
                    1 => FORMEN[dice.bis(3) as usize].text(&wert(&mut dice, 0)).into_bytes(),
                    2 => (0..dice.bis(40)).flat_map(|_| BAUSTEINE[dice.bis(BAUSTEINE.len() as u64) as usize].iter().copied()).collect(),
                    _ => BEISPIELE[dice.bis(BEISPIELE.len() as u64) as usize].1.to_vec(),
                };
                let kaputt = verderben(&mut dice, vorlage);
                match JsonLeser::lesen(&kaputt) {
                    Ok(wert) => {
                        gelesen += 1;
                        stabil(&wert);
                    }
                    Err(fehler) => assert!(fehler.contains(" an Byte ") || fehler.starts_with("kein UTF-8"), "{fehler}"),
                }
            }
            assert!(gelesen > 0 && gelesen < runden, "{gelesen} von {runden}");
        }

        fn v4_text(zahl: u32) -> String {
            zahl.to_be_bytes().map(|oktett| oktett.to_string()).join(".")
        }

        fn v6_text(dice: &mut Dice) -> (u128, String) {
            let mut gruppen = [0_u16; 8].map(|_| if dice.bis(3) == 0 { 0 } else { dice.zahl() as u16 });
            let luecke = (dice.bis(2) == 0).then(|| {
                let anfang = dice.bis(8) as usize;
                (anfang, anfang + 1 + dice.bis(8 - anfang as u64) as usize)
            });
            if let Some((anfang, ende)) = luecke {
                gruppen[anfang..ende].fill(0);
            }
            let zahl = gruppen.iter().fold(0_u128, |zahl, &gruppe| (zahl << 16) | u128::from(gruppe));
            let mut texte: Vec<String> = gruppen.iter().map(|gruppe| if dice.bis(2) == 0 { format!("{gruppe:x}") } else { format!("{gruppe:04X}") }).collect();
            let mut text = match luecke {
                Some((anfang, ende)) => format!("{}::{}", texte[..anfang].join(":"), texte[ende..].join(":")),
                None if dice.bis(4) == 0 => {
                    texte.truncate(6);
                    format!("{}:{}", texte.join(":"), v4_text(zahl as u32))
                }
                None => texte.join(":"),
            };
            if dice.bis(5) == 0 {
                text.push_str("%eth0");
            }
            (zahl, text)
        }

        fn adresse(dice: &mut Dice) -> (Netz, String) {
            if dice.bis(2) == 0 {
                let zahl = dice.zahl() as u32;
                (Netz { breite: 32, zahl: u128::from(zahl), laenge: 32 }, v4_text(zahl))
            } else {
                let (zahl, text) = v6_text(dice);
                (Netz { breite: 128, zahl, laenge: 128 }, text)
            }
        }

        fn netz(dice: &mut Dice) -> (Netz, String) {
            let (adresse, text) = adresse(dice);
            let laenge = dice.bis(u64::from(adresse.breite) + 1) as u8;
            let maske = u128::MAX.checked_shl(u32::from(adresse.breite - laenge)).unwrap_or(0) & (u128::MAX >> (128 - u32::from(adresse.breite)));
            let anhang = if adresse.breite == 32 && dice.bis(3) == 0 { v4_text(maske as u32) } else { laenge.to_string() };
            let text = if dice.bis(8) == 0 && laenge == adresse.breite { text } else { format!("{text}/{anhang}") };
            (Netz { breite: adresse.breite, zahl: adresse.zahl & maske, laenge }, text)
        }

        fn ungueltig(dice: &mut Dice) -> String {
            match dice.bis(6) {
                0 => format!("{}.{}", v4_text(dice.zahl() as u32), dice.bis(256)),
                1 => format!("{}.{}.{}.{}", dice.bis(256), 256 + dice.bis(744), dice.bis(256), dice.bis(256)),
                2 => format!("{}/{}", v4_text(dice.zahl() as u32), 33 + dice.bis(900)),
                3 => format!("{}/{}", v6_text(dice).1.split('%').next().unwrap_or("::"), 129 + dice.bis(800)),
                4 => format!("{}::{}::1", dice.bis(0xffff), dice.bis(0xffff)),
                _ => String::new(),
            }
        }

        #[test]
        fn zufaellige_adressen_und_netze_rechnen_wie_erzeugt() {
            let mut dice = Dice::new(0x5EED_0105);
            for _ in 0..Dice::rounds(20_000) {
                let (erwartet, text) = adresse(&mut dice);
                assert_eq!(Netz::adresse(&text), Some(erwartet), "{text}");
                let (netz, text) = netz(&mut dice);
                assert_eq!(Netz::cidr(&text), Some(netz), "{text}");
                let wirt = u128::MAX.checked_shr(u32::from(netz.laenge) + 128 - u32::from(netz.breite)).unwrap_or(0);
                let drin = Netz { zahl: netz.zahl | (u128::from(dice.zahl()) << 64 | u128::from(dice.zahl())) & wirt, laenge: netz.breite, ..netz };
                assert!(netz.enthaelt(&drin), "{text}");
                if netz.laenge > 0 {
                    let bit = u32::from(netz.breite) - 1 - dice.bis(u64::from(netz.laenge)) as u32;
                    assert!(!netz.enthaelt(&Netz { zahl: drin.zahl ^ (1 << bit), ..drin }), "{text} Bit {bit}");
                }
                assert!(!netz.enthaelt(&Netz { breite: 160 - netz.breite, laenge: 160 - netz.breite, ..drin }));
                let falsch = ungueltig(&mut dice);
                assert!(Netz::adresse(&falsch).is_none() && Netz::cidr(&falsch).is_none(), "{falsch}");
            }
        }

        fn kopfzeilen(zeilen: &[Vec<u8>]) -> Option<axum::http::HeaderMap> {
            let mut kopf = axum::http::HeaderMap::new();
            for zeile in zeilen {
                kopf.append("x-forwarded-for", axum::http::HeaderValue::from_bytes(zeile).ok()?);
            }
            Some(kopf)
        }

        #[test]
        fn weiterleitung_liest_nur_die_letzte_gueltige_adresse_und_bleibt_bei_beliebigen_koepfen_ruhig() {
            use crate::Weiterleitung;
            let ohne = axum::http::HeaderMap::new();
            assert_eq!(Weiterleitung::letzte(&ohne), None);
            for (zeilen, soll) in [
                (vec!["1.2.3.4"], Some("1.2.3.4")),
                (vec![" 1.2.3.4 "], Some("1.2.3.4")),
                (vec!["6.6.6.6, 1.2.3.4"], Some("1.2.3.4")),
                (vec!["6.6.6.6", "1.2.3.4"], Some("1.2.3.4")),
                (vec!["1.2.3.4", "6.6.6.6,"], None),
                (vec!["1.2.3.4", ""], None),
                (vec!["1.2.3.4,"], None),
                (vec!["1.2.3.4, ,"], None),
                (vec![",1.2.3.4"], Some("1.2.3.4")),
                (vec!["2001:db8::1"], Some("2001:db8::1")),
                (vec!["1.2.3.4, 2001:DB8:0::1"], Some("2001:db8::1")),
                (vec!["1.2.3.4:80"], None),
                (vec!["[2001:db8::1]:80"], None),
                (vec!["1.2.3.4/24"], None),
                (vec!["01.2.3.4"], None),
                (vec!["unknown"], None),
                (vec!["fe80::1%eth0"], None),
            ] {
                let kopf = kopfzeilen(&zeilen.iter().map(|zeile| zeile.as_bytes().to_vec()).collect::<Vec<_>>()).expect("Kopf");
                assert_eq!(Weiterleitung::letzte(&kopf).map(|ip| ip.to_string()).as_deref(), soll, "{zeilen:?}");
            }
            let zu_lang = format!("{}1.2.3.4", "6.6.6.6, ".repeat(Weiterleitung::GRENZE / 9 + 1));
            assert_eq!(Weiterleitung::letzte(&kopfzeilen(&[zu_lang.into_bytes()]).expect("Kopf")), None, "über der Grenze gilt der Kopf nicht");
            let genau = format!("{}1.2.3.4", " ".repeat(Weiterleitung::GRENZE - 7));
            assert_eq!(Weiterleitung::letzte(&kopfzeilen(&[genau.into_bytes()]).expect("Kopf")).map(|ip| ip.to_string()).as_deref(), Some("1.2.3.4"));
            let verteilt: Vec<Vec<u8>> = vec![b" ".repeat(Weiterleitung::GRENZE / 2), b" ".repeat(Weiterleitung::GRENZE / 2), b"1.2.3.4".to_vec()];
            assert_eq!(Weiterleitung::letzte(&kopfzeilen(&verteilt).expect("Kopf")), None, "die Grenze zählt über alle Zeilen");
            let mut dice = Dice::new(0x5EED_0F0F);
            let (mut genommen, mut verworfen) = (0_u64, 0_u64);
            for _ in 0..Dice::rounds(20_000) {
                let mut zeilen: Vec<Vec<u8>> = Vec::new();
                let mut letzter = String::new();
                for _ in 0..=dice.bis(3) {
                    let eintraege: Vec<String> = (0..=dice.bis(4))
                        .map(|_| {
                            let eintrag = match dice.bis(8) {
                                0 => ungueltig(&mut dice),
                                1 => {
                                    let zeichen: Vec<u8> = (0..dice.bis(12)).map(|_| 32 + dice.bis(95) as u8).filter(|&zeichen| zeichen != b',').collect();
                                    String::from_utf8_lossy(&zeichen).into_owned()
                                }
                                2 => adresse(&mut dice).1.split('%').next().unwrap_or("").to_owned(),
                                3 => format!("{}:{}", v4_text(dice.zahl() as u32), dice.bis(65_536)),
                                _ if dice.bis(2) == 0 => v4_text(dice.zahl() as u32),
                                _ => std::net::Ipv6Addr::from((u128::from(dice.zahl()) << 64) | u128::from(dice.zahl())).to_string(),
                            };
                            format!("{}{eintrag}{}", " ".repeat(dice.bis(3) as usize), " ".repeat(dice.bis(3) as usize))
                        })
                        .collect();
                    letzter = eintraege.last().cloned().unwrap_or_default();
                    zeilen.push(eintraege.join(",").into_bytes());
                }
                let kopf = kopfzeilen(&zeilen).expect("sichtbare Zeichen");
                let soll = letzter.trim().parse::<std::net::IpAddr>().ok();
                assert_eq!(Weiterleitung::letzte(&kopf), soll, "{zeilen:?}");
                if soll.is_some() {
                    genommen += 1
                } else {
                    verworfen += 1
                }
                let roh: Vec<u8> = (0..dice.bis(60)).map(|_| dice.zahl() as u8).collect();
                if let Some(kopf) = kopfzeilen(&[roh.clone(), roh]) {
                    let _ = Weiterleitung::letzte(&kopf);
                }
            }
            assert!(genommen > 0 && verworfen > 0, "{genommen} genommen, {verworfen} verworfen");
        }

        #[test]
        fn zufaellige_und_verstuemmelte_einstellungsdateien_ergeben_immer_gueltige_einstellungen() {
            let mut dice = Dice::new(0x5EED_0106);
            let ziel = std::env::temp_dir().join(format!("werft-einstellungen-{}-zufall.json", std::process::id()));
            let standard = JsonSchreiber::DATEI.text(&Einstellungen::standard().json());
            let (mut angenommen, mut zurueck) = (0_u64, 0_u64);
            for _ in 0..Dice::rounds(3_000) {
                let mut paare: Vec<(String, JsonWert)> = Vec::new();
                let mut gueltig = true;
                let mut erwartet = Einstellungen::standard();
                for name in ["adresse", "netze", "autor", "dienste", "neu"] {
                    let wert = match (name, dice.bis(6)) {
                        (_, 0) => continue,
                        ("adresse", 1) => {
                            gueltig = false;
                            JsonWert::Text(ungueltig(&mut dice))
                        }
                        ("adresse", 2) => {
                            gueltig = false;
                            wert(&mut dice, 0)
                        }
                        ("adresse", _) => JsonWert::Text(adresse(&mut dice).1),
                        ("netze", 1) => {
                            gueltig = false;
                            let mut netze: Vec<JsonWert> = (0..dice.bis(3)).map(|_| JsonWert::Text(netz(&mut dice).1)).collect();
                            netze.insert(dice.bis(netze.len() as u64 + 1) as usize, JsonWert::Text(ungueltig(&mut dice)));
                            JsonWert::Liste(netze)
                        }
                        ("netze", 2) => {
                            gueltig = false;
                            JsonWert::Liste(Vec::new())
                        }
                        ("netze", _) => JsonWert::Liste((0..=dice.bis(4)).map(|_| JsonWert::Text(netz(&mut dice).1)).collect()),
                        _ => wert(&mut dice, 1),
                    };
                    paare.push((name.to_owned(), wert));
                }
                erwartet.mischen(paare.clone());
                let roh = FORMEN[dice.bis(3) as usize].text(&JsonWert::Tafel(paare)).into_bytes();
                let verstuemmelt = dice.bis(3) == 0;
                let roh = if verstuemmelt { verderben(&mut dice, roh) } else { roh };
                std::fs::write(&ziel, &roh).expect("schreiben");
                let gelesen = Einstellungen::lesen(&ziel);
                assert!(gelesen.broken().is_empty(), "{}", String::from_utf8_lossy(&roh));
                let namen: Vec<&str> = gelesen.werte.iter().take(7).map(|(name, _)| name.as_str()).collect();
                assert_eq!(namen, ["adresse", "netze", "autor", "mail", "dienste", "gesperrt", "startpaket"]);
                let text = JsonSchreiber::DATEI.text(&gelesen.json());
                if !verstuemmelt {
                    let soll = if gueltig { JsonSchreiber::DATEI.text(&erwartet.json()) } else { standard.clone() };
                    assert_eq!(text, soll, "{}", String::from_utf8_lossy(&roh));
                }
                if text == standard {
                    zurueck += 1;
                } else {
                    angenommen += 1;
                }
            }
            std::fs::remove_file(&ziel).expect("aufräumen");
            assert!(angenommen > 0 && zurueck > 0, "{angenommen} angenommen, {zurueck} zurückgefallen");
        }

        fn tagebuchtext(dice: &mut Dice) -> String {
            let vorrat = ['a', ' ', '"', '\\', '/', '\t', '\0', '\u{1f}', '\u{7f}', 'ä', '\u{feff}', '🚢', '}', '{'];
            let laenge = if dice.bis(8) == 0 { 3_990 + dice.bis(20) } else { dice.bis(12) };
            (0..laenge)
                .map(|_| match dice.bis(4) {
                    0 => char::from_u32(dice.bis(0x11_0000) as u32).filter(|zeichen| !matches!(zeichen, '\u{85}' | '\u{2028}' | '\u{2029}')).unwrap_or('?'),
                    _ => vorrat[dice.bis(vorrat.len() as u64) as usize],
                })
                .collect()
        }

        #[test]
        fn zufaellige_tagebuecher_lesen_sich_wie_python() {
            const ARTEN: [&str; 5] = ["lauf", "ki", "du", "antwort", "neu"];
            let mut dice = Dice::new(0x5EED_0107);
            let ordner = super::ordner("tagebuch-zufall");
            let mut gekuerzt = 0_u64;
            for runde in 0..Dice::rounds(24) {
                let quellen: Vec<std::path::PathBuf> = (0..=dice.bis(3)).map(|nummer| ordner.join(format!("{runde}-{nummer}.jsonl"))).collect();
                let mut modell: Vec<(f64, String, String)> = Vec::new();
                for quelle in &quellen {
                    if dice.bis(6) == 0 {
                        continue;
                    }
                    let tagebuch = Tagebuch { ziel: Some(quelle.clone()), quellen: Vec::new() };
                    let zeilen = if dice.bis(3) == 0 { 380 + dice.bis(60) } else { dice.bis(30) };
                    let mut erwartet: Vec<Option<(f64, String, String)>> = Vec::new();
                    for _ in 0..zeilen {
                        let zeit = dice.bis(400) as f64 / 8.0;
                        let art = ARTEN[dice.bis(ARTEN.len() as u64) as usize];
                        let (text, projekt) = (tagebuchtext(&mut dice), tagebuchtext(&mut dice));
                        let kurz: String = text.chars().take(4_000).collect();
                        gekuerzt += u64::from(kurz.len() < text.len());
                        let soll = format!(
                            "{{\"zeit\": {}, \"art\": \"{art}\", \"projekt\": {}, \"text\": {}}}",
                            JsonSchreiber::ZEILE.text(&JsonWert::Komma(zeit)),
                            JsonSchreiber::ZEILE.text(&JsonWert::Text(projekt.clone())),
                            JsonSchreiber::ZEILE.text(&JsonWert::Text(kurz))
                        );
                        let roh: Option<Vec<u8>> = match dice.bis(8) {
                            0 => Some(soll.as_bytes()[..soll.char_indices().nth(dice.bis(soll.chars().count() as u64) as usize).map_or(0, |(stelle, _)| stelle)].to_vec()),
                            1 => Some([&b"\xff"[..], b"\xc3", b"", b"[1, 2]", b"7", b"null", b"\"text\"", b"{\"art\": \"ki\""][dice.bis(8) as usize].to_vec()),
                            _ => None,
                        };
                        match roh {
                            Some(mut roh) => {
                                roh.push(b'\n');
                                fs::OpenOptions::new().create(true).append(true).open(quelle).and_then(|mut datei| datei.write_all(&roh)).expect("anhängen");
                                erwartet.push(None);
                            }
                            None => {
                                tagebuch.eintragen(zeit, art, &text, &projekt).expect("eintragen");
                                erwartet.push(Some((zeit, art.to_owned(), soll)));
                            }
                        }
                    }
                    modell.extend(erwartet.into_iter().skip(zeilen.saturating_sub(400) as usize).flatten());
                }
                let arten: Option<Vec<&str>> = (dice.bis(2) == 0).then(|| ARTEN.iter().copied().filter(|_| dice.bis(2) == 0).collect());
                modell.retain(|(_, art, _)| arten.as_ref().is_none_or(|arten| arten.contains(&art.as_str())));
                modell.sort_by(|links, rechts| links.0.total_cmp(&rechts.0));
                let anzahl = dice.bis(80) as usize;
                let soll: Vec<String> = modell.iter().skip(if anzahl == 0 { 0 } else { modell.len().saturating_sub(anzahl) }).map(|(_, _, zeile)| zeile.clone()).collect();
                let gelesen = Tagebuch { ziel: None, quellen }.lesen(anzahl, arten.as_deref());
                let ist: Vec<String> = gelesen.iter().map(|eintrag| JsonSchreiber::ZEILE.text(eintrag)).collect();
                assert_eq!(ist, soll, "Runde {runde}");
            }
            fs::remove_dir_all(&ordner).expect("aufräumen");
            assert!(gekuerzt > 0, "kein Text war lang genug zum Kürzen");
        }

        fn kodiert(text: &str, art: u64) -> Vec<u8> {
            let utf16 =
                |gross: bool, bom: &[u8]| -> Vec<u8> { bom.iter().copied().chain(text.encode_utf16().flat_map(|einheit| if gross { einheit.to_be_bytes() } else { einheit.to_le_bytes() })).collect() };
            let utf32 = |gross: bool, bom: &[u8]| -> Vec<u8> {
                bom.iter().copied().chain(text.chars().flat_map(|zeichen| if gross { u32::from(zeichen).to_be_bytes() } else { u32::from(zeichen).to_le_bytes() })).collect()
            };
            match art {
                0 => text.as_bytes().to_vec(),
                1 => [&[0xef, 0xbb, 0xbf][..], text.as_bytes()].concat(),
                2 => utf16(false, &[0xff, 0xfe]),
                3 => utf16(true, &[0xfe, 0xff]),
                4 => utf16(false, &[]),
                5 => utf16(true, &[]),
                6 => utf32(false, &[0xff, 0xfe, 0, 0]),
                7 => utf32(true, &[0, 0, 0xfe, 0xff]),
                8 => utf32(false, &[]),
                _ => utf32(true, &[]),
            }
        }

        #[test]
        fn anfragen_in_jeder_kodierung_lesen_sich_wie_utf8() {
            let mut dice = Dice::new(0x5EED_0105);
            for _ in 0..Dice::rounds(2_000) {
                let soll = wert(&mut dice, 0);
                let text = FORMEN[dice.bis(3) as usize].text(&JsonWert::Tafel(vec![("a".into(), soll)]));
                let erwartet = JsonLeser::lesen(text.as_bytes()).map(|wert| JsonSchreiber::ZEILE.text(&wert));
                for art in 0..10 {
                    let roh = kodiert(&text, art);
                    let gelesen = JsonLeser::lesen_anfrage(&roh).map(|wert| JsonSchreiber::ZEILE.text(&wert));
                    assert_eq!(gelesen, erwartet, "Kodierung {art}: {text:?}");
                }
            }
        }

        #[test]
        fn verdorbene_anfragen_bringen_die_kodierungserkennung_nie_in_panik() {
            let mut dice = Dice::new(0x5EED_0106);
            for _ in 0..Dice::rounds(6_000) {
                let text = FORMEN[dice.bis(3) as usize].text(&wert(&mut dice, 0));
                let art = dice.bis(10);
                let kaputt = verderben(&mut dice, kodiert(&text, art));
                match JsonLeser::lesen_anfrage(&kaputt) {
                    Ok(wert) => stabil(&wert),
                    Err(fehler) => assert!(!fehler.is_empty()),
                }
                let kurz: Vec<u8> = (0..dice.bis(6)).map(|_| dice.bis(256) as u8).collect();
                let _ = JsonLeser::lesen_anfrage(&kurz);
            }
        }

        #[test]
        fn zufaellig_tiefe_eingaben_bleiben_ein_fehler() {
            let mut dice = Dice::new(0x5EED_0104);
            for _ in 0..Dice::rounds(200) {
                let tiefe = JsonLeser::TIEFE + 1 + dice.bis(20_000) as usize;
                let mut roh = Vec::new();
                for _ in 0..tiefe {
                    roh.extend_from_slice(if dice.bis(2) == 0 { b"[" } else { b"{\"a\": " });
                }
                assert!(JsonLeser::lesen(&roh).is_err());
            }
        }

        fn briefname(dice: &mut Dice) -> Vec<u8> {
            const ZEICHEN: &[u8] = b"a0-. \n\t\x01\x7f\xff\xc3\xa4J";
            let mut name: Vec<u8> = if dice.bis(4) == 0 { b".".to_vec() } else { Vec::new() };
            name.extend((0..dice.bis(16)).map(|_| ZEICHEN[dice.bis(ZEICHEN.len() as u64) as usize]));
            name.extend_from_slice([&b".json"[..], b".json", b".JSON", b".json.tmp", b""][dice.bis(5) as usize]);
            if name.is_empty() || name == b"." || name == b".." {
                name.push(b'x');
            }
            name
        }

        fn brieftafel(dice: &mut Dice) -> JsonWert {
            match wert(dice, 0) {
                tafel @ JsonWert::Tafel(_) => tafel,
                anders => JsonWert::Tafel(vec![("wert".into(), anders)]),
            }
        }

        #[test]
        fn zufaellige_briefkaesten_zeigen_nur_sichtbare_briefe_und_nie_panik() {
            let mut dice = Dice::new(0x5EED_0108);
            let ordner = super::ordner("briefe-zufall");
            let (mut lesbar, mut unlesbar) = (0_u64, 0_u64);
            for runde in 0..Dice::rounds(60) {
                let kasten_ordner = ordner.join(runde.to_string());
                fs::create_dir(&kasten_ordner).expect("Ordner");
                let kasten = Briefkasten::neu(&kasten_ordner);
                let mut erwartet: BTreeMap<Vec<u8>, Option<String>> = BTreeMap::new();
                for _ in 0..dice.bis(12) {
                    let name = briefname(&mut dice);
                    let roh = match dice.bis(4) {
                        0 => (0..dice.bis(64)).map(|_| dice.zahl() as u8).collect(),
                        1 => verderben(&mut dice, BEISPIELE[1].1.to_vec()),
                        2 => FORMEN[dice.bis(3) as usize].text(&wert(&mut dice, 0)).into_bytes(),
                        _ => JsonSchreiber::ZEILE.text(&brieftafel(&mut dice)).into_bytes(),
                    };
                    fs::write(kasten_ordner.join(OsStr::from_bytes(&name)), &roh).expect("schreiben");
                    let inhalt = match JsonLeser::lesen(&roh) {
                        Ok(tafel @ JsonWert::Tafel(_)) => Some(JsonSchreiber::ZEILE.text(&tafel)),
                        _ => None,
                    };
                    erwartet.insert(name, inhalt);
                }
                for _ in 0..dice.bis(4) {
                    let tafel = brieftafel(&mut dice);
                    let pfad = kasten.einwerfen(&tafel).expect("einwerfen");
                    erwartet.insert(pfad.file_name().expect("Name").as_bytes().to_vec(), Some(JsonSchreiber::ZEILE.text(&tafel)));
                }
                let versteckt = erwartet.keys().filter(|name| name.starts_with(b".")).count();
                let soll: Vec<(Vec<u8>, Option<String>)> = erwartet.into_iter().filter(|(name, _)| !name.starts_with(b".") && name.ends_with(b".json")).collect();
                let briefe = kasten.briefe().expect("lesen");
                let ist: Vec<(Vec<u8>, Option<String>)> = briefe
                    .iter()
                    .map(|brief| {
                        assert_eq!(brief.pfad.parent(), Some(kasten_ordner.as_path()));
                        (brief.pfad.file_name().expect("Name").as_bytes().to_vec(), brief.inhalt.as_ref().ok().map(|paare| JsonSchreiber::ZEILE.text(&JsonWert::Tafel(paare.clone()))))
                    })
                    .collect();
                assert_eq!(ist, soll, "Runde {runde}");
                assert!(ist.iter().all(|(name, _)| !name.starts_with(b".")), "versteckte Datei in der Liste");
                let liegen = fs::read_dir(&kasten_ordner).expect("Ordner").filter(|eintrag| eintrag.as_ref().expect("Eintrag").file_name().as_bytes().starts_with(b".")).count();
                assert_eq!(liegen, versteckt, "einwerfen hinterlässt keine Zwischendatei");
                for brief in &briefe {
                    if brief.inhalt.is_ok() {
                        lesbar += 1
                    } else {
                        unlesbar += 1
                    }
                    assert!(!brief.zeile().contains('\n'), "eine Zeile je Brief");
                }
            }
            fs::remove_dir_all(&ordner).expect("aufräumen");
            assert!(lesbar > 0 && unlesbar > 0, "{lesbar} lesbar, {unlesbar} unlesbar");
        }

        fn kennung_ist_sauber(kennung: &str, eingabe: &str) {
            assert!(kennung.chars().count() <= 40, "{eingabe:?} → {kennung:?}");
            assert!(kennung.chars().all(|zeichen| zeichen.is_ascii_lowercase() || zeichen.is_ascii_digit() || zeichen == '-'), "{eingabe:?} → {kennung:?}");
            assert!(!kennung.starts_with('-'), "{eingabe:?} → {kennung:?}");
            assert!(kennung.is_empty() || Projektliste::kennung_passt(kennung), "{eingabe:?} → {kennung:?}");
            if !kennung.ends_with('-') {
                assert_eq!(Projektliste::kennung(kennung), kennung, "kennung ist auf sich selbst stabil: {eingabe:?}");
            }
        }

        #[test]
        fn projektliste_kennung_und_betrag_halten_auf_beliebigen_eingaben() {
            let mut dice = Dice::new(0x5052_4F4A);
            let vorrat = ['/', '-', '_', '.', ' ', 'A', 'z', '0', '9', 'Ä', 'ö', 'ß', 'ẞ', 'İ', '\u{212a}', '!', '\n'];
            let mut gefunden = 0usize;
            for runde in 0..Dice::rounds(3_000) {
                let mut eingabe = text(&mut dice);
                for _ in 0..dice.bis(60) {
                    eingabe.push(vorrat[dice.bis(vorrat.len() as u64) as usize]);
                }
                kennung_ist_sauber(&Projektliste::kennung(&eingabe), &eingabe);
                kennung_ist_sauber(&Projektliste::slug(&eingabe), &eingabe);
                let wert = match runde % 4 {
                    0 => wert(&mut dice, 0),
                    1 => JsonWert::Komma(1.0 + (dice.bis(1_000_000_000) as f64) / 100_000.0),
                    2 => JsonWert::Text(format!("{}{}.{}{}", [" ", "", "\t", "+", "-"][dice.bis(5) as usize], dice.bis(20_000), dice.bis(1000), ["", "_5", "e0", "e-1", " "][dice.bis(5) as usize])),
                    _ => JsonWert::Text(eingabe.clone()),
                };
                let Some(betrag) = Projektliste::betrag(&wert) else {
                    if let JsonWert::Komma(zahl) = wert {
                        assert!(!(1.005..=9_999.995).contains(&zahl), "{zahl} liegt im Bereich");
                    }
                    continue;
                };
                gefunden += 1;
                assert!(betrag.is_finite() && (1.0..=10_000.0).contains(&betrag), "{betrag}");
                assert_eq!(Projektliste::runden(betrag), betrag, "zwei Nachkommastellen");
                assert_eq!(format!("{betrag:.2}").parse::<f64>().ok(), Some(betrag));
                if let JsonWert::Komma(zahl) = wert {
                    assert!((betrag - zahl).abs() <= 0.005 + 1e-9, "{zahl} → {betrag}");
                }
                let mut liste = Projektliste { datei: std::path::PathBuf::new(), daten: JsonWert::Tafel(Projektliste::start()), defekt: false };
                liste.daten.setzen("projekte", JsonWert::Tafel(vec![(Projektliste::kennung(&eingabe), JsonWert::Tafel(vec![("budget".into(), JsonWert::Komma(betrag))]))]));
                assert!(liste.frei(None) >= 0.0 && liste.reserviert(None) == betrag);
                assert!(liste.passt(None, liste.frei(None)).is_none());
            }
            assert!(gefunden > 0, "kein gültiger Betrag erzeugt");
        }

        const MITTWOCH: i64 = 1_796_817_600;
        const KONTEN: [&str; 4] = ["beispiel", "chat", "ölmühle", "neu"];

        mod kostenbuch {
            use std::{fs, path::PathBuf};

            use super::{KONTEN, verderben, wert};
            use crate::{Dice, JsonSchreiber, JsonWert, Kostenbuch};

            const AUFTRAEGE: [&str; 3] = ["a1", "a2", "b7"];
            const MODELLE: [&str; 4] = ["claude-sonnet-5-5", "claude-opus-5-5", "claude-haiku-5-5", ""];

            struct Zufall {
                roh: Vec<u8>,
                gueltig: usize,
                summe: f64,
                je_konto: Vec<usize>,
                auftrag: f64,
            }

            fn paar(name: &str, wert: JsonWert) -> (String, JsonWert) {
                (name.to_owned(), wert)
            }

            fn buchung(dice: &mut Dice) -> (JsonWert, f64, usize, bool) {
                let betrag = dice.bis(100_000) as f64 / 100.0;
                let konto = dice.bis(KONTEN.len() as u64) as usize;
                let auftrag = dice.bis(3) != 0;
                let mut paare = vec![paar("betrag", JsonWert::Komma(betrag)), paar("konto", JsonWert::Text(KONTEN[konto].to_owned()))];
                if dice.bis(5) != 0 {
                    paare.push(paar("zeit", JsonWert::Komma(1_796_000_000.0 + dice.bis(10_000_000) as f64 / 10.0)));
                }
                paare.push(paar("modell", if dice.bis(4) == 0 { JsonWert::Nichts } else { JsonWert::Text(MODELLE[dice.bis(4) as usize].to_owned()) }));
                if dice.bis(3) != 0 {
                    paare.push(paar("zeitraum", JsonWert::Text(["2026-11", "2026-12"][dice.bis(2) as usize].to_owned())));
                }
                if dice.bis(6) == 0 {
                    paare.push(paar("art", JsonWert::Text("vorher".to_owned())));
                }
                let gruppe = AUFTRAEGE[dice.bis(3) as usize];
                if auftrag {
                    paare.push(paar("auftrag", JsonWert::Text(gruppe.to_owned())));
                    paare.push(paar("titel", JsonWert::Text(format!("Auftrag {gruppe}"))));
                    if dice.bis(2) == 0 {
                        paare.push(paar("teil", JsonWert::Ganz(dice.bis(5).to_string())));
                    }
                }
                if dice.bis(3) == 0 {
                    paare.push(paar("ziel", JsonWert::Text("Ziel".to_owned())));
                    paare.push(paar("abschnitt", JsonWert::Ganz((1 + dice.bis(4)).to_string())));
                }
                (JsonWert::Tafel(paare), betrag, konto, auftrag && gruppe == "a1")
            }

            fn gueltig(wert: &JsonWert) -> bool {
                matches!(wert.feld("betrag"), Some(JsonWert::Ganz(_) | JsonWert::Komma(_) | JsonWert::Wahrheit(_)))
            }

            fn zufallsbuch(dice: &mut Dice, verdorben: bool) -> Zufall {
                let mut zufall = Zufall { roh: Vec::new(), gueltig: 0, summe: 0.0, je_konto: vec![0; KONTEN.len()], auftrag: 0.0 };
                for _ in 0..dice.bis(40) {
                    let zeile = match dice.bis(5) {
                        0 => {
                            let fremd = wert(dice, 0);
                            if gueltig(&fremd) {
                                zufall.gueltig += 1;
                            }
                            JsonSchreiber::ANFRAGE.text(&fremd)
                        }
                        1 => String::new(),
                        _ => {
                            let (eintrag, betrag, konto, a1) = buchung(dice);
                            zufall.gueltig += 1;
                            zufall.summe += betrag;
                            zufall.je_konto[konto] += 1;
                            if a1 && konto == 0 {
                                zufall.auftrag += betrag;
                            }
                            JsonSchreiber::ANFRAGE.text(&eintrag)
                        }
                    };
                    zufall.roh.extend_from_slice(zeile.as_bytes());
                    zufall.roh.extend_from_slice(["\n", "\r\n"][dice.bis(2) as usize].as_bytes());
                }
                if verdorben {
                    zufall.roh = verderben(dice, std::mem::take(&mut zufall.roh));
                }
                zufall
            }

            fn zahl(wert: Option<&JsonWert>) -> f64 {
                match wert {
                    Some(JsonWert::Komma(zahl)) => *zahl,
                    Some(JsonWert::Ganz(ziffern)) => ziffern.parse().unwrap_or(f64::NAN),
                    andere => panic!("keine Zahl: {andere:?}"),
                }
            }

            fn tafel_summe(wert: Option<&JsonWert>) -> (f64, usize) {
                let Some(JsonWert::Tafel(paare)) = wert else { panic!("keine Tafel") };
                (paare.iter().map(|(_, betrag)| zahl(Some(betrag))).sum(), paare.len())
            }

            fn auftrag(dice: &mut Dice) -> JsonWert {
                if dice.bis(3) == 0 {
                    return wert(dice, 0);
                }
                let teile: Vec<JsonWert> =
                    (0..dice.bis(6)).map(|_| JsonWert::Tafel(vec![paar("status", if dice.bis(2) == 0 { JsonWert::Text("veröffentlicht".to_owned()) } else { wert(dice, 2) })])).collect();
                let mut paare = vec![paar("id", JsonWert::Text(AUFTRAEGE[dice.bis(3) as usize].to_owned())), paar("teile", if dice.bis(8) == 0 { wert(dice, 1) } else { JsonWert::Liste(teile) })];
                if dice.bis(2) == 0 {
                    let abschnitt = if dice.bis(4) == 0 { wert(dice, 3) } else { JsonWert::Ganz((1 + dice.bis(4)).to_string()) };
                    let von = if dice.bis(4) == 0 { wert(dice, 3) } else { JsonWert::Ganz((1 + dice.bis(6)).to_string()) };
                    let ziel = vec![paar("name", JsonWert::Text("Ziel".to_owned())), paar("abschnitt", abschnitt), paar("von", von)];
                    paare.push(paar("ziel", if dice.bis(4) == 0 { wert(dice, 1) } else { JsonWert::Tafel(ziel) }));
                }
                JsonWert::Tafel(paare)
            }

            fn pruefen(buch: &Kostenbuch, dice: &mut Dice, zufall: Option<&Zufall>, runde: u64) {
                let zeilen = buch.zeilen();
                assert!(zeilen.windows(2).all(|paar| paar[0].zeit.total_cmp(&paar[1].zeit).is_le()), "Runde {runde}: nicht nach Zeit geordnet");
                let bericht = buch.bericht(None);
                assert_eq!(zahl(bericht.feld("buchungen")), zeilen.len() as f64, "Runde {runde}");
                let Some(JsonWert::Liste(posten)) = bericht.feld("posten") else { panic!("Runde {runde}: posten") };
                let gesamt: f64 = zeilen.iter().map(|zeile| zeile.betrag).sum();
                let rund = gesamt.is_finite() && zeilen.iter().all(|zeile| zeile.betrag.abs() < 1e12);
                if rund {
                    let toleranz = 0.006 * (zeilen.len() + 1) as f64;
                    assert!((zahl(bericht.feld("gesamt")) - gesamt).abs() <= toleranz, "Runde {runde}");
                    for name in ["projekte", "modelle", "ziele", "zeitraeume"] {
                        let (summe, anzahl) = tafel_summe(bericht.feld(name));
                        assert!((summe - gesamt).abs() <= toleranz * anzahl.max(1) as f64, "Runde {runde}: {name} {summe} gegen {gesamt}");
                    }
                    let summe: f64 = posten.iter().map(|eintrag| zahl(eintrag.feld("betrag"))).sum();
                    assert!((summe - gesamt).abs() <= toleranz * posten.len().max(1) as f64, "Runde {runde}: posten");
                }
                for (nummer, konto) in KONTEN.iter().enumerate() {
                    let einzeln = buch.bericht(Some(konto));
                    let erwartet = zeilen.iter().filter(|zeile| matches!(zeile.feld("konto"), Some(JsonWert::Text(text)) if text == konto)).count();
                    assert_eq!(zahl(einzeln.feld("buchungen")), erwartet as f64, "Runde {runde}");
                    if let Some(zufall) = zufall {
                        assert_eq!(erwartet, zufall.je_konto[nummer], "Runde {runde}: {konto}");
                    }
                }
                for _ in 0..4 {
                    let auftrag = auftrag(dice);
                    let ergebnis = buch.hochrechnung(KONTEN[dice.bis(KONTEN.len() as u64) as usize], &auftrag);
                    if let Some(ergebnis) = ergebnis {
                        for feld in ["bisher", "fertig", "teile", "je_teil", "gesamt", "ziel"] {
                            assert!(ergebnis.feld(feld).is_some(), "Runde {runde}: {feld}");
                        }
                    }
                }
            }

            #[test]
            fn zufaellige_kostenbuecher_ergeben_stimmige_berichte() {
                let mut dice = Dice::new(0x4B4F_5354);
                let ordner = super::super::ordner("kostenbuch-zufall");
                let (mut mit_buchungen, mut leer) = (0_u64, 0_u64);
                for runde in 0..Dice::rounds(300) {
                    let (zufall, andere) = (zufallsbuch(&mut dice, false), zufallsbuch(&mut dice, false));
                    let dateien: Vec<PathBuf> = (0..2).map(|nummer| ordner.join(format!("buch-{runde}-{nummer}.jsonl"))).collect();
                    fs::write(&dateien[0], &zufall.roh).expect("schreiben");
                    fs::write(&dateien[1], &andere.roh).expect("schreiben");
                    let buch = Kostenbuch::neu(dateien);
                    let zeilen = buch.zeilen();
                    assert_eq!(zeilen.len(), zufall.gueltig + andere.gueltig, "Runde {runde}");
                    let summe: f64 = zeilen.iter().map(|zeile| zeile.betrag).sum();
                    let soll: f64 = zufall.summe + andere.summe;
                    let fremd = zeilen.iter().filter(|zeile| zeile.feld("betrag").is_some_and(|betrag| !matches!(betrag, JsonWert::Komma(_)))).count();
                    if fremd == 0 {
                        assert!((summe - soll).abs() <= 1e-6, "Runde {runde}: {summe} gegen {soll}");
                    }
                    let mut gesamt = Dice::new(runde);
                    let summe_je_konto: Vec<usize> = zufall.je_konto.iter().zip(&andere.je_konto).map(|(links, rechts)| links + rechts).collect();
                    let beides = Zufall { roh: Vec::new(), gueltig: 0, summe: 0.0, je_konto: summe_je_konto, auftrag: zufall.auftrag + andere.auftrag };
                    if fremd == 0 {
                        pruefen(&buch, &mut gesamt, Some(&beides), runde);
                    } else {
                        pruefen(&buch, &mut gesamt, None, runde);
                    }
                    let a1 = JsonWert::Tafel(vec![paar("id", JsonWert::Text("a1".to_owned())), paar("teile", JsonWert::Liste(Vec::new()))]);
                    let bisher = zahl(buch.hochrechnung(KONTEN[0], &a1).expect("Ergebnis").feld("bisher"));
                    if fremd == 0 {
                        assert!((bisher - beides.auftrag).abs() <= 0.006, "Runde {runde}: {bisher} gegen {}", beides.auftrag);
                    }
                    if zeilen.is_empty() {
                        leer += 1;
                    } else {
                        mit_buchungen += 1;
                    }
                }
                assert!(mit_buchungen > 0 && leer > 0, "{mit_buchungen} gefüllt, {leer} leer");
                fs::remove_dir_all(&ordner).expect("aufräumen");
            }

            #[test]
            fn verdorbene_kostenbuecher_fuehren_nie_zum_absturz() {
                let mut dice = Dice::new(0x4B4F_5345);
                let ordner = super::super::ordner("kostenbuch-verdorben");
                let mut lesbar = 0_u64;
                for runde in 0..Dice::rounds(400) {
                    let zufall = zufallsbuch(&mut dice, true);
                    let datei = ordner.join(format!("buch-{runde}.jsonl"));
                    fs::write(&datei, &zufall.roh).expect("schreiben");
                    let buch = Kostenbuch::neu(vec![datei, ordner.join("fehlt.jsonl"), ordner.clone()]);
                    let mut weiter = Dice::new(runde ^ 0x55);
                    pruefen(&buch, &mut weiter, None, runde);
                    lesbar += u64::from(!buch.zeilen().is_empty());
                }
                assert!(lesbar > 0, "kein verdorbenes Buch blieb lesbar");
                fs::remove_dir_all(&ordner).expect("aufräumen");
            }

            #[test]
            fn zufaellige_auftraege_und_ziele_fuehren_nie_zum_absturz() {
                let mut dice = Dice::new(0x4B4F_4155);
                let ordner = super::super::ordner("kostenbuch-auftraege");
                let datei = ordner.join("buch.jsonl");
                let buch_roh = loop {
                    let zufall = zufallsbuch(&mut dice, false);
                    if zufall.gueltig >= 30 {
                        break zufall.roh;
                    }
                };
                fs::write(&datei, buch_roh).expect("schreiben");
                let buch = Kostenbuch::neu(vec![datei]);
                let (mut ergebnisse, mut mit_ziel) = (0_u64, 0_u64);
                for runde in 0..Dice::rounds(3_000) {
                    let auftrag = auftrag(&mut dice);
                    let kennung = if dice.bis(5) == 0 { "x".to_owned() } else { KONTEN[dice.bis(KONTEN.len() as u64) as usize].to_owned() };
                    if let Some(ergebnis) = buch.hochrechnung(&kennung, &auftrag) {
                        ergebnisse += 1;
                        mit_ziel += u64::from(matches!(ergebnis.feld("ziel"), Some(JsonWert::Tafel(_))));
                        let text = JsonSchreiber::ZEILE.text(&ergebnis);
                        assert!(crate::JsonLeser::lesen(text.as_bytes()).is_ok(), "Runde {runde}: {text}");
                    }
                }
                assert!(ergebnisse > 0 && mit_ziel > 0, "{ergebnisse} Ergebnisse, {mit_ziel} mit Ziel");
                fs::remove_dir_all(&ordner).expect("aufräumen");
            }
        }

        fn betragswert(dice: &mut Dice) -> (JsonWert, f64) {
            match dice.bis(6) {
                0 => {
                    let zahl = dice.bis(1_000_000) as f64 / 10_000.0;
                    (JsonWert::Komma(zahl), zahl)
                }
                1 => {
                    let zahl = dice.bis(1_000);
                    (JsonWert::Ganz(zahl.to_string()), zahl as f64)
                }
                2 => {
                    let wahr = dice.bis(2) == 0;
                    (JsonWert::Wahrheit(wahr), f64::from(u8::from(wahr)))
                }
                3 => (JsonWert::Text(text(dice)), 0.0),
                4 => (JsonWert::Liste(vec![wert(dice, 2)]), 0.0),
                _ => (JsonWert::Nichts, 0.0),
            }
        }

        fn betragstafel(dice: &mut Dice) -> JsonWert {
            let tage = ["2026-12-07", "2026-12-08", "2026-12-09", "2026-11-30", "x"];
            JsonWert::Tafel((0..dice.bis(4)).map(|_| (tage[dice.bis(tage.len() as u64) as usize].to_owned(), betragswert(dice).0)).collect())
        }

        fn zufallskasse(dice: &mut Dice) -> (Vec<u8>, Option<BTreeMap<String, f64>>, bool) {
            let mut paare: Vec<(String, JsonWert)> = Vec::new();
            let monat = match dice.bis(5) {
                0 => None,
                1 => Some(JsonWert::Text("2026-11".into())),
                2 => Some(wert(dice, 1)),
                _ => Some(JsonWert::Text("2026-12".into())),
            };
            let passt = matches!(&monat, Some(JsonWert::Text(text)) if text == "2026-12");
            if let Some(monat) = monat {
                paare.push(("monat".into(), monat));
            }
            let mut kosten = BTreeMap::new();
            let konten = if dice.bis(5) == 0 {
                wert(dice, 0)
            } else {
                let mut konten: Vec<(String, JsonWert)> = Vec::new();
                for _ in 0..dice.bis(6) {
                    let name = if dice.bis(4) == 0 { text(dice) } else { KONTEN[dice.bis(KONTEN.len() as u64) as usize].to_owned() };
                    let (eintrag, betrag) = if dice.bis(6) == 0 {
                        (wert(dice, 1), 0.0)
                    } else {
                        let (wert, betrag) = betragswert(dice);
                        let mut felder = vec![("kosten".to_owned(), wert), ("tage".to_owned(), betragstafel(dice)), ("reparaturen".to_owned(), betragstafel(dice))];
                        felder.truncate(3 - dice.bis(2) as usize);
                        (JsonWert::Tafel(felder), betrag)
                    };
                    match konten.iter_mut().find(|(vorhanden, _)| *vorhanden == name) {
                        Some(paar) => paar.1 = eintrag,
                        None => konten.push((name.clone(), eintrag)),
                    }
                    kosten.insert(name, betrag);
                }
                JsonWert::Tafel(konten)
            };
            let gueltig = passt && matches!(konten, JsonWert::Tafel(_));
            paare.push(("konten".into(), konten));
            if dice.bis(4) == 0 {
                paare.push((text(dice), wert(dice, 1)));
            }
            let erzeugt = JsonWert::Tafel(paare);
            let roh = FORMEN[dice.bis(3) as usize].text(&erzeugt).into_bytes();
            let roh = if dice.bis(4) == 0 { verderben(dice, roh) } else { roh };
            let gelesen = JsonLeser::lesen(&roh).ok();
            let gleich = gelesen.as_ref().is_some_and(|gelesen| JsonSchreiber::ZEILE.text(gelesen) == JsonSchreiber::ZEILE.text(&erzeugt));
            let wirklich =
                gelesen.is_some_and(|gelesen| matches!(gelesen.feld("monat"), Some(JsonWert::Text(monat)) if monat == "2026-12") && matches!(gelesen.feld("konten"), Some(JsonWert::Tafel(_))));
            let modell = match (gleich, wirklich) {
                (true, _) if gueltig => Some(kosten),
                (_, false) => Some(BTreeMap::new()),
                _ => None,
            };
            (roh, modell, wirklich)
        }

        #[test]
        fn zufaellige_kassendateien_ergeben_immer_eine_gueltige_kasse() {
            let mut dice = Dice::new(0x4B41_5353);
            let ordner = super::ordner("kasse-zufall");
            let (eigen, fremd) = (ordner.join("ki-kasse.json"), ordner.join("andere.json"));
            let liste = Projektliste { datei: std::path::PathBuf::new(), daten: JsonLeser::lesen(BEISPIELE[2].1).expect("Projektliste"), defekt: false };
            let (mut behalten, mut geleert, mut gerechnet) = (0_u64, 0_u64, 0_u64);
            for runde in 0..Dice::rounds(1_500) {
                let (roh, kosten, gueltig) = zufallskasse(&mut dice);
                fs::write(&eigen, &roh).expect("schreiben");
                let (andere_roh, andere_kosten, _) = zufallskasse(&mut dice);
                fs::write(&fremd, &andere_roh).expect("schreiben");
                let konto = KONTEN[dice.bis(KONTEN.len() as u64) as usize];
                let mut kasse = KiKasse::oeffnen(&eigen, std::slice::from_ref(&fremd), konto, MITTWOCH);
                for daten in kasse.kassen() {
                    assert!(matches!(daten.feld("monat"), Some(JsonWert::Text(monat)) if monat == "2026-12"), "Runde {runde}");
                    assert!(matches!(daten.feld("konten"), Some(JsonWert::Tafel(_))), "Runde {runde}");
                }
                if gueltig {
                    behalten += 1;
                    assert_eq!(JsonSchreiber::KASSE.text(&kasse.daten), JsonSchreiber::KASSE.text(&JsonLeser::lesen(&roh).expect("lesbar")), "Runde {runde}");
                } else {
                    geleert += 1;
                    assert!(matches!(kasse.daten.feld("konten"), Some(JsonWert::Tafel(konten)) if konten.is_empty()), "Runde {runde}: {}", String::from_utf8_lossy(&roh));
                }
                let vorher = kasse.monat_kosten(None);
                if let (Some(kosten), Some(andere_kosten)) = (kosten, andere_kosten) {
                    gerechnet += 1;
                    let soll = kosten.get(konto).copied().unwrap_or(0.0) + andere_kosten.get(konto).copied().unwrap_or(0.0);
                    assert!((vorher - soll).abs() < 1e-9, "Runde {runde}: {vorher} statt {soll}");
                    let alle: f64 = kosten.values().chain(andere_kosten.values()).sum();
                    assert!((kasse.gesamt() - alle).abs() < 1e-6, "Runde {runde}");
                }
                for wert in [kasse.heute_kosten(), kasse.heute_reparaturen(), kasse.woche_kosten(), kasse.tagesgeld(&liste), kasse.wochengeld(&liste)] {
                    assert!(wert.is_finite() && wert >= 0.0, "Runde {runde}: {wert}");
                }
                assert!(kasse.echt(&wert(&mut dice, 0)) >= kasse.gesamt(), "Runde {runde}");
                assert!(matches!(kasse.lage(&liste), JsonWert::Tafel(paare) if paare.len() == 15));
                let _ = kasse.sperre(&liste, &wert(&mut dice, 0), dice.bis(2) == 0);
                let betrag = dice.bis(100_000) as f64 / 10_000.0;
                let reparatur = dice.bis(2) == 0;
                kasse.buchen_um(MITTWOCH, betrag, reparatur).expect("buchen");
                let geschrieben = fs::read(&eigen).expect("lesen");
                let gelesen = JsonLeser::lesen(&geschrieben).expect("eigene Kasse ist lesbar");
                assert_eq!(JsonSchreiber::KASSE.text(&gelesen).as_bytes(), geschrieben, "Runde {runde}");
                let nachher = KiKasse::oeffnen(&eigen, std::slice::from_ref(&fremd), konto, MITTWOCH);
                assert!((nachher.monat_kosten(None) - vorher - betrag).abs() < 1e-3, "Runde {runde}: {vorher} + {betrag} ergibt {}", nachher.monat_kosten(None));
                assert!(nachher.heute_kosten() >= betrag - 1e-3, "Runde {runde}");
                if reparatur {
                    assert!(nachher.heute_reparaturen() >= 1.0, "Runde {runde}");
                }
            }
            fs::remove_dir_all(&ordner).expect("aufräumen");
            assert!(behalten > 0 && geleert > 0 && gerechnet > 0, "{behalten} behalten, {geleert} geleert, {gerechnet} gerechnet");
        }

        fn antwortinhalt(dice: &mut Dice) -> Vec<u8> {
            let vorlage = match dice.bis(5) {
                0 => Vec::new(),
                1 => JsonSchreiber::ANFRAGE.text(&wert(dice, 0)).into_bytes(),
                2 => (0..dice.bis(400)).map(|_| dice.zahl() as u8).collect(),
                3 => (0..dice.bis(40)).flat_map(|_| BAUSTEINE[dice.bis(BAUSTEINE.len() as u64) as usize].iter().copied()).collect(),
                _ => BEISPIELE[dice.bis(BEISPIELE.len() as u64) as usize].1.to_vec(),
            };
            if dice.bis(2) == 0 { verderben(dice, vorlage) } else { vorlage }
        }

        #[test]
        fn github_antwortleser_uebersteht_zufaellige_und_kaputte_antworten() {
            let mut dice = Dice::new(0x5EED_0501);
            let (mut gelesen, mut abgelehnt, mut kaputt) = (0_u64, 0_u64, 0_u64);
            for runde in 0..Dice::rounds(3_000) {
                let code = match dice.bis(4) {
                    0 => 200 + dice.bis(100) as u16,
                    1 => 200,
                    _ => dice.bis(1_000) as u16,
                };
                let antwort = Antwort { code, inhalt: antwortinhalt(&mut dice) };
                let ergebnis = GitHub::<Https>::antwort("PATCH", "/repos/o/r", &antwort);
                match (&ergebnis, antwort.erfolg(), antwort.inhalt.is_empty()) {
                    (Ok(JsonWert::Tafel(paare)), true, true) => assert!(paare.is_empty(), "Runde {runde}"),
                    (Ok(wert), true, false) => {
                        gelesen += 1;
                        let soll = JsonLeser::lesen(&antwort.inhalt).expect("lesbar");
                        assert_eq!(JsonSchreiber::ZEILE.text(wert), JsonSchreiber::ZEILE.text(&soll), "Runde {runde}");
                    }
                    (Err(Netzfehler::Inhalt { kopf, .. }), true, false) => {
                        kaputt += 1;
                        assert_eq!(kopf, "GitHub PATCH /repos/o/r");
                        assert!(JsonLeser::lesen(&antwort.inhalt).is_err(), "Runde {runde}");
                    }
                    (Err(fehler @ Netzfehler::Code { code: gemeldet, text, .. }), false, _) => {
                        abgelehnt += 1;
                        assert_eq!(*gemeldet, code);
                        assert_eq!(*text, String::from_utf8_lossy(&antwort.inhalt[..antwort.inhalt.len().min(300)]));
                        assert!(fehler.to_string().starts_with(&format!("GitHub PATCH /repos/o/r: {code} ")), "Runde {runde}");
                    }
                    anders => panic!("Runde {runde}: Code {code}: {anders:?}"),
                }
            }
            assert!(gelesen > 0 && abgelehnt > 0 && kaputt > 0, "{gelesen} gelesen, {abgelehnt} abgelehnt, {kaputt} kaputt");
        }

        fn kistenwert(dice: &mut Dice) -> JsonWert {
            match dice.bis(6) {
                0 => JsonWert::Text(text(dice)),
                1 => JsonWert::Ganz((dice.zahl() as i64).to_string()),
                2 => JsonWert::Text(format!("{}{}", [" ", "", "+", "-"][dice.bis(4) as usize], dice.bis(1_000_000))),
                _ => wert(dice, 2),
            }
        }

        #[test]
        fn crates_leser_uebersteht_zufaellige_und_kaputte_antworten() {
            let mut dice = Dice::new(0x5EED_0502);
            let (mut gefunden, mut leer) = (0_u64, 0_u64);
            for runde in 0..Dice::rounds(3_000) {
                let mut felder = Vec::new();
                for name in ["max_version", "downloads", "updated_at", "id"] {
                    if dice.bis(8) != 0 {
                        felder.push((name.to_string(), kistenwert(&mut dice)));
                    }
                }
                let kiste = if dice.bis(6) == 0 { wert(&mut dice, 1) } else { JsonWert::Tafel(felder) };
                let ganz = JsonWert::Tafel(vec![("crate".into(), kiste.clone()), ("versions".into(), JsonWert::Liste(Vec::new()))]);
                let mut roh = JsonSchreiber::ANFRAGE.text(&ganz).into_bytes();
                if dice.bis(3) == 0 {
                    roh = verderben(&mut dice, roh);
                }
                let Some(paket) = Crates::<Https>::lesen(&roh) else {
                    leer += 1;
                    continue;
                };
                gefunden += 1;
                let gelesen = JsonLeser::lesen(&roh).expect("Paket nur aus lesbarem JSON");
                let kiste = gelesen.feld("crate").expect("crate vorhanden");
                assert_eq!(Crates::<Https>::text(kiste.feld("max_version").expect("Version")), Some(paket.version.clone()), "Runde {runde}");
                assert_eq!(Crates::<Https>::ganz(kiste.feld("downloads").expect("Downloads")), Some(paket.downloads), "Runde {runde}");
                assert_eq!(Crates::<Https>::text(kiste.feld("updated_at").expect("Zeit")), Some(paket.zeit.clone()), "Runde {runde}");
                let zurueck = JsonSchreiber::ZEILE.text(&paket.json());
                assert!(JsonLeser::lesen(zurueck.as_bytes()).is_ok(), "Runde {runde}: {zurueck}");
            }
            assert!(gefunden > 0 && leer > 0, "{gefunden} gefunden, {leer} leer");
        }

        #[test]
        fn crates_zahltext_liest_ganzzahlen_wie_pythons_int() {
            let mut dice = Dice::new(0x5EED_0503);
            for runde in 0..Dice::rounds(20_000) {
                let zahl = dice.zahl() as i64;
                let ziffern = zahl.unsigned_abs().to_string();
                let mut mit_strich = String::new();
                for (stelle, ziffer) in ziffern.chars().enumerate() {
                    if stelle > 0 && dice.bis(4) == 0 {
                        mit_strich.push('_');
                    }
                    mit_strich.push(ziffer);
                }
                let vorzeichen = if zahl < 0 { "-" } else { ["", "+"][dice.bis(2) as usize] };
                let rand = [" ", "\t", "\n", ""][dice.bis(4) as usize];
                assert_eq!(Crates::<Https>::zahltext(&format!("{rand}{vorzeichen}{mit_strich}{rand}")), Some(zahl), "Runde {runde}");
                let zufall = text(&mut dice);
                if let Some(gelesen) = Crates::<Https>::zahltext(&zufall) {
                    let sauber = zufall.trim();
                    assert!(sauber.chars().all(|zeichen| zeichen.is_ascii_digit() || "+-_".contains(zeichen)), "Runde {runde}: {zufall:?} ergab {gelesen}");
                }
            }
            for grenze in ["9223372036854775808", "-9223372036854775809", "1".repeat(60).as_str()] {
                assert_eq!(Crates::<Https>::zahltext(grenze), None, "{grenze}");
            }
            assert_eq!(Crates::<Https>::zahltext("-9223372036854775808"), Some(i64::MIN));
        }

        #[test]
        fn crates_adresse_laesst_sich_verlustfrei_zurueck_dekodieren() {
            let mut dice = Dice::new(0x5EED_0504);
            for runde in 0..Dice::rounds(5_000) {
                let name = text(&mut dice);
                let adresse = Crates::<Https>::adresse(&name);
                let teil = adresse.strip_prefix("https://crates.io/api/v1/crates/").expect("Anfang");
                assert!(teil.bytes().all(|zeichen| zeichen.is_ascii_alphanumeric() || b"%_.-~/".contains(&zeichen)), "Runde {runde}: {adresse}");
                let mut roh = Vec::new();
                let mut bytes = teil.bytes();
                while let Some(zeichen) = bytes.next() {
                    if zeichen == b'%' {
                        let hex: Vec<u8> = bytes.by_ref().take(2).collect();
                        roh.push(u8::from_str_radix(std::str::from_utf8(&hex).expect("hex"), 16).expect("hex"));
                    } else {
                        roh.push(zeichen);
                    }
                }
                assert_eq!(roh, name.as_bytes(), "Runde {runde}");
            }
        }

        pub(crate) mod archiv {
            use std::{
                fs,
                path::{Component, Path, PathBuf},
            };

            use crate::{Archiv, Dice, Eintrag};

            pub(crate) fn kopf(name: &str, art: u8, groesse: usize) -> Vec<u8> {
                let mut kopf = vec![0_u8; 512];
                let name = name.as_bytes();
                kopf[..name.len().min(100)].copy_from_slice(&name[..name.len().min(100)]);
                kopf[100..108].copy_from_slice(b"0000644\0");
                kopf[124..136].copy_from_slice(format!("{groesse:011o}\0").as_bytes());
                kopf[156] = art;
                kopf[257..263].copy_from_slice(b"ustar\0");
                kopf[263..265].copy_from_slice(b"00");
                kopf[148..156].copy_from_slice(b"        ");
                let summe: usize = kopf.iter().map(|byte| usize::from(*byte)).sum();
                kopf[148..156].copy_from_slice(format!("{summe:06o}\0 ").as_bytes());
                kopf
            }

            pub(crate) fn tar(eintraege: &[(&str, u8, &[u8])]) -> Vec<u8> {
                let mut roh = Vec::new();
                for (name, art, inhalt) in eintraege {
                    roh.extend(kopf(name, *art, inhalt.len()));
                    roh.extend_from_slice(inhalt);
                    roh.resize(roh.len().div_ceil(512) * 512, 0);
                }
                roh.extend([0_u8; 1024]);
                roh
            }

            fn sicher(pfad: &Path) -> bool {
                !pfad.as_os_str().is_empty() && pfad.components().all(|teil| matches!(teil, Component::Normal(_)))
            }

            fn alles(wurzel: &Path) -> Vec<PathBuf> {
                let mut alle = Vec::new();
                let mut offen = vec![wurzel.to_path_buf()];
                while let Some(ordner) = offen.pop() {
                    for pfad in fs::read_dir(&ordner).expect("lesbar").flatten().map(|eintrag| eintrag.path()) {
                        if pfad.is_dir() {
                            offen.push(pfad.clone());
                        }
                        alle.push(pfad);
                    }
                }
                alle.sort();
                alle
            }

            #[test]
            fn liest_git_archive_mit_erweiterten_koepfen() {
                let pax = b"52 comment=0123456789abcdef0123456789abcdef01234567\n";
                let lang = format!("strecke/{}/datei.txt", "x".repeat(120));
                let langsatz = format!("path={lang}\n");
                let satz = format!("{} {langsatz}", langsatz.len() + 4);
                let roh =
                    tar(&[("pax_global_header", b'g', pax), ("strecke/", b'5', b""), ("strecke/strecke.py", b'0', b"print(1)\n"), ("PaxHeader", b'x', satz.as_bytes()), ("kurz", b'0', b"lang\n")]);
                let eintraege = Archiv::eintraege(&roh).expect("lesbar");
                assert_eq!(
                    eintraege,
                    vec![Eintrag::Ordner("strecke".into()), Eintrag::Datei("strecke/strecke.py".into(), b"print(1)\n".to_vec()), Eintrag::Datei(PathBuf::from(&lang), b"lang\n".to_vec())]
                );
                let ziel = crate::fundament::tests::ordner("archiv-git");
                assert_eq!(Archiv::auspacken(&roh, &ziel), Ok(3));
                assert_eq!(fs::read(ziel.join(&lang)).expect("Datei"), b"lang\n");
            }

            #[test]
            fn weist_pfade_ausserhalb_des_ziels_ab() {
                for name in ["../x", "a/../../x", "strecke/../../x", "..", "./", "/"] {
                    let roh = tar(&[(name, b'0', b"x")]);
                    assert!(Archiv::eintraege(&roh).is_err(), "{name}");
                }
                assert_eq!(Archiv::eintraege(&tar(&[("/etc/passwd", b'0', b"x")])), Ok(vec![Eintrag::Datei("etc/passwd".into(), b"x".to_vec())]));
                for art in *b"12346S" {
                    assert!(Archiv::eintraege(&tar(&[("verweis", art, b"")])).expect_err("abgewiesen").contains("nicht ausgepackt"));
                }
                let ziel = crate::fundament::tests::ordner("archiv-ausbruch");
                let innen = ziel.join("innen");
                fs::create_dir_all(&innen).expect("Ordner");
                assert!(Archiv::auspacken(&tar(&[("gut", b'0', b"x"), ("../boese", b'0', b"x")]), &innen).is_err());
                assert_eq!(alles(&ziel), vec![innen]);
            }

            #[test]
            fn kaputte_koepfe_sind_fehler() {
                let gut = tar(&[("a", b'0', b"inhalt")]);
                assert!(Archiv::eintraege(&gut[..300]).is_err());
                let mut summe = gut.clone();
                summe[0] = b'b';
                assert!(Archiv::eintraege(&summe).expect_err("Prüfsumme").contains("Prüfsumme"));
                let mut gross = kopf("a", b'0', 0);
                gross[124..136].copy_from_slice(b"77777777777\0");
                assert!(Archiv::eintraege(&tar_mit(&gross)).is_err());
                assert_eq!(Archiv::eintraege(&[]), Ok(Vec::new()));
            }

            fn tar_mit(kopf: &[u8]) -> Vec<u8> {
                let mut kopf = kopf.to_vec();
                kopf[148..156].copy_from_slice(b"        ");
                let summe: usize = kopf.iter().map(|byte| usize::from(*byte)).sum();
                kopf[148..156].copy_from_slice(format!("{summe:06o}\0 ").as_bytes());
                kopf
            }

            fn zufallsname(dice: &mut Dice) -> String {
                const TEILE: &[&str] = &["a", "..", ".", "", "strecke", "ü", "x.py", "/"];
                (0..1 + dice.bis(5)).map(|_| TEILE[dice.bis(TEILE.len() as u64) as usize]).collect::<Vec<_>>().join("/")
            }

            #[test]
            fn eigenschaft_zufaellige_und_verdorbene_archive() {
                let mut dice = Dice::new(0x7a12);
                let ziel = crate::fundament::tests::ordner("archiv-zufall");
                for runde in 0..Dice::rounds(300) {
                    let zahl = dice.bis(4) as usize;
                    let namen: Vec<String> = (0..zahl).map(|_| zufallsname(&mut dice)).collect();
                    let inhalte: Vec<Vec<u8>> = (0..zahl).map(|_| (0..dice.bis(700)).map(|_| dice.bis(256) as u8).collect()).collect();
                    let arten = [b'0', b'5', b'2', b'x', b'g', 0];
                    let eintraege: Vec<(&str, u8, &[u8])> = namen.iter().zip(&inhalte).map(|(name, inhalt)| (name.as_str(), arten[dice.bis(arten.len() as u64) as usize], inhalt.as_slice())).collect();
                    let mut roh = tar(&eintraege);
                    match dice.bis(4) {
                        0 => roh.truncate(dice.bis(roh.len() as u64 + 1) as usize),
                        1 => {
                            for _ in 0..1 + dice.bis(8) {
                                let stelle = dice.bis(roh.len() as u64) as usize;
                                roh[stelle] = dice.bis(256) as u8;
                            }
                        }
                        2 => roh = (0..dice.bis(2048)).map(|_| dice.bis(256) as u8).collect(),
                        _ => {}
                    }
                    if let Ok(eintraege) = Archiv::eintraege(&roh) {
                        for eintrag in &eintraege {
                            let (Eintrag::Datei(pfad, _) | Eintrag::Ordner(pfad)) = eintrag;
                            assert!(sicher(pfad), "Runde {runde}: {}", pfad.display());
                        }
                    }
                    let innen = ziel.join(format!("r{runde}"));
                    fs::create_dir_all(&innen).expect("Ordner");
                    let _ = Archiv::auspacken(&roh, &innen);
                    assert!(alles(&ziel).iter().all(|pfad| pfad.starts_with(&ziel)), "Runde {runde}");
                    fs::remove_dir_all(&innen).expect("aufräumen");
                }
                assert!(alles(&ziel).is_empty());
            }
        }
    }
}
