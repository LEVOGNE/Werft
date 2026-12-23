use std::{
    collections::{BTreeMap, HashMap},
    ffi::OsStr,
    fmt::Write as _,
    fs,
    io::{self, Write as _},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::http::StatusCode;
use rusqlite::{Connection, Transaction, TransactionBehavior};
use webauthn_rs::prelude::{AuthenticationResult, Passkey, Url, Uuid};

use crate::fundament::*;
use crate::leser::*;

#[derive(Clone)]
pub(crate) struct Database {
    pub(crate) path: PathBuf,
}

impl Database {
    pub(crate) const MIGRATIONS: &'static [&'static str] = &[concat!(
        "CREATE TABLE tenant (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);",
        " CREATE TABLE account (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenant(id), email TEXT NOT NULL UNIQUE COLLATE NOCASE,",
        " name TEXT NOT NULL, role TEXT NOT NULL CHECK (role IN ('admin', 'user')), password TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,",
        " created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);",
        " CREATE INDEX account_tenant ON account (tenant_id);",
        " CREATE TABLE session (id TEXT PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES account(id) ON DELETE CASCADE, expires INTEGER NOT NULL);",
        " CREATE INDEX session_account ON session (account_id)"
    )];

    pub(crate) fn connect(&self) -> rusqlite::Result<Connection> {
        let connection = Connection::open(&self.path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.execute_batch("PRAGMA foreign_keys = ON; PRAGMA synchronous = NORMAL;")?;
        Ok(connection)
    }

    pub(crate) fn migrate(&self) -> Result<(), String> {
        let mut connection = self.connect().map_err(|e| format!("Datenbank nicht verfügbar: {e}"))?;
        connection.execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);").map_err(|e| format!("Datenbank nicht verfügbar: {e}"))?;
        let current = connection.query_row("SELECT COALESCE(MAX(version), 0) FROM schema_version", [], |row| row.get::<_, i64>(0)).map_err(|e| format!("Schema-Version nicht lesbar: {e}"))? as usize;
        if current > Self::MIGRATIONS.len() {
            return Err(format!("Datenbank ist auf Version {current}, der Code kennt nur {}.", Self::MIGRATIONS.len()));
        }
        for (index, sql) in Self::MIGRATIONS.iter().enumerate().skip(current) {
            let version = index + 1;
            let failed = |e: rusqlite::Error| format!("Migration {version} fehlgeschlagen: {e}");
            let transaction = connection.transaction().map_err(failed)?;
            transaction.execute_batch(sql).map_err(failed)?;
            transaction.execute("INSERT INTO schema_version (version) VALUES (?1)", [version as i64]).map_err(failed)?;
            transaction.commit().map_err(failed)?;
            Self::log("migration", &[("version", &version.to_string())]);
        }
        Ok(())
    }

    pub(crate) fn transaction(connection: &Connection) -> rusqlite::Result<Transaction<'_>> {
        Transaction::new_unchecked(connection, TransactionBehavior::Immediate)
    }

    pub(crate) async fn run<T, F>(&self, work: F) -> Result<T, Problem>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> rusqlite::Result<T> + Send + 'static,
    {
        let database = self.clone();
        tokio::task::spawn_blocking(move || database.connect().and_then(|connection| work(&connection))).await.map_err(|_| Problem::internal())?.map_err(|error| match error {
            rusqlite::Error::SqliteFailure(failure, _) if failure.code == rusqlite::ErrorCode::ConstraintViolation => {
                let unique = matches!(failure.extended_code, rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE | rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY);
                Problem::new(StatusCode::CONFLICT, "conflict", if unique { "Existiert bereits." } else { "Passt nicht zu vorhandenen Daten." })
            }
            _ => Problem::internal(),
        })
    }

    pub(crate) async fn healthy(&self) -> bool {
        self.run(|connection| connection.query_row("SELECT 1", [], |_| Ok(()))).await.is_ok()
    }
}

pub(crate) struct Tafelspeicher;

impl Tafelspeicher {
    pub(crate) fn aendern(datei: &Path, daten: &mut Vec<(String, JsonWert)>, recht: Option<u32>, wie: impl FnOnce(&mut Vec<(String, JsonWert)>) -> bool) -> io::Result<()> {
        let sperre = fs::OpenOptions::new().write(true).create(true).truncate(true).open(datei.with_extension("lock"))?;
        sperre.lock()?;
        let frisch = Self::frisch(datei, daten);
        *daten = frisch;
        if !wie(daten) {
            return Ok(());
        }
        JsonSchreiber::DATEI.ablegen_mit(datei, &JsonWert::Tafel(daten.clone()), recht)
    }

    pub(crate) fn frisch(datei: &Path, daten: &[(String, JsonWert)]) -> Vec<(String, JsonWert)> {
        match fs::read(datei) {
            Err(fehler) if fehler.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(fehler) => {
                Self::log("unlesbar", &[("datei", &datei.to_string_lossy()), ("grund", &fehler.to_string()), ("ergebnis", "Stand im Speicher benutzt")]);
                daten.to_vec()
            }
            Ok(roh) => match JsonLeser::lesen(&roh) {
                Ok(JsonWert::Tafel(paare)) => paare,
                _ => {
                    Self::log("unlesbar", &[("datei", &datei.to_string_lossy()), ("ergebnis", "Stand im Speicher benutzt")]);
                    daten.to_vec()
                }
            },
        }
    }

    pub(crate) fn setzen(daten: &mut Vec<(String, JsonWert)>, kennung: &str, eintrag: JsonWert) -> bool {
        match daten.iter_mut().find(|(name, _)| name == kennung) {
            Some(paar) => paar.1 = eintrag,
            None => daten.push((kennung.to_owned(), eintrag)),
        }
        true
    }

    pub(crate) fn streichen(daten: &mut Vec<(String, JsonWert)>, kennung: &str) -> bool {
        let Some(stelle) = daten.iter().position(|(name, _)| name == kennung) else {
            return false;
        };
        daten.remove(stelle);
        true
    }
}

pub(crate) struct Zustand {
    pub(crate) datei: PathBuf,
    pub(crate) daten: Vec<(String, JsonWert)>,
}

#[cfg_attr(not(test), expect(dead_code))]
impl Zustand {
    pub(crate) fn laden() -> Self {
        Self::oeffnen(Ort::fest(Ort::ZUSTAND))
    }

    pub(crate) fn oeffnen(datei: &Path) -> Self {
        Self { datei: datei.to_path_buf(), daten: JsonLeser::datei_tafel::<Self>(datei).unwrap_or_default() }
    }

    pub(crate) fn projekt(&self, kennung: &str) -> Vec<(String, JsonWert)> {
        match self.daten.iter().find(|(name, _)| name == kennung) {
            Some((_, JsonWert::Tafel(paare))) => paare.clone(),
            _ => Vec::new(),
        }
    }

    pub(crate) fn frisch(&self, kennung: &str) -> Vec<(String, JsonWert)> {
        match Tafelspeicher::frisch(&self.datei, &self.daten).into_iter().find(|(name, _)| name == kennung) {
            Some((_, JsonWert::Tafel(paare))) => paare,
            _ => Vec::new(),
        }
    }

    pub(crate) fn setzen(&mut self, kennung: &str, eintrag: JsonWert) -> io::Result<()> {
        Tafelspeicher::aendern(&self.datei, &mut self.daten, None, |frisch| Tafelspeicher::setzen(frisch, kennung, eintrag))
    }

    pub(crate) fn streichen(&mut self, kennung: &str) -> io::Result<()> {
        Tafelspeicher::aendern(&self.datei, &mut self.daten, None, |frisch| Tafelspeicher::streichen(frisch, kennung))
    }
}

pub(crate) struct Passkeys {
    pub(crate) datei: PathBuf,
}

impl Part for Passkeys {
    type Level = Tier<2>;
    const NAME: &'static str = "Passkeys";
    const RULES: &'static [Rule<Self>] = &[Rule { text: "Die Datei der Passkeys liegt in einem Ordner", holds: |passkeys| passkeys.datei.parent().is_some_and(Path::is_dir) }];
}

impl Storage for Passkeys {}

impl Passkeys {
    pub(crate) const CODE_FRIST: f64 = 600.0;
    pub(crate) const CODE_LAENGE: usize = 10;
    const ZEICHEN: &'static [u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const GRENZE: usize = 32;
    const RECHT: u32 = 0o600;

    pub(crate) fn an(datei: &Path) -> Self {
        Self { datei: datei.to_path_buf() }
    }

    fn tafel(&self) -> Vec<(String, JsonWert)> {
        Tafelspeicher::frisch(&self.datei, &[])
    }

    fn liste<'a>(tafel: &'a [(String, JsonWert)], name: &str) -> &'a [JsonWert] {
        match tafel.iter().find(|(vorhanden, _)| vorhanden == name) {
            Some((_, JsonWert::Liste(liste))) => liste,
            _ => &[],
        }
    }

    fn zahl(wert: Option<&JsonWert>) -> Option<f64> {
        match wert {
            Some(JsonWert::Komma(zahl)) => Some(*zahl),
            Some(JsonWert::Ganz(text)) => text.parse().ok(),
            _ => None,
        }
    }

    fn gueltig(eintrag: &JsonWert, jetzt: f64) -> bool {
        Self::zahl(eintrag.feld("bis")).is_some_and(|bis| bis > jetzt)
    }

    pub(crate) fn normal(eingabe: &str) -> String {
        eingabe.chars().filter(|zeichen| zeichen.is_ascii_alphanumeric()).map(|zeichen| zeichen.to_ascii_uppercase()).collect()
    }

    pub(crate) fn anzeige(code: &str) -> String {
        let (vorn, hinten) = code.split_at(code.len() / 2);
        format!("{vorn}-{hinten}")
    }

    pub(crate) fn anzahl(&self) -> usize {
        Self::liste(&self.tafel(), "passkeys").len()
    }

    pub(crate) fn nutzer(&self) -> Option<Uuid> {
        match self.tafel().iter().find(|(name, _)| name == "nutzer") {
            Some((_, JsonWert::Text(text))) => Uuid::parse_str(text).ok(),
            _ => None,
        }
    }

    pub(crate) fn alle(&self) -> Vec<Passkey> {
        let tafel = self.tafel();
        Self::liste(&tafel, "passkeys")
            .iter()
            .filter_map(|eintrag| match eintrag.feld("daten") {
                Some(JsonWert::Text(text)) => match serde_json::from_str::<Passkey>(text) {
                    Ok(passkey) => Some(passkey),
                    Err(fehler) => {
                        Self::log("unlesbar", &[("datei", &self.datei.to_string_lossy()), ("grund", &fehler.to_string()), ("ergebnis", "Passkey übersprungen")]);
                        None
                    }
                },
                _ => None,
            })
            .collect()
    }

    pub(crate) fn ausstellen(&self, jetzt: f64) -> io::Result<String> {
        let zufall = Secret::random(Self::CODE_LAENGE).ok_or_else(|| io::Error::other("Kein Zufall verfügbar"))?;
        let code: String = zufall.iter().map(|byte| char::from(Self::ZEICHEN[usize::from(byte & 31)])).collect();
        let eintrag = JsonWert::Tafel(vec![("hash".into(), JsonWert::Text(Secret::digest(&code))), ("bis".into(), JsonWert::Komma(jetzt + Self::CODE_FRIST))]);
        let mut daten = Vec::new();
        Tafelspeicher::aendern(&self.datei, &mut daten, Some(Self::RECHT), |frisch| Tafelspeicher::setzen(frisch, "codes", JsonWert::Liste(vec![eintrag])))?;
        Self::log("code_ausgestellt", &[("gueltig_sekunden", &Self::CODE_FRIST.to_string())]);
        Ok(code)
    }

    pub(crate) fn verbrauchen(&self, eingabe: &str, jetzt: f64) -> io::Result<bool> {
        let hash = Secret::digest(&Self::normal(eingabe));
        let mut treffer = false;
        let mut daten = Vec::new();
        Tafelspeicher::aendern(&self.datei, &mut daten, Some(Self::RECHT), |frisch| {
            let offen = Self::liste(frisch, "codes");
            let uebrig: Vec<JsonWert> = offen.iter().filter(|eintrag| Self::gueltig(eintrag, jetzt)).cloned().collect();
            let stelle = uebrig.iter().position(|eintrag| matches!(eintrag.feld("hash"), Some(JsonWert::Text(vorhanden)) if Secret::equal(vorhanden.as_bytes(), hash.as_bytes())));
            treffer = stelle.is_some();
            let neu: Vec<JsonWert> = uebrig.into_iter().enumerate().filter(|(nummer, _)| Some(*nummer) != stelle).map(|(_, eintrag)| eintrag).collect();
            if neu.len() == offen.len() {
                return false;
            }
            Tafelspeicher::setzen(frisch, "codes", JsonWert::Liste(neu))
        })?;
        Ok(treffer)
    }

    pub(crate) fn hinzufuegen(&self, nutzer: Uuid, name: &str, passkey: &Passkey, jetzt: f64) -> io::Result<usize> {
        let daten = serde_json::to_string(passkey).map_err(io::Error::other)?;
        let eintrag = JsonWert::Tafel(vec![("name".into(), JsonWert::Text(name.to_owned())), ("seit".into(), JsonWert::Komma(jetzt)), ("daten".into(), JsonWert::Text(daten))]);
        let mut anzahl = 0;
        let mut tafel = Vec::new();
        Tafelspeicher::aendern(&self.datei, &mut tafel, Some(Self::RECHT), |frisch| {
            let mut liste = Self::liste(frisch, "passkeys").to_vec();
            if liste.len() >= Self::GRENZE {
                return false;
            }
            liste.push(eintrag);
            anzahl = liste.len();
            if !frisch.iter().any(|(vorhanden, _)| vorhanden == "nutzer") {
                Tafelspeicher::setzen(frisch, "nutzer", JsonWert::Text(nutzer.to_string()));
            }
            Tafelspeicher::setzen(frisch, "passkeys", JsonWert::Liste(liste))
        })?;
        if anzahl == 0 {
            return Err(io::Error::other(format!("Höchstens {} Passkeys", Self::GRENZE)));
        }
        Ok(anzahl)
    }

    pub(crate) fn erneuern(&self, ergebnis: &AuthenticationResult) -> io::Result<bool> {
        let mut geaendert = false;
        let mut tafel = Vec::new();
        Tafelspeicher::aendern(&self.datei, &mut tafel, Some(Self::RECHT), |frisch| {
            let mut liste = Self::liste(frisch, "passkeys").to_vec();
            for eintrag in &mut liste {
                let Some(JsonWert::Text(text)) = eintrag.feld("daten") else { continue };
                let Ok(mut passkey) = serde_json::from_str::<Passkey>(text) else { continue };
                if passkey.update_credential(ergebnis) != Some(true) {
                    continue;
                }
                let Ok(daten) = serde_json::to_string(&passkey) else { continue };
                eintrag.setzen("daten", JsonWert::Text(daten));
                geaendert = true;
            }
            geaendert && Tafelspeicher::setzen(frisch, "passkeys", JsonWert::Liste(liste))
        })?;
        Ok(geaendert)
    }
}

pub(crate) struct VapidSchluessel {
    pub(crate) datei: PathBuf,
}

impl Part for VapidSchluessel {
    type Level = Tier<2>;
    const NAME: &'static str = "VapidSchluessel";
    const RULES: &'static [Rule<Self>] = &[Rule { text: "Die Datei des VAPID-Schlüssels liegt in einem Ordner", holds: |schluessel| schluessel.datei.parent().is_some_and(Path::is_dir) }];
}

impl Storage for VapidSchluessel {}

impl VapidSchluessel {
    const RECHT: u32 = 0o600;

    pub(crate) fn an(datei: &Path) -> Self {
        Self { datei: datei.to_path_buf() }
    }

    pub(crate) fn privat(&self) -> Option<String> {
        let tafel = Tafelspeicher::frisch(&self.datei, &[]);
        let Some((_, JsonWert::Text(privat))) = tafel.iter().find(|(name, _)| name == "privat") else { return None };
        Vapid::oeffentlich(privat).ok()?;
        Log::verbergen(privat);
        Some(privat.clone())
    }

    pub(crate) fn oeffentlich(&self) -> Option<String> {
        Vapid::oeffentlich(&self.privat()?).ok()
    }

    pub(crate) fn sicherstellen(&self, jetzt: f64) -> io::Result<bool> {
        if self.datei.exists() && self.privat().is_none() {
            return Err(io::Error::other("Der vorhandene VAPID-Schlüssel ist unlesbar, nichts wurde überschrieben"));
        }
        let (mut neu, mut grund) = (false, None);
        let mut tafel = Vec::new();
        Tafelspeicher::aendern(&self.datei, &mut tafel, Some(Self::RECHT), |frisch| {
            if frisch.iter().any(|(name, _)| name == "privat") {
                return false;
            }
            match Vapid::erzeugen() {
                Ok(privat) => {
                    Log::verbergen(&privat);
                    Tafelspeicher::setzen(frisch, "privat", JsonWert::Text(privat));
                    neu = Tafelspeicher::setzen(frisch, "seit", JsonWert::Komma(jetzt));
                    true
                }
                Err(fehler) => {
                    grund = Some(fehler);
                    false
                }
            }
        })?;
        if let Some(grund) = grund {
            return Err(io::Error::other(grund));
        }
        if neu {
            Self::log("erzeugt", &[("datei", &self.datei.to_string_lossy()), ("ergebnis", "VAPID-Schlüsselpaar angelegt")]);
        }
        Ok(neu)
    }
}

pub(crate) struct Abo {
    pub(crate) geraet: String,
    pub(crate) name: String,
    pub(crate) endpoint: String,
    pub(crate) p256dh: String,
    pub(crate) auth: String,
    pub(crate) seit: f64,
}

impl Part for Abo {
    type Level = Tier<2>;
    const NAME: &'static str = "Abo";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Der Endpunkt ist eine https-Adresse einer öffentlichen Push-Stelle", holds: |abo| Abo::endpunkt_passt(&abo.endpoint) },
        Rule {
            text: "Das Gerät hat einen unkomprimierten P-256-Schlüssel",
            holds: |abo| Secret::entbase64url(&abo.p256dh).is_some_and(|schluessel| schluessel.len() == Abo::SCHLUESSEL && schluessel[0] == 4),
        },
        Rule { text: "Das Geheimnis der Anmeldung hat 16 Bytes", holds: |abo| Secret::entbase64url(&abo.auth).is_some_and(|geheimnis| geheimnis.len() == Abo::GEHEIMNIS) },
        Rule { text: "Die Gerätekennung gehört zum Endpunkt", holds: |abo| abo.geraet == Abo::kennung(&abo.endpoint) },
        Rule { text: "Der Gerätename ist 1 bis 40 Zeichen lang", holds: |abo| (1..=Abo::NAME).contains(&abo.name.chars().count()) },
    ];
}

impl Storage for Abo {}

impl Abo {
    pub(crate) const ENDPUNKT: usize = 2_048;
    pub(crate) const NAME: usize = 40;
    pub(crate) const STANDARDNAME: &'static str = "Gerät";
    const SCHLUESSEL: usize = 65;
    const GEHEIMNIS: usize = 16;
    const PRIVAT: &'static [&'static str] = &[".local", ".localhost", ".internal", ".lan", ".home.arpa", ".intranet"];

    pub(crate) fn kennung(endpoint: &str) -> String {
        Secret::digest(endpoint).chars().take(16).collect()
    }

    pub(crate) fn endpunkt_passt(endpoint: &str) -> bool {
        if endpoint.len() > Self::ENDPUNKT || endpoint.chars().any(char::is_control) {
            return false;
        }
        let Ok(adresse) = Url::parse(endpoint) else { return false };
        let Some(rechner) = adresse.domain().map(str::to_ascii_lowercase) else { return false };
        adresse.scheme() == "https"
            && adresse.username().is_empty()
            && adresse.password().is_none()
            && adresse.port().is_none()
            && adresse.fragment().is_none()
            && rechner.contains('.')
            && !rechner.ends_with('.')
            && !Self::PRIVAT.iter().any(|ende| rechner.ends_with(ende))
    }

    pub(crate) fn text(daten: &JsonWert, name: &str) -> String {
        match daten.feld(name) {
            Some(JsonWert::Text(text)) => text.clone(),
            _ => String::new(),
        }
    }

    pub(crate) fn lesen(daten: &JsonWert, jetzt: f64) -> Result<Self, Vec<&'static str>> {
        let schluessel = daten.feld("keys").cloned().unwrap_or(JsonWert::Nichts);
        let endpoint = Self::text(daten, "endpoint");
        let name: String = Self::text(daten, "name").trim().chars().filter(|zeichen| !zeichen.is_control()).take(Self::NAME).collect();
        let abo = Self {
            geraet: Self::kennung(&endpoint),
            name: if name.is_empty() { Self::STANDARDNAME.to_owned() } else { name },
            endpoint,
            p256dh: Self::text(&schluessel, "p256dh"),
            auth: Self::text(&schluessel, "auth"),
            seit: jetzt,
        };
        let gebrochen = abo.broken();
        if gebrochen.is_empty() { Ok(abo) } else { Err(gebrochen) }
    }

    pub(crate) fn eintrag(&self) -> JsonWert {
        let text = |wert: &str| JsonWert::Text(wert.to_owned());
        JsonWert::Tafel(vec![
            ("geraet".into(), text(&self.geraet)),
            ("name".into(), text(&self.name)),
            ("endpoint".into(), text(&self.endpoint)),
            ("p256dh".into(), text(&self.p256dh)),
            ("auth".into(), text(&self.auth)),
            ("seit".into(), JsonWert::Komma(self.seit)),
        ])
    }

    pub(crate) fn aus_eintrag(eintrag: &JsonWert) -> Option<Self> {
        let seit = match eintrag.feld("seit") {
            Some(JsonWert::Komma(zeit)) => *zeit,
            Some(JsonWert::Ganz(ziffern)) => ziffern.parse().ok()?,
            _ => 0.0,
        };
        let abo = Self {
            geraet: Self::text(eintrag, "geraet"),
            name: Self::text(eintrag, "name"),
            endpoint: Self::text(eintrag, "endpoint"),
            p256dh: Self::text(eintrag, "p256dh"),
            auth: Self::text(eintrag, "auth"),
            seit,
        };
        abo.broken().is_empty().then_some(abo)
    }

    pub(crate) fn rechner(&self) -> String {
        Url::parse(&self.endpoint).ok().and_then(|adresse| adresse.domain().map(str::to_owned)).unwrap_or_default()
    }
}

pub(crate) struct Abos {
    pub(crate) datei: PathBuf,
}

impl Part for Abos {
    type Level = Tier<2>;
    const NAME: &'static str = "Abos";
    const RULES: &'static [Rule<Self>] = &[Rule { text: "Die Datei der Abos liegt in einem Ordner", holds: |abos| abos.datei.parent().is_some_and(Path::is_dir) }];
}

impl Storage for Abos {}

impl Abos {
    pub(crate) const GRENZE: usize = 32;
    const RECHT: u32 = 0o600;

    pub(crate) fn an(datei: &Path) -> Self {
        Self { datei: datei.to_path_buf() }
    }

    fn liste(tafel: &[(String, JsonWert)]) -> &[JsonWert] {
        match tafel.iter().find(|(name, _)| name == "abos") {
            Some((_, JsonWert::Liste(liste))) => liste,
            _ => &[],
        }
    }

    fn kennung(eintrag: &JsonWert, geraet: &str) -> bool {
        matches!(eintrag.feld("geraet"), Some(JsonWert::Text(vorhanden)) if vorhanden == geraet)
    }

    pub(crate) fn alle(&self) -> Vec<Abo> {
        let tafel = Tafelspeicher::frisch(&self.datei, &[]);
        Self::liste(&tafel)
            .iter()
            .filter_map(|eintrag| {
                let abo = Abo::aus_eintrag(eintrag);
                if abo.is_none() {
                    Self::log("unlesbar", &[("datei", &self.datei.to_string_lossy()), ("ergebnis", "Abo übersprungen")]);
                }
                abo
            })
            .collect()
    }

    pub(crate) fn anzahl(&self) -> usize {
        Self::liste(&Tafelspeicher::frisch(&self.datei, &[])).len()
    }

    pub(crate) fn abonnieren(&self, abo: &Abo) -> io::Result<usize> {
        let gebrochen = abo.broken();
        if !gebrochen.is_empty() {
            return Err(io::Error::other(gebrochen.join("; ")));
        }
        let eintrag = abo.eintrag();
        let mut anzahl = None;
        let mut tafel = Vec::new();
        Tafelspeicher::aendern(&self.datei, &mut tafel, Some(Self::RECHT), |frisch| {
            let mut liste = Self::liste(frisch).to_vec();
            match liste.iter().position(|vorhanden| Self::kennung(vorhanden, &abo.geraet)) {
                Some(stelle) => liste[stelle] = eintrag.clone(),
                None if liste.len() >= Self::GRENZE => return false,
                None => liste.push(eintrag.clone()),
            }
            anzahl = Some(liste.len());
            Tafelspeicher::setzen(frisch, "abos", JsonWert::Liste(liste))
        })?;
        let anzahl = anzahl.ok_or_else(|| io::Error::other(format!("Höchstens {} Geräte", Self::GRENZE)))?;
        Self::log("abonniert", &[("geraet", &abo.geraet), ("rechner", &abo.rechner()), ("anzahl", &anzahl.to_string())]);
        Ok(anzahl)
    }

    pub(crate) fn entfernen(&self, geraete: &[String]) -> io::Result<usize> {
        let mut entfernt = 0;
        let mut tafel = Vec::new();
        Tafelspeicher::aendern(&self.datei, &mut tafel, Some(Self::RECHT), |frisch| {
            let liste = Self::liste(frisch);
            let uebrig: Vec<JsonWert> = liste.iter().filter(|eintrag| !geraete.iter().any(|geraet| Self::kennung(eintrag, geraet))).cloned().collect();
            entfernt = liste.len() - uebrig.len();
            entfernt > 0 && Tafelspeicher::setzen(frisch, "abos", JsonWert::Liste(uebrig))
        })?;
        for geraet in geraete.iter().take(entfernt.min(Self::GRENZE)) {
            Self::log("entfernt", &[("geraet", geraet)]);
        }
        Ok(entfernt)
    }

    pub(crate) fn abmelden(&self, endpoint: &str) -> io::Result<bool> {
        Ok(self.entfernen(&[Abo::kennung(endpoint)])? > 0)
    }
}

#[derive(Clone)]
pub(crate) struct Tagebuch {
    pub(crate) ziel: Option<PathBuf>,
    pub(crate) quellen: Vec<PathBuf>,
}

impl Tagebuch {
    pub(crate) const LESEN: usize = 400;
    pub(crate) const KUERZE: usize = 4_000;

    pub(crate) fn fuer(ort: &Ort) -> Self {
        Self { ziel: ort.tagebuch().map(Path::to_path_buf), quellen: Ort::TAGEBUECHER.iter().map(|(_, datei)| PathBuf::from(datei)).collect() }
    }

    pub(crate) fn schreiben(&self, art: &str, text: &str, projekt: &str) -> io::Result<()> {
        self.eintragen(Uhr::jetzt(), art, text, projekt)
    }

    pub(crate) fn eintragen(&self, zeit: f64, art: &str, text: &str, projekt: &str) -> io::Result<()> {
        let Some(ziel) = &self.ziel else {
            Self::log("ohne_tagebuch", &[("art", art), ("text", text)]);
            return Ok(());
        };
        JsonSchreiber::anhaengen(ziel, &Self::zeile(zeit, art, text, projekt))
    }

    pub(crate) fn zeile(zeit: f64, art: &str, text: &str, projekt: &str) -> JsonWert {
        let geschwaerzt = Log::schwaerzen(text);
        let paare = [
            ("zeit", JsonWert::Komma(zeit)),
            ("art", JsonWert::Text(art.to_owned())),
            ("projekt", JsonWert::Text(projekt.to_owned())),
            ("text", JsonWert::Text(Self::kuerzen(&geschwaerzt).to_owned())),
        ];
        JsonWert::Tafel(paare.into_iter().map(|(name, wert)| (name.to_owned(), wert)).collect())
    }

    pub(crate) fn kuerzen(text: &str) -> &str {
        text.char_indices().nth(Self::KUERZE).map_or(text, |(stelle, _)| &text[..stelle])
    }

    pub(crate) fn lesen(&self, anzahl: usize, arten: Option<&[&str]>) -> Vec<JsonWert> {
        let mut eintraege = Vec::new();
        for datei in &self.quellen {
            let Ok(roh) = fs::read(datei) else { continue };
            let text = String::from_utf8_lossy(&roh);
            let zeilen = Self::zeilen(&text);
            for zeile in &zeilen[zeilen.len().saturating_sub(Self::LESEN)..] {
                let Ok(eintrag @ JsonWert::Tafel(_)) = JsonLeser::lesen(zeile.as_bytes()) else { continue };
                if arten.is_none_or(|arten| matches!(Self::feld(&eintrag, "art"), Some(JsonWert::Text(art)) if arten.contains(&art.as_str()))) {
                    eintraege.push(eintrag);
                }
            }
        }
        eintraege.sort_by(|links, rechts| Self::zeit(links).total_cmp(&Self::zeit(rechts)));
        if anzahl > 0 {
            eintraege.drain(..eintraege.len().saturating_sub(anzahl));
        }
        eintraege
    }

    pub(crate) fn zeilen(text: &str) -> Vec<&str> {
        Zeilenvergleich::zeilen(text)
    }

    pub(crate) fn feld<'a>(eintrag: &'a JsonWert, name: &str) -> Option<&'a JsonWert> {
        eintrag.feld(name)
    }

    pub(crate) fn zeit(eintrag: &JsonWert) -> f64 {
        match Self::feld(eintrag, "zeit") {
            Some(JsonWert::Komma(zeit)) => *zeit,
            Some(JsonWert::Ganz(ziffern)) => ziffern.parse().unwrap_or(0.0),
            Some(JsonWert::Wahrheit(wahr)) => f64::from(u8::from(*wahr)),
            _ => 0.0,
        }
    }
}

pub(crate) struct Briefkasten {
    pub(crate) ordner: PathBuf,
}

impl Briefkasten {
    pub(crate) const ENDUNG: &'static [u8] = b".json";
    pub(crate) const NANOREST: u64 = 1_000_000;
    pub(crate) const VERSUCHE: u64 = 1_000;

    pub(crate) fn neu(ordner: impl Into<PathBuf>) -> Self {
        Self { ordner: ordner.into() }
    }

    pub(crate) fn einwerfen(&self, daten: &JsonWert) -> io::Result<PathBuf> {
        self.einwerfen_um(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default(), daten)
    }

    pub(crate) fn einwerfen_um(&self, zeit: Duration, daten: &JsonWert) -> io::Result<PathBuf> {
        let text = JsonSchreiber::ZEILE.text(daten);
        let stempel = Uhr::stempel(i64::try_from(zeit.as_secs()).unwrap_or(i64::MAX));
        let rest = u64::from(zeit.subsec_nanos()) % Self::NANOREST;
        for versuch in 0..Self::VERSUCHE {
            let name = format!("{stempel}-{}-{}.json", std::process::id(), (rest + versuch) % Self::NANOREST);
            let zwischen = self.ordner.join(format!(".{name}"));
            let mut datei = match fs::OpenOptions::new().write(true).create_new(true).open(&zwischen) {
                Err(fehler) if fehler.kind() == io::ErrorKind::AlreadyExists => continue,
                anders => anders?,
            };
            let ziel = self.ordner.join(&name);
            let ergebnis = datei.write_all(text.as_bytes()).and_then(|()| datei.sync_all()).and_then(|()| fs::hard_link(&zwischen, &ziel));
            drop(datei);
            if let Err(fehler) = fs::remove_file(&zwischen) {
                Self::log("zwischendatei_bleibt", &[("datei", &zwischen.to_string_lossy()), ("grund", &fehler.to_string())]);
            }
            match ergebnis {
                Ok(()) => return Ok(ziel),
                Err(fehler) if fehler.kind() == io::ErrorKind::AlreadyExists => {}
                Err(fehler) => return Err(fehler),
            }
        }
        Err(io::Error::new(io::ErrorKind::AlreadyExists, "kein freier Briefname"))
    }

    pub(crate) fn briefe(&self) -> io::Result<Vec<Brief>> {
        let eintraege = match fs::read_dir(&self.ordner) {
            Err(fehler) if fehler.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            anders => anders?,
        };
        let mut namen = Vec::new();
        for eintrag in eintraege {
            let name = eintrag?.file_name();
            if Self::sichtbar(&name) {
                namen.push(name);
            }
        }
        namen.sort();
        Ok(namen.into_iter().map(|name| Brief::lesen(self.ordner.join(name))).collect())
    }

    pub(crate) fn sichtbar(name: &OsStr) -> bool {
        let roh = name.as_bytes();
        !roh.starts_with(b".") && roh.ends_with(Self::ENDUNG)
    }
}

pub(crate) struct Brief {
    pub(crate) pfad: PathBuf,
    pub(crate) inhalt: Result<Vec<(String, JsonWert)>, String>,
}

impl Brief {
    pub(crate) fn lesen(pfad: PathBuf) -> Self {
        let inhalt = match fs::read(&pfad) {
            Err(fehler) => Err(fehler.to_string()),
            Ok(roh) => match JsonLeser::lesen(&roh) {
                Ok(JsonWert::Tafel(paare)) => Ok(paare),
                Ok(_) => Err("kein JSON-Objekt".into()),
                Err(fehler) => Err(fehler),
            },
        };
        Self { pfad, inhalt }
    }

    pub(crate) fn name(&self) -> String {
        let roh = self.pfad.file_name().map(OsStr::to_string_lossy).unwrap_or_default();
        roh.chars().map(|zeichen| if zeichen.is_control() { zeichen.escape_default().collect() } else { zeichen.to_string() }).collect()
    }

    pub(crate) fn zeile(&self) -> String {
        match &self.inhalt {
            Ok(paare) => format!("{}  {}", self.name(), JsonSchreiber::ZEILE.text(&JsonWert::Tafel(paare.clone()))),
            Err(grund) => format!("{}  Lesefehler: {grund}", self.name()),
        }
    }
}

pub(crate) struct Projektliste {
    pub(crate) datei: PathBuf,
    pub(crate) daten: JsonWert,
    pub(crate) defekt: bool,
}

#[cfg_attr(not(test), expect(dead_code))]
impl Projektliste {
    pub(crate) const GRENZE: usize = 12;
    pub(crate) const CHAT: &'static str = "chat";
    pub(crate) const CHAT_BUDGET: f64 = 10.0;
    pub(crate) const GESAMT: f64 = 200.0;
    pub(crate) const GESAMT_GRENZE: f64 = 10_000.0;
    pub(crate) const ABRECHNUNG: (i64, &'static str) = (1, "00:00");
    pub(crate) const ABRECHNUNGSTAGE: std::ops::RangeInclusive<i64> = 1..=28;
    pub(crate) const KNAPP: f64 = 1e-9;
    pub(crate) const RECHT: u32 = 0o644;
    pub(crate) const KENNUNG_LAENGE: usize = 40;
    pub(crate) const NAME_LAENGE: usize = 40;
    pub(crate) const NAME_ZEICHEN: &'static str = "ÄÖÜäöüß";
    pub(crate) const TEILUNGEN: &'static [&'static str] = &["tag", "woche", "monat"];
    pub(crate) const WEGE: &'static [(&'static str, &'static str)] = &[("rust", "Rust"), ("rust-wasm", "Rust + WebAssembly"), ("python", "Python"), ("javascript", "Vanilla JS")];
    pub(crate) const UMLAUTE: &'static [(char, &'static str)] = &[('ä', "ae"), ('ö', "oe"), ('ü', "ue"), ('ß', "ss")];

    pub(crate) fn start() -> Vec<(String, JsonWert)> {
        vec![("projekte".to_owned(), JsonWert::Tafel(Vec::new())), ("chat_budget".to_owned(), JsonWert::Komma(Self::CHAT_BUDGET))]
    }

    pub(crate) fn laden() -> Self {
        Self::oeffnen(Ort::fest(Ort::PROJEKTLISTE))
    }

    pub(crate) fn oeffnen(datei: &Path) -> Self {
        let gelesen = JsonLeser::datei_tafel::<Self>(datei);
        let defekt = gelesen.is_none() && !matches!(fs::metadata(datei), Err(fehler) if fehler.kind() == io::ErrorKind::NotFound);
        Self { datei: datei.to_path_buf(), daten: JsonWert::Tafel(gelesen.unwrap_or_else(Self::start)), defekt }
    }

    pub(crate) fn projekte(&self) -> &[(String, JsonWert)] {
        match self.daten.feld("projekte") {
            Some(JsonWert::Tafel(paare)) => paare,
            _ => &[],
        }
    }

    pub(crate) fn eintrag(&self, kennung: &str) -> Option<&JsonWert> {
        self.daten.feld("projekte").and_then(|projekte| projekte.feld(kennung))
    }

    pub(crate) fn eintrag_mut(&mut self, kennung: &str) -> io::Result<&mut JsonWert> {
        self.daten
            .feld_mut("projekte")
            .and_then(|projekte| projekte.feld_mut(kennung))
            .filter(|eintrag| matches!(eintrag, JsonWert::Tafel(_)))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("Projekt fehlt: {kennung}")))
    }

    pub(crate) fn anmeldung(&self, neu: &JsonWert) -> Anmeldung {
        Anmeldung { neu: neu.clone(), kennungen: self.projekte().iter().map(|(kennung, _)| kennung.clone()).collect() }
    }

    pub(crate) fn pruefen(&self, neu: &JsonWert) -> Vec<&'static str> {
        self.anmeldung(neu).broken()
    }

    pub(crate) fn leer(zeichen: char) -> bool {
        zeichen.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&zeichen)
    }

    pub(crate) fn wort(wert: Option<&JsonWert>) -> String {
        match wert {
            None => String::new(),
            Some(JsonWert::Text(text)) => text.clone(),
            Some(JsonWert::Nichts) => "None".to_owned(),
            Some(JsonWert::Wahrheit(wahr)) => (if *wahr { "True" } else { "False" }).to_owned(),
            Some(JsonWert::Liste(eintraege)) => format!("[{}]", eintraege.iter().map(Self::darstellung).collect::<Vec<_>>().join(", ")),
            Some(JsonWert::Tafel(paare)) => {
                let mut ohne_doppelte: Vec<(&str, &JsonWert)> = Vec::with_capacity(paare.len());
                for (name, wert) in paare {
                    match ohne_doppelte.iter_mut().find(|(bekannt, _)| bekannt == name) {
                        Some(stelle) => stelle.1 = wert,
                        None => ohne_doppelte.push((name, wert)),
                    }
                }
                format!("{{{}}}", ohne_doppelte.iter().map(|(name, wert)| format!("{}: {}", Self::anfuehrung(name), Self::darstellung(wert))).collect::<Vec<_>>().join(", "))
            }
            Some(anders) => JsonSchreiber::ZEILE.text(anders),
        }
    }

    pub(crate) fn darstellung(wert: &JsonWert) -> String {
        match wert {
            JsonWert::Text(text) => Self::anfuehrung(text),
            innen => Self::wort(Some(innen)),
        }
    }

    pub(crate) fn anfuehrung(text: &str) -> String {
        let rahmen = if text.contains('\'') && !text.contains('"') { '"' } else { '\'' };
        let mut ergebnis = String::with_capacity(text.len() + 2);
        ergebnis.push(rahmen);
        for zeichen in text.chars() {
            match zeichen {
                '\\' => ergebnis.push_str("\\\\"),
                '\n' => ergebnis.push_str("\\n"),
                '\r' => ergebnis.push_str("\\r"),
                '\t' => ergebnis.push_str("\\t"),
                zeichen if zeichen == rahmen => {
                    ergebnis.push('\\');
                    ergebnis.push(zeichen);
                }
                zeichen if zeichen.is_control() => {
                    let nummer = u32::from(zeichen);
                    match nummer {
                        0..=0xff => ergebnis.push_str(&format!("\\x{nummer:02x}")),
                        _ => ergebnis.push_str(&format!("\\u{nummer:04x}")),
                    }
                }
                zeichen => ergebnis.push(zeichen),
            }
        }
        ergebnis.push(rahmen);
        ergebnis
    }

    pub(crate) fn zahl(wert: &JsonWert) -> Option<f64> {
        match wert {
            JsonWert::Wahrheit(wahr) => Some(f64::from(u8::from(*wahr))),
            JsonWert::Ganz(ziffern) => ziffern.parse().ok(),
            JsonWert::Komma(zahl) => Some(*zahl),
            JsonWert::Text(text) => Self::zahl_aus_text(text),
            JsonWert::Nichts | JsonWert::Liste(_) | JsonWert::Tafel(_) => None,
        }
    }

    pub(crate) fn zahl_aus_text(text: &str) -> Option<f64> {
        let text = text.trim_matches(char::is_whitespace);
        let roh = text.as_bytes();
        let mut klar = String::with_capacity(text.len());
        for (stelle, zeichen) in text.char_indices() {
            if zeichen != '_' {
                klar.push(zeichen);
                continue;
            }
            let vorher = stelle.checked_sub(1).and_then(|vorne| roh.get(vorne)).is_some_and(u8::is_ascii_digit);
            let nachher = roh.get(stelle + 1).is_some_and(u8::is_ascii_digit);
            if !(vorher && nachher) {
                return None;
            }
        }
        klar.parse().ok()
    }

    pub(crate) fn runden(zahl: f64) -> f64 {
        Self::runden_auf(zahl, 2)
    }

    pub(crate) fn runden_auf(zahl: f64, stellen: usize) -> f64 {
        if !zahl.is_finite() {
            return zahl;
        }
        format!("{zahl:.stellen$}").parse().unwrap_or(zahl)
    }

    pub(crate) fn betrag(wert: &JsonWert) -> Option<f64> {
        Self::zahl(wert).map(Self::runden).filter(|zahl| (1.0..=Self::GESAMT_GRENZE).contains(zahl))
    }

    pub(crate) fn slug(titel: &str) -> String {
        let mut uebersetzt = String::with_capacity(titel.len());
        for zeichen in titel.to_lowercase().chars() {
            match Self::UMLAUTE.iter().find(|(umlaut, _)| *umlaut == zeichen) {
                Some((_, ersatz)) => uebersetzt.push_str(ersatz),
                None => uebersetzt.push(zeichen),
            }
        }
        Self::kennung(&uebersetzt)
    }

    pub(crate) fn kennung(repo: &str) -> String {
        let name = repo.rsplit('/').next().unwrap_or(repo).to_lowercase();
        let mut ersetzt = String::with_capacity(name.len());
        let mut luecke = false;
        for zeichen in name.chars() {
            if Self::kennungszeichen(zeichen) {
                ersetzt.push(zeichen);
                luecke = false;
            } else if !luecke {
                ersetzt.push('-');
                luecke = true;
            }
        }
        ersetzt.trim_matches('-').chars().take(Self::KENNUNG_LAENGE).collect()
    }

    pub(crate) fn kennungszeichen(zeichen: char) -> bool {
        zeichen.is_ascii_lowercase() || zeichen.is_ascii_digit() || zeichen == '-'
    }

    pub(crate) fn kennung_passt(kennung: &str) -> bool {
        kennung.chars().next().is_some_and(|erstes| erstes != '-' && Self::kennungszeichen(erstes)) && kennung.len() <= Self::KENNUNG_LAENGE && kennung.chars().all(Self::kennungszeichen)
    }

    pub(crate) fn repo_passt(repo: &str) -> bool {
        let Some((besitzer, name)) = repo.split_once('/') else { return false };
        (1..=39).contains(&besitzer.len())
            && besitzer.bytes().all(|zeichen| zeichen.is_ascii_alphanumeric() || zeichen == b'-')
            && (1..=100).contains(&name.len())
            && name.bytes().all(|zeichen| zeichen.is_ascii_alphanumeric() || matches!(zeichen, b'.' | b'_' | b'-'))
    }

    pub(crate) fn name_passt(name: &str) -> bool {
        let buchstabe = |zeichen: char| zeichen.is_ascii_alphanumeric() || Self::NAME_ZEICHEN.contains(zeichen);
        let mut zeichen = name.chars();
        zeichen.next().is_some_and(buchstabe) && name.chars().count() <= Self::NAME_LAENGE && zeichen.all(|folgt| buchstabe(folgt) || matches!(folgt, ' ' | '.' | '_' | '-'))
    }

    pub(crate) fn budget(&self, konto: &str) -> f64 {
        if konto == Self::CHAT {
            return self.daten.feld("chat_budget").and_then(Self::zahl).unwrap_or(Self::CHAT_BUDGET);
        }
        self.eintrag(konto).and_then(|eintrag| eintrag.feld("budget")).and_then(Self::zahl).unwrap_or(0.0)
    }

    pub(crate) fn gesamt(&self) -> f64 {
        self.daten.feld("gesamt_budget").and_then(Self::zahl).unwrap_or_else(|| Self::GESAMT.max(self.reserviert(None)))
    }

    pub(crate) fn abrechnung(&self) -> (i64, String, i64) {
        let wert = self.daten.feld("abrechnung");
        let tag = match wert.and_then(|wert| wert.feld("tag")) {
            Some(JsonWert::Ganz(ziffern)) => ziffern.parse::<i64>().ok().filter(|tag| (Self::ABRECHNUNGSTAGE).contains(tag)),
            _ => None,
        };
        let uhrzeit = match wert.and_then(|wert| wert.feld("uhrzeit")) {
            Some(JsonWert::Text(uhrzeit)) => Self::uhrzeit(uhrzeit).map(|sekunde| (uhrzeit.clone(), sekunde)),
            _ => None,
        };
        match (tag, uhrzeit) {
            (Some(tag), Some((uhrzeit, sekunde))) => (tag, uhrzeit, sekunde),
            _ => (Self::ABRECHNUNG.0, Self::ABRECHNUNG.1.to_owned(), 0),
        }
    }

    pub(crate) fn uhrzeit(text: &str) -> Option<i64> {
        let text = text.strip_suffix('\n').unwrap_or(text);
        let [h1, h2, b':', m1, m2] = *text.as_bytes() else { return None };
        if ![h1, h2, m1, m2].iter().all(u8::is_ascii_digit) {
            return None;
        }
        let stunde = i64::from(h1 - b'0') * 10 + i64::from(h2 - b'0');
        let minute = i64::from(m1 - b'0') * 10 + i64::from(m2 - b'0');
        (stunde < 24 && minute < 60).then_some(stunde * 3_600 + minute * 60)
    }

    pub(crate) fn reserviert(&self, ohne: Option<&str>) -> f64 {
        Self::runden(self.projekte().iter().filter(|(kennung, _)| Some(kennung.as_str()) != ohne).map(|(_, eintrag)| eintrag.feld("budget").and_then(Self::zahl).unwrap_or(0.0)).sum())
    }

    pub(crate) fn frei(&self, ohne: Option<&str>) -> f64 {
        Self::runden((self.gesamt() - self.reserviert(ohne)).max(0.0))
    }

    pub(crate) fn passt(&self, konto: Option<&str>, betrag: f64) -> Option<String> {
        let frei = self.frei(konto);
        (betrag > frei + Self::KNAPP).then(|| format!("Im Gesamtbudget sind nur noch {frei:.2} $ frei"))
    }

    pub(crate) fn teilung(&self, konto: &str) -> &'static str {
        let gesetzt = match self.eintrag(konto).and_then(|eintrag| eintrag.feld("teilung")) {
            Some(JsonWert::Text(teilung)) => Self::TEILUNGEN.iter().find(|bekannt| **bekannt == teilung.as_str()),
            _ => None,
        };
        gesetzt.copied().unwrap_or(Self::TEILUNGEN[0])
    }

    pub(crate) fn speichern(&self) -> io::Result<()> {
        if self.defekt {
            return Err(io::Error::other("Die Projektliste ist unlesbar, gespeichert wird erst nach einer Reparatur"));
        }
        JsonSchreiber::DATEI.ablegen_mit(&self.datei, &self.daten, Some(Self::RECHT))
    }

    pub(crate) fn anlegen(&mut self, neu: &JsonWert) -> Result<String, String> {
        let gebrochen = self.pruefen(neu);
        if !gebrochen.is_empty() {
            return Err(gebrochen.join("; "));
        }
        let github = Self::wort(neu.feld("github"));
        let kennung = Self::kennung(&github);
        let mut eintrag = vec![
            ("titel".to_owned(), JsonWert::Text(Self::wort(neu.feld("titel")).trim_matches(Self::leer).to_owned())),
            ("github".to_owned(), JsonWert::Text(github)),
            ("budget".to_owned(), neu.feld("budget").and_then(Self::betrag).map_or(JsonWert::Nichts, JsonWert::Komma)),
        ];
        if let Some(gruendung) = neu.feld("gruendung") {
            eintrag.push(("gruendung".to_owned(), gruendung.clone()));
        }
        if !matches!(self.daten.feld("projekte"), Some(JsonWert::Tafel(_))) {
            self.daten.setzen("projekte", JsonWert::Tafel(Vec::new()));
        }
        if let Some(projekte) = self.daten.feld_mut("projekte") {
            projekte.setzen(&kennung, JsonWert::Tafel(eintrag));
        }
        self.speichern().map_err(|fehler| format!("Projektliste nicht gespeichert: {fehler}"))?;
        Ok(kennung)
    }

    pub(crate) fn aendern(&mut self, kennung: &str, titel: &str, budget: f64) -> io::Result<()> {
        let eintrag = self.eintrag_mut(kennung)?;
        eintrag.setzen("titel", JsonWert::Text(titel.to_owned()));
        eintrag.setzen("budget", JsonWert::Komma(budget));
        self.speichern()
    }

    pub(crate) fn streichen(&mut self, kennung: &str) -> io::Result<()> {
        if let Some(JsonWert::Tafel(projekte)) = self.daten.feld_mut("projekte") {
            projekte.retain(|(vorhanden, _)| vorhanden != kennung);
        }
        self.speichern()
    }

    pub(crate) fn budget_setzen(&mut self, konto: &str, betrag: f64, teilung: Option<&str>) -> io::Result<()> {
        if konto == Self::CHAT {
            self.daten.setzen("chat_budget", JsonWert::Komma(betrag));
        } else {
            let eintrag = self.eintrag_mut(konto)?;
            eintrag.setzen("budget", JsonWert::Komma(betrag));
            if let Some(teilung) = teilung.filter(|teilung| Self::TEILUNGEN.contains(teilung)) {
                eintrag.setzen("teilung", JsonWert::Text(teilung.to_owned()));
            }
        }
        self.speichern()
    }

    pub(crate) fn gesamt_setzen(&mut self, betrag: f64) -> io::Result<bool> {
        let alt = self.gesamt();
        let gekuerzt = betrag < alt;
        if gekuerzt && alt > 0.0 {
            let faktor = betrag / alt;
            if let Some(JsonWert::Tafel(projekte)) = self.daten.feld_mut("projekte") {
                for (_, eintrag) in projekte {
                    let vorher = eintrag.feld("budget").and_then(Self::zahl).unwrap_or(0.0);
                    eintrag.setzen("budget", JsonWert::Komma(((vorher * faktor * 100.0).trunc() / 100.0).max(1.0)));
                }
            }
        }
        self.daten.setzen("gesamt_budget", JsonWert::Komma(betrag));
        self.speichern()?;
        Ok(gekuerzt)
    }

    pub(crate) fn abrechnung_tag(tag: Option<&JsonWert>, uhrzeit: &str) -> Option<i64> {
        match tag {
            Some(JsonWert::Ganz(ziffern)) => ziffern.parse::<i64>().ok().filter(|tag| Self::ABRECHNUNGSTAGE.contains(tag)).filter(|_| Self::uhrzeit(uhrzeit).is_some()),
            _ => None,
        }
    }

    pub(crate) fn abrechnung_setzen(&mut self, tag: i64, uhrzeit: &str) -> io::Result<()> {
        self.daten.setzen("abrechnung", JsonWert::Tafel(vec![("tag".to_owned(), JsonWert::Ganz(tag.to_string())), ("uhrzeit".to_owned(), JsonWert::Text(uhrzeit.to_owned()))]));
        self.speichern()
    }

    pub(crate) fn sperren() -> MutexGuard<'static, ()> {
        static SPERRE: Mutex<()> = Mutex::new(());
        SPERRE.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(crate) struct Anmeldung {
    pub(crate) neu: JsonWert,
    pub(crate) kennungen: Vec<String>,
}

impl Part for Anmeldung {
    type Level = Tier<2>;
    const NAME: &'static str = "Anmeldung";
    const RULES: &'static [Rule<Self>] = &[
        Rule {
            text: "Für ein neues Projekt: Name aus Buchstaben, Ziffern, Leerzeichen, Punkt, Binde- und Unterstrich",
            holds: |anmeldung| anmeldung.gruendung().is_none() || Projektliste::name_passt(&anmeldung.titel()),
        },
        Rule {
            text: "Für ein neues Projekt: Weg ist Rust, Rust + WebAssembly, Python oder Vanilla JS",
            holds: |anmeldung| anmeldung.gruendung().is_none_or(|gruendung| matches!(gruendung.feld("weg"), Some(JsonWert::Text(weg)) if Projektliste::WEGE.iter().any(|(bekannt, _)| bekannt == weg))),
        },
        Rule {
            text: "Für ein neues Projekt: die Idee hat 10 bis 2000 Zeichen",
            holds: |anmeldung| {
                anmeldung
                    .gruendung()
                    .is_none_or(|gruendung| matches!(gruendung.feld("idee"), Some(JsonWert::Text(idee)) if (Anmeldung::IDEE_KURZ..=Anmeldung::IDEE_LANG).contains(&idee.chars().count())))
            },
        },
        Rule { text: "Der Name ist 2 bis 40 Zeichen lang", holds: |anmeldung| (Anmeldung::NAME_KURZ..=Projektliste::NAME_LAENGE).contains(&anmeldung.titel().chars().count()) },
        Rule { text: "Das GitHub-Repo sieht aus wie BESITZER/NAME", holds: |anmeldung| Projektliste::repo_passt(&anmeldung.github()) && Projektliste::kennung_passt(&anmeldung.kennung()) },
        Rule { text: "Das Budget liegt zwischen 1 und 10000 $", holds: |anmeldung| anmeldung.neu.feld("budget").and_then(Projektliste::betrag).is_some() },
        Rule { text: "Es gibt höchstens 12 Projekte", holds: |anmeldung| anmeldung.kennungen.len() < Projektliste::GRENZE },
        Rule { text: "Dieses Repo ist schon angemeldet", holds: |anmeldung| !anmeldung.kennungen.contains(&anmeldung.kennung()) },
    ];
}

impl Storage for Anmeldung {}

impl Anmeldung {
    pub(crate) const NAME_KURZ: usize = 2;
    pub(crate) const IDEE_KURZ: usize = 10;
    pub(crate) const IDEE_LANG: usize = 2000;

    pub(crate) fn gruendung(&self) -> Option<&JsonWert> {
        self.neu.feld("gruendung")
    }

    pub(crate) fn titel(&self) -> String {
        Projektliste::wort(self.neu.feld("titel")).trim_matches(Projektliste::leer).to_owned()
    }

    pub(crate) fn github(&self) -> String {
        Projektliste::wort(self.neu.feld("github"))
    }

    pub(crate) fn kennung(&self) -> String {
        Projektliste::kennung(&self.github())
    }
}

pub(crate) struct KiKasse {
    pub(crate) konto: String,
    pub(crate) datei: PathBuf,
    pub(crate) zeit: i64,
    pub(crate) daten: JsonWert,
    pub(crate) andere: Vec<JsonWert>,
    pub(crate) abrechnung: (i64, i64),
}

#[cfg_attr(not(test), expect(dead_code))]
impl KiKasse {
    pub(crate) const STELLEN: usize = 4;
    pub(crate) const WOCHE: i64 = 7;
    pub(crate) const TAG: &'static str = "tag";
    pub(crate) const WOCHENTEILUNG: &'static str = "woche";

    pub(crate) fn fuer(ort: &Ort, konto: &str) -> Self {
        let datei = ort.kasse();
        let andere: Vec<PathBuf> = Ort::KASSEN.iter().map(|(_, kasse)| Ort::fest(kasse)).filter(|kasse| *kasse != datei).map(Path::to_path_buf).collect();
        Self::oeffnen_nach(datei, &andere, konto, Uhr::jetzt() as i64, &Projektliste::laden())
    }

    pub(crate) fn oeffnen(datei: &Path, andere: &[PathBuf], konto: &str, zeit: i64) -> Self {
        Self::oeffnen_mit(datei, andere, konto, zeit, (1, 0))
    }

    pub(crate) fn oeffnen_nach(datei: &Path, andere: &[PathBuf], konto: &str, zeit: i64, liste: &Projektliste) -> Self {
        let (tag, _, sekunde) = liste.abrechnung();
        Self::oeffnen_mit(datei, andere, konto, zeit, (tag, sekunde))
    }

    pub(crate) fn oeffnen_mit(datei: &Path, andere: &[PathBuf], konto: &str, zeit: i64, abrechnung: (i64, i64)) -> Self {
        let mut kasse = Self { konto: konto.to_owned(), datei: datei.to_path_buf(), zeit, daten: JsonWert::Nichts, andere: Vec::new(), abrechnung };
        kasse.daten = kasse.lesen(datei);
        kasse.andere = andere.iter().map(|quelle| kasse.lesen(quelle)).collect();
        kasse
    }

    pub(crate) fn lesen(&self, datei: &Path) -> JsonWert {
        let kalender = Uhr::monattext(self.heute());
        let uebernehmen = kalender != self.monat() && self.zeitraum_beginn() <= Uhr::mitternacht(Uhr::monatsanfang(self.heute()));
        Self::laden(datei, &self.monat(), uebernehmen.then_some(kalender.as_str()))
    }

    pub(crate) fn laden(datei: &Path, monat: &str, alt: Option<&str>) -> JsonWert {
        let mut daten = JsonWert::Tafel(JsonLeser::datei_tafel::<Self>(datei).unwrap_or_default());
        if let (Some(JsonWert::Text(gelesen)), Some(alt)) = (daten.feld("monat"), alt)
            && gelesen == alt
        {
            daten.setzen("monat", JsonWert::Text(monat.to_owned()));
        }
        let passt = matches!(daten.feld("monat"), Some(JsonWert::Text(gelesen)) if gelesen == monat) && matches!(daten.feld("konten"), Some(JsonWert::Tafel(_)));
        if passt { daten } else { Self::leere_kasse(monat) }
    }

    pub(crate) fn leere_kasse(monat: &str) -> JsonWert {
        JsonWert::Tafel(vec![("monat".to_owned(), JsonWert::Text(monat.to_owned())), ("konten".to_owned(), JsonWert::Tafel(Vec::new()))])
    }

    pub(crate) fn leer() -> JsonWert {
        JsonWert::Tafel(vec![("kosten".to_owned(), JsonWert::Komma(0.0)), ("tage".to_owned(), JsonWert::Tafel(Vec::new())), ("reparaturen".to_owned(), JsonWert::Tafel(Vec::new()))])
    }

    pub(crate) fn heute(&self) -> i64 {
        Uhr::ortstag(self.zeit)
    }

    pub(crate) fn monat(&self) -> String {
        let (start, _) = self.zeitraum_tage();
        let sekunde = self.abrechnung.1;
        let (_, _, tag) = Uhr::datum(start);
        if tag == 1 && sekunde == 0 { Uhr::monattext(start) } else { format!("{}T{:02}:{:02}", Uhr::tagtext(start), sekunde / 3_600, sekunde % 3_600 / 60) }
    }

    pub(crate) fn tag(&self) -> String {
        Uhr::tagtext(self.heute())
    }

    pub(crate) fn monatsende(&self) -> i64 {
        self.zeitraum_tage().1
    }

    pub(crate) fn zeitraum_tage(&self) -> (i64, i64) {
        let (tag, sekunde) = self.abrechnung;
        let (jahr, monat, _) = Uhr::datum(self.heute());
        let mut start = Uhr::tage(jahr, monat, tag);
        if Uhr::wandzeit(start, sekunde).0 > self.zeit {
            start = Uhr::tage(jahr, monat - 1, tag);
        }
        let (jahr, monat, _) = Uhr::datum(start);
        (start, Uhr::tage(jahr, monat + 1, tag))
    }

    pub(crate) fn zeitraum_beginn(&self) -> i64 {
        Uhr::wandzeit(self.zeitraum_tage().0, self.abrechnung.1).0
    }

    pub(crate) fn zeitraum(&self) -> (String, String) {
        let (start, ende) = self.zeitraum_tage();
        (Uhr::isominute(start, self.abrechnung.1), Uhr::isominute(ende, self.abrechnung.1))
    }

    pub(crate) fn wochenstart(&self) -> i64 {
        let heute = self.heute();
        (heute - Uhr::wochentag(heute)).max(self.zeitraum_tage().0)
    }

    pub(crate) fn wochenende(&self) -> i64 {
        let start = self.wochenstart();
        (start + Self::WOCHE - Uhr::wochentag(start)).min(self.monatsende())
    }

    pub(crate) fn sperren(&self) -> io::Result<fs::File> {
        let sperre = fs::OpenOptions::new().write(true).create(true).truncate(true).open(self.datei.with_extension("lock"))?;
        sperre.lock()?;
        Ok(sperre)
    }

    pub(crate) fn speichern(&self) -> io::Result<()> {
        JsonSchreiber::KASSE.ablegen(&self.datei, &self.daten)
    }

    pub(crate) fn buchen(&mut self, betrag: f64, reparatur: bool) -> io::Result<()> {
        self.buchen_um(Uhr::jetzt() as i64, betrag, reparatur)
    }

    pub(crate) fn buchen_um(&mut self, zeit: i64, betrag: f64, reparatur: bool) -> io::Result<()> {
        self.zeit = zeit;
        let _sperre = self.sperren()?;
        self.daten = self.lesen(&self.datei);
        let heute = self.tag();
        let Some(konten) = self.daten.feld_mut("konten") else {
            return Err(io::Error::other("Kasse ohne Konten"));
        };
        if !matches!(konten.feld(&self.konto), Some(JsonWert::Tafel(_))) {
            konten.setzen(&self.konto, Self::leer());
        }
        let Some(konto) = konten.feld_mut(&self.konto) else {
            return Err(io::Error::other("Konto fehlt"));
        };
        konto.setzen("kosten", JsonWert::Komma(Projektliste::runden_auf(Self::zahl(konto.feld("kosten")) + betrag, Self::STELLEN)));
        let tage = Self::tafel(konto, "tage")?;
        tage.setzen(&heute, JsonWert::Komma(Projektliste::runden_auf(Self::zahl(tage.feld(&heute)) + betrag, Self::STELLEN)));
        if reparatur {
            let reparaturen = Self::tafel(konto, "reparaturen")?;
            let zaehler = Self::plus_eins(reparaturen.feld(&heute));
            reparaturen.setzen(&heute, zaehler);
        }
        self.speichern()
    }

    pub(crate) fn tafel<'a>(konto: &'a mut JsonWert, name: &str) -> io::Result<&'a mut JsonWert> {
        if !matches!(konto.feld(name), Some(JsonWert::Tafel(_))) {
            konto.setzen(name, JsonWert::Tafel(Vec::new()));
        }
        konto.feld_mut(name).ok_or_else(|| io::Error::other(format!("Konto ohne {name}")))
    }

    pub(crate) fn plus_eins(wert: Option<&JsonWert>) -> JsonWert {
        match wert {
            Some(JsonWert::Komma(zahl)) => JsonWert::Komma(zahl + 1.0),
            Some(JsonWert::Ganz(ziffern)) => {
                let zahl = ziffern.parse::<i64>().unwrap_or(if ziffern.starts_with('-') { i64::MIN } else { i64::MAX });
                JsonWert::Ganz(zahl.saturating_add(1).to_string())
            }
            Some(JsonWert::Wahrheit(wahr)) => JsonWert::Ganz((u8::from(*wahr) + 1).to_string()),
            _ => JsonWert::Ganz("1".to_owned()),
        }
    }

    pub(crate) fn streichen(&mut self) -> io::Result<()> {
        let _sperre = self.sperren()?;
        self.daten = self.lesen(&self.datei);
        let Some(JsonWert::Tafel(konten)) = self.daten.feld_mut("konten") else { return Ok(()) };
        let Some(stelle) = konten.iter().position(|(name, _)| *name == self.konto) else { return Ok(()) };
        if matches!(konten.remove(stelle).1, JsonWert::Nichts) {
            return Ok(());
        }
        self.speichern()
    }

    pub(crate) fn kassen(&self) -> impl Iterator<Item = &JsonWert> {
        std::iter::once(&self.daten).chain(&self.andere)
    }

    pub(crate) fn konten<'a>(&'a self, konto: &'a str) -> impl Iterator<Item = &'a JsonWert> {
        self.kassen().filter_map(move |kasse| kasse.feld("konten")?.feld(konto))
    }

    pub(crate) fn zahl(wert: Option<&JsonWert>) -> f64 {
        match wert {
            Some(JsonWert::Wahrheit(wahr)) => f64::from(u8::from(*wahr)),
            Some(JsonWert::Ganz(ziffern)) => ziffern.parse().unwrap_or(0.0),
            Some(JsonWert::Komma(zahl)) => *zahl,
            _ => 0.0,
        }
    }

    pub(crate) fn wahr(wert: &JsonWert) -> bool {
        match wert {
            JsonWert::Nichts => false,
            JsonWert::Wahrheit(wahr) => *wahr,
            JsonWert::Ganz(ziffern) => ziffern != "0",
            JsonWert::Komma(zahl) => *zahl != 0.0,
            JsonWert::Text(text) => !text.is_empty(),
            JsonWert::Liste(werte) => !werte.is_empty(),
            JsonWert::Tafel(paare) => !paare.is_empty(),
        }
    }

    pub(crate) fn summe(werte: impl Iterator<Item = f64>) -> f64 {
        let (mut summe, mut ausgleich) = (0.0_f64, 0.0_f64);
        for wert in werte {
            let neu = summe + wert;
            ausgleich += if summe.abs() >= wert.abs() { (summe - neu) + wert } else { (wert - neu) + summe };
            summe = neu;
        }
        if ausgleich != 0.0 && ausgleich.is_finite() { summe + ausgleich } else { summe }
    }

    pub(crate) fn positiv(zahl: f64) -> f64 {
        if zahl > 0.0 { zahl } else { 0.0 }
    }

    pub(crate) fn budget(&self, liste: &Projektliste) -> f64 {
        liste.budget(&self.konto)
    }

    pub(crate) fn monat_kosten(&self, konto: Option<&str>) -> f64 {
        Self::summe(self.konten(konto.unwrap_or(&self.konto)).map(|eintrag| Self::zahl(eintrag.feld("kosten"))))
    }

    pub(crate) fn am_tag(&self, art: &str, tag: &str) -> f64 {
        Self::summe(self.konten(&self.konto).map(|eintrag| Self::zahl(eintrag.feld(art).and_then(|tage| tage.feld(tag)))))
    }

    pub(crate) fn heute_kosten(&self) -> f64 {
        self.am_tag("tage", &self.tag())
    }

    pub(crate) fn heute_reparaturen(&self) -> f64 {
        self.am_tag("reparaturen", &self.tag())
    }

    pub(crate) fn gesamt(&self) -> f64 {
        Self::summe(
            self.kassen()
                .filter_map(|kasse| match kasse.feld("konten") {
                    Some(JsonWert::Tafel(konten)) => Some(konten.iter().map(|(_, eintrag)| Self::zahl(eintrag.feld("kosten")))),
                    _ => None,
                })
                .flatten(),
        )
    }

    pub(crate) fn echt(&self, console: &JsonWert) -> f64 {
        let gesamt = self.gesamt();
        let gilt =
            !console.feld("fehler").is_some_and(Self::wahr) && matches!(console.feld("monat"), Some(JsonWert::Text(monat)) if *monat == self.monat()) && console.feld("tower").is_some_and(Self::wahr);
        let tower = Self::zahl(console.feld("tower").and_then(|tower| tower.feld("kosten")));
        if gilt && tower > gesamt { tower } else { gesamt }
    }

    pub(crate) fn tagesgeld(&self, liste: &Projektliste) -> f64 {
        let resttage = (self.monatsende() - self.heute()).max(1);
        let frueher = self.monat_kosten(None) - self.heute_kosten();
        Self::positiv((self.budget(liste) - frueher) / resttage as f64)
    }

    pub(crate) fn woche_kosten(&self) -> f64 {
        let tage: Vec<String> = (self.wochenstart()..=self.heute()).map(Uhr::tagtext).collect();
        Self::summe(
            self.konten(&self.konto)
                .filter_map(|eintrag| match eintrag.feld("tage") {
                    Some(JsonWert::Tafel(paare)) => Some(paare.iter().filter(|(tag, _)| tage.contains(tag)).map(|(_, betrag)| Self::zahl(Some(betrag)))),
                    _ => None,
                })
                .flatten(),
        )
    }

    pub(crate) fn woche_leer(&self) -> bool {
        let tage: Vec<String> = (self.wochenstart()..=self.heute()).map(Uhr::tagtext).collect();
        !self.konten(&self.konto).any(|eintrag| matches!(eintrag.feld("tage"), Some(JsonWert::Tafel(paare)) if paare.iter().any(|(tag, _)| tage.contains(tag))))
    }

    pub(crate) fn wochengeld(&self, liste: &Projektliste) -> f64 {
        let start = self.wochenstart();
        let rest = (self.monatsende() - start).max(1);
        let woche = self.wochenende() - start;
        let frueher = self.monat_kosten(None) - self.woche_kosten();
        Self::positiv((self.budget(liste) - frueher) * woche as f64 / rest as f64)
    }

    pub(crate) fn teilung(&self, liste: &Projektliste) -> &'static str {
        if self.konto == Projektliste::CHAT { Self::TAG } else { liste.teilung(&self.konto) }
    }

    pub(crate) fn lage(&self, liste: &Projektliste) -> JsonWert {
        let komma = |zahl: f64| JsonWert::Komma(Projektliste::runden(zahl));
        let ganz = |zahl: i64| JsonWert::Ganz(zahl.to_string());
        let (heute, ende, start) = (self.heute(), self.monatsende(), self.wochenstart());
        let paare = [
            ("teilung", JsonWert::Text(self.teilung(liste).to_owned())),
            ("budget", komma(self.budget(liste))),
            ("monat", komma(self.monat_kosten(None))),
            ("heute", komma(self.heute_kosten())),
            ("tagesgeld", komma(self.tagesgeld(liste))),
            ("woche", if self.woche_leer() { JsonWert::Ganz("0".to_owned()) } else { komma(self.woche_kosten()) }),
            ("wochengeld", komma(self.wochengeld(liste))),
            ("rest", komma(Self::positiv(self.budget(liste) - self.monat_kosten(None)))),
            ("resttage", ganz((ende - heute).max(1))),
            ("datum", JsonWert::Text(self.tag())),
            ("monatstage", ganz(ende - self.zeitraum_tage().0)),
            ("beginn", JsonWert::Text(self.zeitraum().0)),
            ("ende", JsonWert::Text(self.zeitraum().1)),
            ("wochentage", ganz(self.wochenende() - start)),
            ("wochenrest", ganz((ende - start).max(1))),
        ];
        JsonWert::Tafel(paare.into_iter().map(|(name, wert)| (name.to_owned(), wert)).collect())
    }

    pub(crate) fn bauten(&self) -> Vec<(String, i64)> {
        let mut zahlen: Vec<(String, i64)> = Vec::new();
        for kasse in self.kassen() {
            let Some(JsonWert::Tafel(konten)) = kasse.feld("konten") else { continue };
            for (_, konto) in konten {
                let Some(JsonWert::Tafel(bauten)) = konto.feld("bauten") else { continue };
                for (modell, zahl) in bauten {
                    let zahl = Self::zahl(Some(zahl)) as i64;
                    match zahlen.iter_mut().find(|(name, _)| name == modell) {
                        Some(posten) => posten.1 = posten.1.saturating_add(zahl),
                        None => zahlen.push((modell.clone(), zahl)),
                    }
                }
            }
        }
        zahlen
    }

    pub(crate) fn anteile(&self) -> Vec<(String, f64)> {
        let zahlen = self.bauten();
        let summe: i64 = zahlen.iter().map(|(_, zahl)| *zahl).fold(0, i64::saturating_add);
        if summe <= 0 {
            return Vec::new();
        }
        zahlen.into_iter().map(|(modell, zahl)| (modell, (zahl as f64 * 1000.0 / summe as f64).round() / 10.0)).collect()
    }

    pub(crate) fn bau_zaehlen(&mut self, modell: &str) -> io::Result<()> {
        let _sperre = self.sperren()?;
        self.daten = self.lesen(&self.datei);
        let Some(konten) = self.daten.feld_mut("konten") else {
            return Err(io::Error::other("Kasse ohne Konten"));
        };
        if !matches!(konten.feld(&self.konto), Some(JsonWert::Tafel(_))) {
            konten.setzen(&self.konto, Self::leer());
        }
        let Some(konto) = konten.feld_mut(&self.konto) else {
            return Err(io::Error::other("Konto fehlt"));
        };
        let bauten = Self::tafel(konto, "bauten")?;
        let zaehler = Self::plus_eins(bauten.feld(modell));
        bauten.setzen(modell, zaehler);
        self.speichern()
    }

    pub(crate) fn sperre(&self, liste: &Projektliste, console: &JsonWert, _reparatur: bool) -> Option<String> {
        if self.echt(console) >= liste.gesamt() {
            return Some(format!("Gesamtbudget von {:.0} $ für diesen Monat verbraucht", liste.gesamt()));
        }
        if self.monat_kosten(None) >= self.budget(liste) {
            return Some(format!("Monatsbudget von {:.0} $ verbraucht", self.budget(liste)));
        }
        let teilung = self.teilung(liste);
        if teilung == Self::TAG && self.heute_kosten() >= self.tagesgeld(liste) {
            return Some(format!("Tagesgeld von {:.2} $ verbraucht, morgen geht es weiter", self.tagesgeld(liste)));
        }
        if teilung == Self::WOCHENTEILUNG && self.woche_kosten() >= self.wochengeld(liste) {
            return Some(format!("Wochengeld von {:.2} $ verbraucht, Montag geht es weiter", self.wochengeld(liste)));
        }
        None
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Paket {
    pub(crate) version: String,
    pub(crate) downloads: i64,
    pub(crate) zeit: String,
}

#[cfg_attr(not(test), expect(dead_code))]
impl Paket {
    pub(crate) fn json(&self) -> JsonWert {
        JsonWert::Tafel(vec![
            ("version".into(), JsonWert::Text(self.version.clone())),
            ("downloads".into(), JsonWert::Ganz(self.downloads.to_string())),
            ("zeit".into(), JsonWert::Text(self.zeit.clone())),
        ])
    }
}

pub(crate) type Merker = HashMap<String, (f64, Option<Paket>)>;

pub(crate) struct Crates<A: Anfrage = Https> {
    pub(crate) anfrage: A,
    pub(crate) uhr: fn() -> f64,
    pub(crate) merker: Mutex<Merker>,
}

impl<A: Anfrage> Part for Crates<A> {
    type Level = Tier<2>;
    const NAME: &'static str = "Crates";
}

impl<A: Anfrage> Storage for Crates<A> {}

impl Crates {
    pub(crate) fn neu() -> Self {
        Self::mit(Https, Uhr::jetzt)
    }
}

impl<A: Anfrage> Crates<A> {
    pub(crate) const ADRESSE: &'static str = "https://crates.io/api/v1/crates/";
    pub(crate) const ALTER: f64 = 600.0;
    pub(crate) const ZEIT: Duration = Duration::from_secs(5);

    pub(crate) fn mit(anfrage: A, uhr: fn() -> f64) -> Self {
        Self { anfrage, uhr, merker: Mutex::new(HashMap::new()) }
    }

    pub(crate) fn merker(&self) -> MutexGuard<'_, Merker> {
        self.merker.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn paket(&self, name: &str) -> Option<Paket> {
        if let Some((zeit, wert)) = self.merker().get(name)
            && (self.uhr)() - zeit < Self::ALTER
        {
            return wert.clone();
        }
        let wert = self.holen(name);
        self.merker().insert(name.to_string(), ((self.uhr)(), wert.clone()));
        wert
    }

    pub(crate) fn holen(&self, name: &str) -> Option<Paket> {
        let gesuch = Gesuch::neu("GET", Self::adresse(name), Self::ZEIT).mit_kopf("User-Agent", "tower-pruefstrecke").mit_kopf("Accept", "application/json");
        let antwort = gesuch.schicken(&self.anfrage).ok().filter(Antwort::erfolg)?;
        let paket = Self::lesen(&antwort.inhalt);
        if paket.is_none() {
            Self::log("unlesbar", &[("wo", &gesuch.adresse), ("ergebnis", "keine Paketdaten")]);
        }
        paket
    }

    pub(crate) fn adresse(name: &str) -> String {
        format!("{}{}", Self::ADRESSE, Self::quote(name))
    }

    pub(crate) fn quote(name: &str) -> String {
        let mut adresse = String::with_capacity(name.len());
        for byte in name.bytes() {
            if byte.is_ascii_alphanumeric() || b"_.-~/".contains(&byte) {
                adresse.push(char::from(byte));
            } else {
                let _ = write!(adresse, "%{byte:02X}");
            }
        }
        adresse
    }

    pub(crate) fn lesen(roh: &[u8]) -> Option<Paket> {
        let daten = JsonLeser::lesen(roh).ok()?;
        let paket = daten.feld("crate")?;
        if !matches!(paket, JsonWert::Tafel(_)) {
            return None;
        }
        Some(Paket { version: Self::text(paket.feld("max_version")?)?, downloads: Self::ganz(paket.feld("downloads")?)?, zeit: Self::text(paket.feld("updated_at")?)? })
    }

    pub(crate) fn text(wert: &JsonWert) -> Option<String> {
        match wert {
            JsonWert::Nichts => Some("None".into()),
            JsonWert::Wahrheit(wahr) => Some(if *wahr { "True" } else { "False" }.into()),
            JsonWert::Ganz(ziffern) if ziffern == "-0" => Some("0".into()),
            JsonWert::Ganz(ziffern) => Some(ziffern.clone()),
            JsonWert::Komma(zahl) if zahl.is_nan() => Some("nan".into()),
            JsonWert::Komma(zahl) if zahl.is_infinite() => Some(if *zahl > 0.0 { "inf" } else { "-inf" }.into()),
            JsonWert::Komma(zahl) => {
                let mut text = String::new();
                JsonSchreiber::komma(&mut text, *zahl);
                Some(text)
            }
            JsonWert::Text(text) => Some(text.clone()),
            JsonWert::Liste(_) | JsonWert::Tafel(_) => None,
        }
    }

    pub(crate) fn ganz(wert: &JsonWert) -> Option<i64> {
        match wert {
            JsonWert::Wahrheit(wahr) => Some(i64::from(*wahr)),
            JsonWert::Ganz(ziffern) => ziffern.parse().ok(),
            JsonWert::Komma(zahl) if zahl.is_finite() && zahl.trunc() >= -(2.0_f64.powi(63)) && zahl.trunc() < 2.0_f64.powi(63) => Some(zahl.trunc() as i64),
            JsonWert::Text(text) => Self::zahltext(text),
            _ => None,
        }
    }

    pub(crate) fn zahltext(text: &str) -> Option<i64> {
        Fassung::ganzzahl(text).and_then(|zahl| i64::try_from(zahl).ok())
    }
}

pub(crate) struct Raeumer {
    pub(crate) kennung: String,
    pub(crate) bekannt: bool,
}

impl Part for Raeumer {
    type Level = Tier<2>;
    const NAME: &'static str = "Raeumer";
    const RULES: &'static [Rule<Self>] =
        &[Rule { text: "Die Kennung ist gültig", holds: |raeumer| Raeumer::gueltig(&raeumer.kennung) }, Rule { text: "Das Projekt ist von der Liste genommen", holds: |raeumer| !raeumer.bekannt }];
}

impl Storage for Raeumer {}

impl Raeumer {
    pub(crate) const LAENGE: usize = 40;

    pub(crate) fn gueltig(kennung: &str) -> bool {
        let kern = kennung.strip_suffix('\n').unwrap_or(kennung);
        let mut zeichen = kern.chars();
        zeichen.next().is_some_and(|erstes| erstes.is_ascii_lowercase() || erstes.is_ascii_digit())
            && kern.chars().count() <= Self::LAENGE
            && zeichen.all(|weiter| weiter.is_ascii_lowercase() || weiter.is_ascii_digit() || weiter == '-')
    }

    pub(crate) fn ordner(&self, basis: &Path) -> io::Result<usize> {
        let ziel = basis.join(&self.kennung);
        if ziel.parent() != Some(basis) || !fs::symlink_metadata(&ziel).is_ok_and(|art| art.is_dir()) {
            return Ok(0);
        }
        fs::remove_dir_all(&ziel)?;
        Ok(1)
    }

    pub(crate) fn stempel(rest: &str) -> Option<&str> {
        let ziffern = |teil: &str, anzahl: usize| teil.len() == anzahl && teil.bytes().all(|zeichen| zeichen.is_ascii_digit());
        let (tag, zeit) = (rest.get(..8)?, rest.get(9..15)?);
        (ziffern(tag, 8) && rest.as_bytes().get(8) == Some(&b'-') && ziffern(zeit, 6)).then(|| &rest[15..])
    }

    pub(crate) fn lauf(&self, name: &str) -> bool {
        let Some(rest) = name.strip_prefix(self.kennung.as_str()).and_then(|rest| rest.strip_prefix('-')).and_then(Self::stempel) else { return false };
        rest.is_empty() || rest.strip_prefix('-').is_some_and(|art| !art.is_empty() && art.bytes().all(|zeichen| zeichen.is_ascii_lowercase()))
    }

    pub(crate) fn datei(&self, name: &str, endungen: &[&str]) -> bool {
        let Some(rest) = name.strip_prefix(self.kennung.as_str()) else { return false };
        let rest = match rest.strip_prefix('-') {
            Some(stempel) => Self::stempel(stempel).unwrap_or(rest),
            None => rest,
        };
        rest.strip_prefix('.').is_some_and(|endung| endungen.contains(&endung))
    }

    pub(crate) fn laeufe(&self, basis: &Path) -> io::Result<usize> {
        let mut zahl = 0;
        for eintrag in self.eintraege(basis)? {
            let pfad = eintrag.path();
            let Ok(art) = fs::symlink_metadata(&pfad) else { continue };
            if !self.lauf(&eintrag.file_name().to_string_lossy()) || art.is_symlink() {
                continue;
            }
            if art.is_dir() {
                fs::remove_dir_all(&pfad)?
            } else {
                fs::remove_file(&pfad)?
            }
            zahl += 1;
        }
        Ok(zahl)
    }

    pub(crate) fn dateien(&self, basis: &Path, endungen: &[&str]) -> io::Result<usize> {
        let mut zahl = 0;
        for eintrag in self.eintraege(basis)? {
            let pfad = eintrag.path();
            if self.datei(&eintrag.file_name().to_string_lossy(), endungen) && fs::metadata(&pfad).is_ok_and(|art| art.is_file()) {
                fs::remove_file(&pfad)?;
                zahl += 1;
            }
        }
        Ok(zahl)
    }

    pub(crate) fn eintraege(&self, basis: &Path) -> io::Result<Vec<fs::DirEntry>> {
        match fs::read_dir(basis) {
            Err(fehler) if fehler.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            anders => anders?.collect(),
        }
    }
}

pub(crate) struct Stand {
    pub(crate) datei: PathBuf,
    pub(crate) daten: Vec<(String, JsonWert)>,
}

impl Stand {
    pub(crate) const OFFEN: &'static [&'static str] = &["wartet", "nacharbeit", "frage", "läuft"];
    pub(crate) const RECHT: u32 = 0o644;

    pub(crate) fn oeffnen(datei: &Path) -> Self {
        Self { datei: datei.to_path_buf(), daten: JsonLeser::datei_tafel::<Self>(datei).unwrap_or_default() }
    }

    pub(crate) fn projekt(&self, kennung: &str) -> JsonWert {
        match self.daten.iter().find(|(name, _)| name == kennung) {
            Some((_, JsonWert::Tafel(paare))) => JsonWert::Tafel(paare.clone()),
            _ => JsonWert::Tafel(Vec::new()),
        }
    }

    pub(crate) fn status(eintrag: &JsonWert) -> Option<&str> {
        match eintrag.feld("status") {
            Some(JsonWert::Text(status)) => Some(status),
            _ => None,
        }
    }

    pub(crate) fn offen(&self, kennung: &str) -> bool {
        let eintrag = self.projekt(kennung);
        Self::status(&eintrag).is_some_and(|status| Self::OFFEN.contains(&status) || (status == "gescheitert" && eintrag.feld("zusammen").is_some_and(KiKasse::wahr)))
    }

    pub(crate) fn setzen(&mut self, kennung: &str, mut eintrag: JsonWert, zeit: f64) -> io::Result<()> {
        eintrag.setzen("zeit", JsonWert::Komma(zeit));
        Tafelspeicher::aendern(&self.datei, &mut self.daten, Some(Self::RECHT), |frisch| Tafelspeicher::setzen(frisch, kennung, eintrag))
    }

    #[cfg_attr(not(test), expect(dead_code))]
    pub(crate) fn streichen(&mut self, kennung: &str) -> io::Result<()> {
        Tafelspeicher::aendern(&self.datei, &mut self.daten, Some(Self::RECHT), |frisch| Tafelspeicher::streichen(frisch, kennung))
    }
}

pub(crate) struct Anweisung {
    pub(crate) text: String,
    pub(crate) vorhanden: usize,
}

impl Part for Anweisung {
    type Level = Tier<2>;
    const NAME: &'static str = "Anweisung";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Die Anweisung ist 3 bis 500 Zeichen lang", holds: |fall| (3..=500).contains(&fall.text.trim_matches(Projektliste::leer).chars().count()) },
        Rule { text: "Es gibt höchstens 30 Anweisungen", holds: |fall| fall.vorhanden < Anweisungen::GRENZE },
    ];
}

impl Storage for Anweisung {}

pub(crate) struct Anweisungen {
    pub(crate) datei: PathBuf,
}

#[cfg_attr(not(test), expect(dead_code))]
impl Anweisungen {
    pub(crate) const GRENZE: usize = 30;
    pub(crate) const KENNUNG: usize = 10;
    pub(crate) const KOPF: &'static str = "Feste Anweisungen des Nutzers, immer einhalten:";

    pub(crate) fn neu() -> Self {
        Self::oeffnen(Ort::fest(Ort::ANWEISUNGEN))
    }

    pub(crate) fn oeffnen(datei: &Path) -> Self {
        Self { datei: datei.to_path_buf() }
    }

    pub(crate) fn alle(&self) -> Vec<JsonWert> {
        let grund = match fs::read(&self.datei) {
            Ok(roh) => match JsonLeser::lesen(&roh) {
                Ok(JsonWert::Liste(liste)) => return liste,
                Ok(_) => "keine Liste".to_owned(),
                Err(fehler) => fehler,
            },
            Err(fehler) if fehler.kind() == io::ErrorKind::NotFound => return Vec::new(),
            Err(fehler) => fehler.to_string(),
        };
        Self::log("unlesbar", &[("wo", &self.datei.to_string_lossy()), ("ergebnis", &grund)]);
        Vec::new()
    }

    pub(crate) fn speichern(&self, liste: Vec<JsonWert>) -> io::Result<()> {
        JsonSchreiber::DATEI.ablegen(&self.datei, &JsonWert::Liste(liste))
    }

    pub(crate) fn pruefen(&self, text: &str) -> Vec<&'static str> {
        Anweisung { text: text.to_owned(), vorhanden: self.alle().len() }.broken()
    }

    pub(crate) fn hinzufuegen(&self, text: &str, zeit: f64) -> Result<JsonWert, String> {
        let gebrochen = self.pruefen(text);
        if !gebrochen.is_empty() {
            return Err(gebrochen.join("; "));
        }
        let kennung: String = Secret::digest(&format!("{}{text}", JsonSchreiber::ZEILE.text(&JsonWert::Komma(zeit)))).chars().take(Self::KENNUNG).collect();
        let eintrag =
            JsonWert::Tafel(vec![("id".into(), JsonWert::Text(kennung)), ("text".into(), JsonWert::Text(text.trim_matches(Projektliste::leer).to_owned())), ("zeit".into(), JsonWert::Komma(zeit))]);
        let mut liste = self.alle();
        liste.push(eintrag.clone());
        self.speichern(liste).map_err(|fehler| format!("{} nicht geschrieben: {fehler}", self.datei.display()))?;
        Self::log("hinzufuegen", &[("wo", &self.datei.to_string_lossy()), ("ergebnis", "gespeichert")]);
        Ok(eintrag)
    }

    pub(crate) fn entfernen(&self, kennung: &str) -> io::Result<Option<JsonWert>> {
        let mut liste = self.alle();
        let Some(stelle) = liste.iter().position(|eintrag| matches!(eintrag.feld("id"), Some(JsonWert::Text(id)) if id == kennung)) else {
            return Ok(None);
        };
        let eintrag = liste.remove(stelle);
        liste.retain(|anderer| !matches!(anderer.feld("id"), Some(JsonWert::Text(id)) if id == kennung));
        self.speichern(liste)?;
        Self::log("entfernen", &[("wo", &self.datei.to_string_lossy()), ("ergebnis", kennung)]);
        Ok(Some(eintrag))
    }

    pub(crate) fn als_text(&self) -> String {
        let zeilen: Vec<String> = self
            .alle()
            .iter()
            .filter_map(|eintrag| match eintrag.feld("text") {
                Some(JsonWert::Text(text)) => Some(format!("- {text}")),
                Some(wert @ (JsonWert::Ganz(_) | JsonWert::Komma(_))) => Some(format!("- {}", JsonSchreiber::ZEILE.text(wert))),
                _ => None,
            })
            .collect();
        if zeilen.is_empty() { String::new() } else { format!("{}\n{}", Self::KOPF, zeilen.join("\n")) }
    }
}

pub(crate) struct Warteschlange {
    pub(crate) datei: PathBuf,
}

#[cfg_attr(not(test), expect(dead_code))]
impl Warteschlange {
    pub(crate) const GRENZE: usize = 20;

    pub(crate) fn neu() -> Self {
        Self::oeffnen(Ort::fest(Ort::WARTESCHLANGE))
    }

    pub(crate) fn oeffnen(datei: &Path) -> Self {
        Self { datei: datei.to_path_buf() }
    }

    pub(crate) fn lesen(&self) -> Vec<(String, JsonWert)> {
        JsonLeser::datei_tafel::<Self>(&self.datei).unwrap_or_default()
    }

    pub(crate) fn projekt(&self, kennung: &str) -> Vec<JsonWert> {
        Self::liste(JsonWert::Tafel(self.lesen()).feld(kennung))
    }

    pub(crate) fn liste(wert: Option<&JsonWert>) -> Vec<JsonWert> {
        match wert {
            Some(JsonWert::Liste(liste)) => liste.clone(),
            _ => Vec::new(),
        }
    }

    pub(crate) fn aendern<T>(&self, kennung: &str, wie: impl FnOnce(&mut Vec<JsonWert>) -> T) -> io::Result<T> {
        let sperre = fs::OpenOptions::new().write(true).create(true).truncate(true).open(self.datei.with_extension("lock"))?;
        sperre.lock()?;
        let mut daten = JsonWert::Tafel(self.lesen());
        let mut schlange = Self::liste(daten.feld(kennung));
        let ergebnis = wie(&mut schlange);
        let laenge = schlange.len();
        daten.setzen(kennung, JsonWert::Liste(schlange));
        JsonSchreiber::DATEI.ablegen(&self.datei, &daten)?;
        Self::log("aendern", &[("wo", &self.datei.to_string_lossy()), ("projekt", kennung), ("ergebnis", &format!("{laenge} Aufträge"))]);
        Ok(ergebnis)
    }

    pub(crate) fn anhaengen(&self, kennung: &str, auftrag: JsonWert) -> io::Result<usize> {
        self.aendern(kennung, |schlange| {
            if schlange.len() >= Self::GRENZE {
                return 0;
            }
            schlange.push(auftrag);
            schlange.len()
        })
    }

    pub(crate) fn nehmen(&self, kennung: &str) -> io::Result<Option<JsonWert>> {
        self.aendern(kennung, |schlange| if schlange.is_empty() { None } else { Some(schlange.remove(0)) })
    }
}

pub(crate) type Kostenstand = BTreeMap<PathBuf, ((u64, i64, i64), Arc<Vec<Arc<Buchung>>>)>;

#[derive(Clone)]
pub(crate) struct Buchung {
    pub(crate) betrag: f64,
    pub(crate) zeit: f64,
    pub(crate) daten: JsonWert,
}

impl Buchung {
    pub(crate) fn lesen(zeile: &str) -> Option<Self> {
        let daten = JsonLeser::lesen(zeile.as_bytes()).ok()?;
        let betrag = Kostenbuch::zahl(daten.feld("betrag")?)?;
        let zeit = daten.feld("zeit").and_then(Kostenbuch::zahl).unwrap_or(0.0);
        Some(Self { betrag, zeit, daten })
    }

    pub(crate) fn feld(&self, name: &str) -> Option<&JsonWert> {
        self.daten.feld(name)
    }

    pub(crate) fn gehoert(&self, name: &str, wert: &JsonWert) -> bool {
        self.feld(name).is_some_and(|eigener| Kostenbuch::gleich(eigener, wert))
    }

    pub(crate) fn teil(&self) -> Option<i64> {
        match self.feld("teil")? {
            JsonWert::Ganz(ziffern) => ziffern.parse().ok(),
            JsonWert::Wahrheit(wahr) => Some(i64::from(*wahr)),
            _ => None,
        }
    }
}

pub(crate) struct Kostenposten {
    pub(crate) titel: JsonWert,
    pub(crate) abschnitt: JsonWert,
    pub(crate) ziel: JsonWert,
    pub(crate) betrag: f64,
    pub(crate) teile: BTreeMap<i64, f64>,
    pub(crate) erste: f64,
}

pub(crate) struct Kostenbuch {
    pub(crate) quellen: Vec<PathBuf>,
}

#[cfg_attr(not(test), expect(dead_code))]
impl Kostenbuch {
    pub(crate) const VORHER: &'static str = "vor dem Kostenbuch";
    pub(crate) const OHNE: &'static str = "ohne Auftrag (Roadmap, Momentaufnahme, Gespräch, Reparatur)";
    pub(crate) const UNBEKANNT: &'static str = "unbekannt";
    pub(crate) const FERTIG: &'static str = "veröffentlicht";

    pub(crate) fn standard() -> Self {
        Self::neu(Ort::KOSTENBUECHER.iter().map(|(_, datei)| PathBuf::from(datei)).collect())
    }

    pub(crate) fn neu(quellen: Vec<PathBuf>) -> Self {
        Self { quellen }
    }

    pub(crate) fn gelesen() -> MutexGuard<'static, Kostenstand> {
        static GELESEN: Mutex<Kostenstand> = Mutex::new(BTreeMap::new());
        GELESEN.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn zeilen(&self) -> Vec<Arc<Buchung>> {
        let mut alle = Vec::new();
        for datei in &self.quellen {
            let Ok(stand) = fs::metadata(datei) else { continue };
            let marke = (stand.len(), std::os::unix::fs::MetadataExt::mtime(&stand), std::os::unix::fs::MetadataExt::mtime_nsec(&stand));
            let gemerkt = Self::gelesen().get(datei).filter(|(alt, _)| *alt == marke).map(|(_, eintraege)| Arc::clone(eintraege));
            let eintraege = match gemerkt {
                Some(eintraege) => eintraege,
                None => {
                    let roh = match fs::read(datei) {
                        Ok(roh) => roh,
                        Err(fehler) => {
                            Self::log("unlesbar", &[("datei", &datei.to_string_lossy()), ("grund", &fehler.to_string())]);
                            continue;
                        }
                    };
                    let text = String::from_utf8_lossy(&roh);
                    let eintraege = Arc::new(Tagebuch::zeilen(&text).into_iter().filter_map(Buchung::lesen).map(Arc::new).collect::<Vec<_>>());
                    Self::gelesen().insert(datei.clone(), (marke, Arc::clone(&eintraege)));
                    eintraege
                }
            };
            alle.extend(eintraege.iter().cloned());
        }
        alle.sort_by(|links, rechts| links.zeit.total_cmp(&rechts.zeit));
        alle
    }

    pub(crate) fn zahl(wert: &JsonWert) -> Option<f64> {
        match wert {
            JsonWert::Wahrheit(wahr) => Some(f64::from(u8::from(*wahr))),
            JsonWert::Ganz(ziffern) => ziffern.parse().ok(),
            JsonWert::Komma(zahl) => Some(*zahl),
            _ => None,
        }
    }

    pub(crate) fn wahr(wert: Option<&JsonWert>) -> bool {
        match wert {
            None | Some(JsonWert::Nichts) => false,
            Some(JsonWert::Wahrheit(wahr)) => *wahr,
            Some(JsonWert::Ganz(ziffern)) => ziffern.bytes().any(|byte| matches!(byte, b'1'..=b'9')),
            Some(JsonWert::Komma(zahl)) => *zahl != 0.0,
            Some(JsonWert::Text(text)) => !text.is_empty(),
            Some(JsonWert::Liste(werte)) => !werte.is_empty(),
            Some(JsonWert::Tafel(paare)) => !paare.is_empty(),
        }
    }

    pub(crate) fn gleich(links: &JsonWert, rechts: &JsonWert) -> bool {
        match (links, rechts) {
            (JsonWert::Text(links), JsonWert::Text(rechts)) => links == rechts,
            _ => matches!((Self::zahl(links), Self::zahl(rechts)), (Some(links), Some(rechts)) if links == rechts),
        }
    }

    pub(crate) fn schluessel(wert: Option<&JsonWert>) -> String {
        match wert {
            Some(JsonWert::Text(text)) if !text.is_empty() => text.clone(),
            Some(JsonWert::Ganz(_) | JsonWert::Komma(_)) if Self::wahr(wert) => wert.map_or_else(String::new, |wert| JsonSchreiber::ZEILE.text(wert)),
            Some(JsonWert::Wahrheit(true)) => "True".to_owned(),
            _ => Self::UNBEKANNT.to_owned(),
        }
    }

    pub(crate) fn anzeige(wert: Option<&JsonWert>, vorgabe: &str) -> String {
        match wert {
            None => vorgabe.to_owned(),
            Some(JsonWert::Nichts) => "None".to_owned(),
            Some(JsonWert::Text(text)) => text.clone(),
            Some(JsonWert::Wahrheit(wahr)) => (if *wahr { "True" } else { "False" }).to_owned(),
            Some(wert) => JsonSchreiber::ZEILE.text(wert),
        }
    }

    pub(crate) fn tafel(paare: Vec<(&str, JsonWert)>) -> JsonWert {
        JsonWert::Tafel(paare.into_iter().map(|(name, wert)| (name.to_owned(), wert)).collect())
    }

    pub(crate) fn gerundet(summe: f64) -> JsonWert {
        JsonWert::Komma(Projektliste::runden(summe))
    }

    pub(crate) fn summe(werte: impl Iterator<Item = f64>) -> JsonWert {
        let mut zahl = 0.0;
        let mut leer = true;
        for wert in werte {
            zahl += wert;
            leer = false;
        }
        if leer { JsonWert::Ganz("0".to_owned()) } else { Self::gerundet(zahl) }
    }

    pub(crate) fn je(zeilen: &[Arc<Buchung>], name: &str) -> JsonWert {
        let mut werte: Vec<(String, f64)> = Vec::new();
        let mut stellen: HashMap<String, usize> = HashMap::new();
        for buchung in zeilen {
            let schluessel = Self::schluessel(buchung.feld(name));
            match stellen.get(&schluessel) {
                Some(&stelle) => werte[stelle].1 += buchung.betrag,
                None => {
                    stellen.insert(schluessel.clone(), werte.len());
                    werte.push((schluessel, buchung.betrag));
                }
            }
        }
        werte.sort_by(|links, rechts| (-links.1).total_cmp(&(-rechts.1)));
        JsonWert::Tafel(werte.into_iter().map(|(schluessel, betrag)| (schluessel, Self::gerundet(betrag))).collect())
    }

    pub(crate) fn bericht(&self, kennung: Option<&str>) -> JsonWert {
        let zeilen: Vec<Arc<Buchung>> =
            self.zeilen().into_iter().filter(|buchung| kennung.is_none_or(|kennung| buchung.feld("konto").is_some_and(|konto| matches!(konto, JsonWert::Text(text) if text == kennung)))).collect();
        let mut posten: Vec<Kostenposten> = Vec::new();
        let mut stellen: HashMap<String, usize> = HashMap::new();
        for buchung in &zeilen {
            let (schluessel, titel) = if matches!(buchung.feld("art"), Some(JsonWert::Text(art)) if art == "vorher") {
                let titel = match buchung.feld("titel") {
                    Some(titel) if Self::wahr(Some(titel)) => titel.clone(),
                    _ => JsonWert::Text(Self::VORHER.to_owned()),
                };
                (format!("vorher-{}-{}", Self::anzeige(buchung.feld("konto"), "None"), Self::anzeige(buchung.feld("ziel"), "")), titel)
            } else if Self::wahr(buchung.feld("auftrag")) {
                (Self::anzeige(buchung.feld("auftrag"), ""), buchung.feld("titel").cloned().unwrap_or_else(|| JsonWert::Text(String::new())))
            } else {
                ("ohne".to_owned(), JsonWert::Text(Self::OHNE.to_owned()))
            };
            let stelle = *stellen.entry(schluessel).or_insert_with(|| {
                posten.push(Kostenposten {
                    titel,
                    abschnitt: buchung.feld("abschnitt").cloned().unwrap_or(JsonWert::Nichts),
                    ziel: buchung.feld("ziel").cloned().unwrap_or(JsonWert::Nichts),
                    betrag: 0.0,
                    teile: BTreeMap::new(),
                    erste: buchung.zeit,
                });
                posten.len() - 1
            });
            posten[stelle].betrag += buchung.betrag;
            if let Some(teil) = buchung.teil() {
                *posten[stelle].teile.entry(teil).or_insert(0.0) += buchung.betrag;
            }
        }
        posten.sort_by(|links, rechts| links.erste.total_cmp(&rechts.erste));
        let posten = posten
            .into_iter()
            .map(|eintrag| {
                let teile = eintrag.teile.iter().map(|(nummer, betrag)| JsonWert::Liste(vec![JsonWert::Ganz(nummer.saturating_add(1).to_string()), Self::gerundet(*betrag)])).collect();
                Self::tafel(vec![("titel", eintrag.titel), ("abschnitt", eintrag.abschnitt), ("ziel", eintrag.ziel), ("betrag", Self::gerundet(eintrag.betrag)), ("teile", JsonWert::Liste(teile))])
            })
            .collect();
        Self::tafel(vec![
            ("gesamt", Self::summe(zeilen.iter().map(|buchung| buchung.betrag))),
            ("seit", zeilen.first().map_or(JsonWert::Nichts, |buchung| buchung.feld("zeit").cloned().unwrap_or(JsonWert::Nichts))),
            ("buchungen", JsonWert::Ganz(zeilen.len().to_string())),
            ("projekte", Self::je(&zeilen, "konto")),
            ("modelle", Self::je(&zeilen, "modell")),
            ("ziele", Self::je(&zeilen, "ziel")),
            ("zeitraeume", Self::je(&zeilen, "zeitraum")),
            ("posten", JsonWert::Liste(posten)),
        ])
    }

    pub(crate) fn hochrechnung(&self, kennung: &str, auftrag: &JsonWert) -> Option<JsonWert> {
        let id = auftrag.feld("id").filter(|id| Self::wahr(Some(id)))?;
        let eigene: Vec<Arc<Buchung>> = self.zeilen().into_iter().filter(|buchung| matches!(buchung.feld("konto"), Some(JsonWert::Text(konto)) if konto == kennung)).collect();
        let mut je_teil_summe: BTreeMap<i64, f64> = BTreeMap::new();
        for buchung in eigene.iter().filter(|buchung| buchung.gehoert("auftrag", id)) {
            if let Some(teil) = buchung.teil() {
                *je_teil_summe.entry(teil).or_insert(0.0) += buchung.betrag;
            }
        }
        let bisher_auftrag = eigene.iter().filter(|buchung| buchung.gehoert("auftrag", id)).map(|buchung| buchung.betrag);
        let bisher_auftrag_summe: f64 = bisher_auftrag.clone().sum::<f64>() + 0.0;
        let teile: &[JsonWert] = match auftrag.feld("teile") {
            Some(JsonWert::Liste(teile)) => teile,
            _ => &[],
        };
        let fertig: Vec<i64> = teile
            .iter()
            .enumerate()
            .filter(|(_, teil)| matches!(teil.feld("status"), Some(JsonWert::Text(status)) if status == Self::FERTIG))
            .filter_map(|(nummer, _)| i64::try_from(nummer).ok())
            .collect();
        let gemessen: Vec<f64> = fertig.iter().filter_map(|nummer| je_teil_summe.get(nummer).copied()).collect();
        let je_teil = (!gemessen.is_empty()).then(|| gemessen.iter().sum::<f64>() / gemessen.len() as f64);
        let offen = (teile.len() - fertig.len()) as f64;
        let gesamt = je_teil.map(|je_teil| bisher_auftrag_summe + je_teil * offen);
        let mut ergebnis = Self::tafel(vec![
            ("bisher", Self::summe(bisher_auftrag)),
            ("fertig", JsonWert::Ganz(fertig.len().to_string())),
            ("teile", JsonWert::Ganz(teile.len().to_string())),
            ("je_teil", je_teil.map_or(JsonWert::Nichts, Self::gerundet)),
            ("gesamt", gesamt.map_or(JsonWert::Nichts, Self::gerundet)),
            ("ziel", JsonWert::Nichts),
        ]);
        let Some(ziel) = auftrag.feld("ziel").filter(|ziel| Self::wahr(ziel.feld("von"))) else { return Some(ergebnis) };
        let (Some(name), Some(abschnitt), Some(von)) = (ziel.feld("name"), ziel.feld("abschnitt"), ziel.feld("von")) else { return Some(ergebnis) };
        let (Some(abschnitt_zahl), Some(von_zahl)) = (Self::zahl(abschnitt), Self::zahl(von)) else { return Some(ergebnis) };
        let bisher: f64 = eigene.iter().filter(|buchung| buchung.gehoert("ziel", name)).map(|buchung| buchung.betrag).sum::<f64>() + 0.0;
        let anteil = if teile.is_empty() { 0.0 } else { fertig.len() as f64 / teile.len() as f64 };
        let geschafft = abschnitt_zahl - 1.0 + anteil;
        if geschafft <= 0.0 || bisher <= 0.0 {
            return Some(ergebnis);
        }
        let je_abschnitt = bisher / geschafft;
        if gesamt.is_none() {
            ergebnis.setzen("gesamt", Self::gerundet(bisher_auftrag_summe.max(je_abschnitt)));
        }
        let ziel_gesamt = je_abschnitt * von_zahl;
        ergebnis.setzen(
            "ziel",
            Self::tafel(vec![
                ("name", name.clone()),
                ("bisher", Self::gerundet(bisher)),
                ("je_abschnitt", Self::gerundet(je_abschnitt)),
                ("gesamt", Self::gerundet(ziel_gesamt)),
                ("rest", Self::gerundet(ziel_gesamt - bisher)),
                ("geschafft", Self::gerundet(geschafft)),
                ("abschnitt", abschnitt.clone()),
                ("von", von.clone()),
            ]),
        );
        Some(ergebnis)
    }
}

parts!(Storage = 2: Database, Tafelspeicher, Zustand, Tagebuch, Briefkasten, Brief, Projektliste, KiKasse, Paket, Stand, Anweisungen, Warteschlange, Buchung, Kostenposten, Kostenbuch);

#[cfg(test)]
pub(crate) mod tests {
    use crate::fundament::tests::{BEISPIELE, Netzattrappe, TAGEBUCH, ordner};

    pub(crate) mod speicher {
        use std::{
            env, fs,
            os::unix::fs::PermissionsExt,
            path::Path,
            sync::atomic::{AtomicBool, Ordering},
            time::Duration,
        };

        use super::{BEISPIELE, Netzattrappe, TAGEBUCH, ordner};
        use crate::{Brief, BriefeBefehl, Briefkasten, Crates, Https, JsonLeser, JsonSchreiber, JsonWert, KiKasse, Netzfehler, Ort, Paket, Part, Projektliste, Stand, Tagebuch, Uhr, Zustand};

        const SERDE: &[u8] =
            br#"{"crate": {"id": "serde", "max_version": "1.0.228", "downloads": 812345678, "updated_at": "2026-11-30T08:15:00.123456+00:00", "keywords": ["serde"]}, "versions": []}"#;

        fn crates_paket(version: &str, downloads: i64) -> Option<Paket> {
            Some(Paket { version: version.into(), downloads, zeit: "2026-11-30T08:15:00.123456+00:00".into() })
        }

        #[test]
        fn crates_liest_version_downloads_und_zeit_wie_python() {
            assert_eq!(Crates::<Https>::lesen(SERDE), crates_paket("1.0.228", 812_345_678));
            let paket = Crates::<Https>::lesen(SERDE).expect("Paket");
            assert_eq!(JsonSchreiber::ZEILE.text(&paket.json()), r#"{"version": "1.0.228", "downloads": 812345678, "zeit": "2026-11-30T08:15:00.123456+00:00"}"#);
            let roh = |version: &str, downloads: &str| format!(r#"{{"crate": {{"max_version": {version}, "downloads": {downloads}, "updated_at": "z"}}}}"#);
            for (version, soll) in [("\"1.2.3\"", "1.2.3"), ("1.0", "1.0"), ("3", "3"), ("null", "None"), ("true", "True"), ("1e20", "1e+20"), ("-0", "0"), ("-0.0", "-0.0"), ("0.1", "0.1")] {
                assert_eq!(Crates::<Https>::lesen(roh(version, "1").as_bytes()).map(|paket| paket.version), Some(soll.to_string()), "{version}");
            }
            for (downloads, soll) in [
                ("42", Some(42)),
                ("\"1_000\"", Some(1000)),
                ("\" 7 \"", Some(7)),
                ("4.9", Some(4)),
                ("-4.9", Some(-4)),
                ("true", Some(1)),
                ("\"+5\"", Some(5)),
                ("1e3", Some(1000)),
                ("null", None),
                ("\"1__0\"", None),
                ("\"_1\"", None),
                ("\"x\"", None),
                ("[]", None),
            ] {
                assert_eq!(Crates::<Https>::lesen(roh("\"1\"", downloads).as_bytes()).map(|paket| paket.downloads), soll, "{downloads}");
            }
            for kaputt in ["{}", "[]", r#"{"crate": []}"#, r#"{"crate": "x"}"#, "kaputt", "", r#"{"crate": {"max_version": "1", "downloads": 1}}"#] {
                assert_eq!(Crates::<Https>::lesen(kaputt.as_bytes()), None, "{kaputt}");
            }
        }

        static UHR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

        fn uhr() -> f64 {
            f64::from_bits(UHR.load(Ordering::SeqCst))
        }

        fn stellen(sekunden: f64) {
            UHR.store(sekunden.to_bits(), Ordering::SeqCst);
        }

        #[test]
        fn crates_merkt_600_sekunden_auch_fehlschlaege_und_fragt_dann_neu() {
            let neuer = String::from_utf8_lossy(SERDE).replace("1.0.228", "1.0.229");
            let netz = Netzattrappe::mit(vec![
                Netzattrappe::antwort(200, SERDE),
                Netzattrappe::antwort(200, neuer.as_bytes()),
                Netzattrappe::antwort(404, br#"{"errors": []}"#),
                Err(Netzfehler::Verbindung { wo: "GET x".into(), grund: "Zeitlimit".into() }),
                Netzattrappe::antwort(200, b"kaputt"),
            ]);
            let crates = Crates::mit(netz, uhr);
            stellen(10_000.0);
            assert_eq!(crates.paket("serde"), crates_paket("1.0.228", 812_345_678));
            stellen(10_599.9);
            assert_eq!(crates.paket("serde"), crates_paket("1.0.228", 812_345_678), "aus dem Zwischenspeicher");
            assert_eq!(crates.anfrage.gesuche().len(), 1);
            stellen(10_600.0);
            assert_eq!(crates.paket("serde"), crates_paket("1.0.229", 812_345_678), "nach 600 Sekunden neu gefragt");
            assert_eq!(crates.anfrage.gesuche().len(), 2);
            assert_eq!(crates.paket("gibt-es-nicht"), None);
            assert_eq!(crates.paket("gibt-es-nicht"), None);
            assert_eq!(crates.anfrage.gesuche().len(), 3, "auch ein Fehlschlag wird gemerkt");
            stellen(11_300.0);
            assert_eq!(crates.paket("gibt-es-nicht"), None, "Netzfehler wird zu None");
            assert_eq!(crates.paket("kaputt"), None, "unlesbare Antwort wird zu None");
            assert_eq!(crates.anfrage.gesuche().len(), 5);
            let gesuche = crates.anfrage.gesuche();
            let gesuch = &gesuche[0];
            assert_eq!(gesuch.methode, "GET");
            assert_eq!(gesuch.adresse, "https://crates.io/api/v1/crates/serde");
            assert_eq!(gesuch.zeit, Duration::from_secs(5));
            assert_eq!(gesuch.kopf, vec![("User-Agent".to_string(), "tower-pruefstrecke".to_string()), ("Accept".to_string(), "application/json".to_string())]);
            assert_eq!(gesuch.inhalt, None);
        }

        #[test]
        fn crates_teilt_den_zwischenspeicher_unter_der_sperre_zwischen_faeden() {
            let netz = Netzattrappe::mit((0..8).map(|_| Netzattrappe::antwort(200, SERDE)).collect());
            let crates = Crates::mit(netz, Uhr::jetzt);
            std::thread::scope(|faeden| {
                for _ in 0..8 {
                    faeden.spawn(|| assert_eq!(crates.paket("serde"), crates_paket("1.0.228", 812_345_678)));
                }
            });
            let gefragt = crates.anfrage.gesuche().len();
            assert!((1..=8).contains(&gefragt), "{gefragt}");
            assert_eq!(crates.paket("serde"), crates_paket("1.0.228", 812_345_678));
            assert_eq!(crates.anfrage.gesuche().len(), gefragt, "danach nur noch aus dem Zwischenspeicher");
        }

        fn tafel(paare: &[(&str, JsonWert)]) -> JsonWert {
            JsonWert::Tafel(paare.iter().map(|(name, wert)| ((*name).to_owned(), wert.clone())).collect())
        }

        fn text(wert: &str) -> JsonWert {
            JsonWert::Text(wert.to_owned())
        }

        fn json(wert: Option<&JsonWert>) -> String {
            wert.map_or_else(String::new, |wert| JsonSchreiber::ZEILE.text(wert))
        }

        fn inhalt(datei: &Path) -> String {
            fs::read_to_string(datei).expect("lesen")
        }

        fn eintraege(ordner: &Path) -> Vec<String> {
            let mut namen: Vec<String> = fs::read_dir(ordner).expect("Ordner").map(|eintrag| eintrag.expect("Eintrag").file_name().to_string_lossy().into_owned()).collect();
            namen.sort();
            namen
        }

        #[test]
        fn zustand_setzt_und_streicht_im_python_format() {
            let ordner = ordner("zustand-setzen");
            let datei = ordner.join("zustand.json");
            let mut zustand = Zustand::oeffnen(&datei);
            assert!(zustand.daten.is_empty());
            zustand.streichen("fehlt").expect("streichen");
            assert!(!datei.exists(), "Streichen ohne Eintrag schreibt nichts");
            zustand.setzen("a", tafel(&[("status", text("läuft")), ("zahl", JsonWert::Ganz("3".into()))])).expect("setzen");
            assert_eq!(inhalt(&datei), "{\n \"a\": {\n  \"status\": \"läuft\",\n  \"zahl\": 3\n }\n}");
            zustand.setzen("b", JsonWert::Liste(vec![JsonWert::Komma(1.5), JsonWert::Nichts])).expect("setzen");
            zustand.setzen("a", tafel(&[("status", text("fertig"))])).expect("setzen");
            assert_eq!(inhalt(&datei), "{\n \"a\": {\n  \"status\": \"fertig\"\n },\n \"b\": [\n  1.5,\n  null\n ]\n}");
            assert_eq!(eintraege(&ordner), ["zustand.json", "zustand.lock"], "nur die Sperrdatei bleibt liegen, keine Zwischendatei");
            assert_eq!(JsonSchreiber::ZEILE.text(&JsonWert::Tafel(zustand.projekt("a"))), "{\"status\": \"fertig\"}");
            assert!(zustand.projekt("b").is_empty(), "kein Projekt ohne Tafel");
            assert!(zustand.projekt("fehlt").is_empty());
            let mut kopie = zustand.projekt("a");
            kopie.clear();
            assert_eq!(zustand.projekt("a").len(), 1, "projekt liefert eine Kopie");
            zustand.streichen("a").expect("streichen");
            assert_eq!(inhalt(&datei), "{\n \"b\": [\n  1.5,\n  null\n ]\n}");
            assert_eq!(JsonSchreiber::DATEI.text(&JsonWert::Tafel(Zustand::oeffnen(&datei).daten)), inhalt(&datei));
            zustand.streichen("b").expect("streichen");
            assert_eq!(inhalt(&datei), "{}");
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn zustand_beginnt_bei_kaputter_datei_leer_und_meldet_schreibfehler() {
            let ordner = ordner("zustand-kaputt");
            let datei = ordner.join("zustand.json");
            for roh in [&b""[..], b"{", b"[1, 2]", b"5", b"\xff\xfe{}", b"\xef\xbb\xbf{}", b"{\"a\": 1} x"] {
                fs::write(&datei, roh).expect("schreiben");
                assert!(Zustand::oeffnen(&datei).daten.is_empty(), "{}", String::from_utf8_lossy(roh));
            }
            fs::write(&datei, "{\"a\": {\"x\": 1}, \"a\": {\"y\": 2}}").expect("schreiben");
            assert_eq!(JsonSchreiber::ZEILE.text(&JsonWert::Tafel(Zustand::oeffnen(&datei).projekt("a"))), "{\"y\": 2}", "doppelter Schlüssel: letzter Wert wie Python");
            let mut verzeichnis = Zustand::oeffnen(&ordner);
            assert!(verzeichnis.daten.is_empty());
            assert!(verzeichnis.setzen("a", JsonWert::Nichts).is_err());
            assert_eq!(verzeichnis.daten.len(), 1, "der Zustand im Speicher bleibt wie in Python gesetzt");
            fs::remove_file(ordner.with_extension("lock")).expect("Sperrdatei neben dem Ordner");
            let mut ohne_ordner = Zustand::oeffnen(&ordner.join("fehlt").join("zustand.json"));
            assert!(ohne_ordner.setzen("a", JsonWert::Nichts).is_err());
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn zustand_gestrichenes_kehrt_nicht_zurueck_und_gegenprobe() {
            let ordner = ordner("zustand-frisch");
            let datei = ordner.join("zustand.json");
            Zustand::oeffnen(&datei).setzen("a", tafel(&[("x", JsonWert::Ganz("1".into()))])).expect("setzen");
            let mut alt = Zustand::oeffnen(&datei);
            assert_eq!(json(Some(&JsonWert::Tafel(alt.projekt("a")))), "{\"x\": 1}");
            Zustand::oeffnen(&datei).streichen("a").expect("streichen");
            alt.setzen("b", tafel(&[("y", JsonWert::Ganz("2".into()))])).expect("setzen");
            assert_eq!(inhalt(&datei), "{\n \"b\": {\n  \"y\": 2\n }\n}", "a bleibt gestrichen, der alte Stand überschreibt nichts");
            assert_eq!(alt.daten.len(), 1, "der Speicher folgt der Datei");
            Zustand::oeffnen(&datei).setzen("d", tafel(&[("z", JsonWert::Ganz("3".into()))])).expect("setzen");
            assert_eq!(json(Some(&JsonWert::Tafel(alt.frisch("d")))), "{\"z\": 3}", "frisch liest die Datei, nicht den alten Speicher");
            assert!(alt.projekt("d").is_empty(), "frisch lesen ändert den Speicher nicht");
            fs::write(&datei, "{kaputt").expect("kaputt");
            assert_eq!(json(Some(&JsonWert::Tafel(alt.frisch("b")))), "{\"y\": 2}", "kaputte Datei: frisch fällt auf den Speicher zurück");
            alt.setzen("e", JsonWert::Nichts).expect("setzen");
            let neu = Zustand::oeffnen(&datei);
            assert!(neu.projekt("b").len() == 1 && neu.daten.iter().any(|(name, _)| name == "e"), "kaputte Datei: der Speicher wird geschrieben statt verloren");
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn zustand_und_stand_parallele_schreiber_verlieren_nichts() {
            let ordner = ordner("zustand-parallel");
            let (zustand, stand) = (ordner.join("zustand.json"), ordner.join("stand.json"));
            let schreiber: Vec<_> = (0..8)
                .map(|nummer| {
                    let (zustand, stand) = (zustand.clone(), stand.clone());
                    std::thread::spawn(move || {
                        for runde in 0..10 {
                            let kennung = format!("p{nummer}-{runde}");
                            Zustand::oeffnen(&zustand).setzen(&kennung, tafel(&[("n", JsonWert::Ganz(nummer.to_string()))])).expect("Zustand");
                            Stand::oeffnen(&stand).setzen(&kennung, tafel(&[("status", text("läuft"))]), 1.0).expect("Stand");
                        }
                    })
                })
                .collect();
            for schreiber in schreiber {
                schreiber.join().expect("Schreiber");
            }
            assert_eq!((Zustand::oeffnen(&zustand).daten.len(), Stand::oeffnen(&stand).daten.len()), (80, 80), "kein Eintrag paralleler Schreiber geht verloren");
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn stand_gestrichen_bleibt_weg_gemergt_gescheitert_ist_offen_und_recht() {
            let ordner = ordner("stand-frisch");
            let datei = ordner.join("stand.json");
            Stand::oeffnen(&datei).setzen("a", tafel(&[("status", text("läuft"))]), 1.0).expect("setzen");
            let mut alt = Stand::oeffnen(&datei);
            Stand::oeffnen(&datei).streichen("a").expect("streichen");
            alt.streichen("b").expect("streichen");
            Stand::oeffnen(&datei).setzen("c", tafel(&[("status", text("gescheitert")), ("zusammen", text("abc"))]), 2.0).expect("setzen");
            let gelesen = Stand::oeffnen(&datei);
            assert!(gelesen.daten.iter().all(|(name, _)| name != "a"), "gestrichen bleibt weg, auch wenn ein alter Stand weiterschreibt");
            assert!(gelesen.offen("c"), "gemergt und gescheitert ist offen");
            assert_eq!(json(gelesen.projekt("c").feld("zeit")), "2.0");
            assert_eq!(fs::metadata(&datei).expect("Metadaten").permissions().mode() & 0o777, 0o644);
            alt.setzen("d", tafel(&[("status", text("gescheitert"))]), 3.0).expect("setzen");
            let danach = Stand::oeffnen(&datei);
            assert!(danach.offen("c") && !danach.offen("d"), "gescheitert ohne Merge ist nicht offen");
            assert!(!danach.offen("fehlt"));
            for status in ["wartet", "nacharbeit", "frage", "läuft"] {
                Stand::oeffnen(&datei).setzen("e", tafel(&[("status", text(status))]), 4.0).expect("setzen");
                assert!(Stand::oeffnen(&datei).offen("e"), "{status}");
            }
            for status in ["veröffentlicht", "verworfen"] {
                Stand::oeffnen(&datei).setzen("e", tafel(&[("status", text(status)), ("zusammen", text("abc"))]), 4.0).expect("setzen");
                assert!(!Stand::oeffnen(&datei).offen("e"), "{status}");
            }
            assert_eq!(eintraege(&ordner), ["stand.json", "stand.lock"]);
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn zustand_rundreise_der_beispieldatei_byte_fuer_byte() {
            let ordner = ordner("zustand-beispiel");
            let datei = ordner.join("zustand.json");
            let roh = BEISPIELE[0].1;
            fs::write(&datei, roh).expect("schreiben");
            let mut zustand = Zustand::oeffnen(&datei);
            let namen: Vec<&str> = zustand.daten.iter().map(|(name, _)| name.as_str()).collect();
            assert_eq!(namen, ["beispiel", "zweites-projekt"]);
            assert_eq!(zustand.projekt("beispiel").first().map(|(name, _)| name.as_str()), Some("laeuft_seit"));
            for kennung in ["beispiel", "zweites-projekt"] {
                let wert = JsonWert::Tafel(zustand.projekt(kennung));
                zustand.setzen(kennung, wert).expect("setzen");
                assert_eq!(fs::read(&datei).expect("lesen"), roh, "{kennung}");
            }
            let zweites = JsonWert::Tafel(zustand.projekt("zweites-projekt"));
            zustand.streichen("zweites-projekt").expect("streichen");
            assert_ne!(fs::read(&datei).expect("lesen"), roh);
            zustand.setzen("zweites-projekt", zweites).expect("setzen");
            assert_eq!(fs::read(&datei).expect("lesen"), roh);
            assert_eq!(eintraege(&ordner), ["zustand.json", "zustand.lock"]);
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn zustand_liest_ohne_datei_leer() {
            assert_eq!(Zustand::laden().datei, Path::new("/srv/pruef/strecke/zustand.json"));
            let ordner = ordner("zustand-fehlt");
            assert!(Zustand::oeffnen(&ordner.join("zustand.json")).daten.is_empty());
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn tagebuch_findet_seine_datei_nach_heim() {
            let code = std::path::PathBuf::from("/opt/strecke");
            for (heim, datei) in [("/srv/pruef", "/srv/pruef/strecke/tagebuch.jsonl"), ("/srv/seite", "/srv/seite/tagebuch.jsonl"), ("/srv/freigabe", "/srv/auftrag/tagebuch.jsonl")] {
                let ort = Ort::aus(Some(heim.into()), None, code.clone()).expect("Ort");
                assert_eq!(Tagebuch::fuer(&ort).ziel.as_deref(), Some(Path::new(datei)), "{heim}");
            }
            let fremd = Tagebuch::fuer(&Ort::aus(Some("/home/jemand".into()), None, code).expect("Ort"));
            assert_eq!(fremd.ziel, None);
            let quellen: Vec<&str> = fremd.quellen.iter().filter_map(|quelle| quelle.to_str()).collect();
            assert_eq!(quellen, ["/srv/pruef/strecke/tagebuch.jsonl", "/srv/seite/tagebuch.jsonl", "/srv/auftrag/tagebuch.jsonl"]);
        }

        #[test]
        fn tagebuch_schreibt_zeilen_wie_python() {
            let ordner = ordner("tagebuch-schreiben");
            let datei = ordner.join("tagebuch.jsonl");
            let tagebuch = Tagebuch { ziel: Some(datei.clone()), quellen: vec![datei.clone()] };
            tagebuch.eintragen(1_765_262_165.418_3, "auftrag", "Teil 1 veröffentlicht als 0.1.3", "beispiel").expect("eintragen");
            let erste = TAGEBUCH.split_inclusive(|&byte| byte == b'\n').next().expect("Zeile");
            assert_eq!(fs::read(&datei).expect("lesen"), erste);
            let vorher = Uhr::jetzt();
            tagebuch.schreiben("ki", "jetzt", "").expect("schreiben");
            let nachher = Uhr::jetzt();
            let gelesen = tagebuch.lesen(1, None);
            let zeit = Tagebuch::zeit(&gelesen[0]);
            assert!(vorher <= zeit && zeit <= nachher && vorher > 1.7e9, "{vorher} {zeit} {nachher}");
            assert_eq!(json(Tagebuch::feld(&gelesen[0], "projekt")), "\"\"");
            let ohne = Tagebuch { ziel: None, quellen: Vec::new() };
            ohne.schreiben("ki", "nirgends", "").expect("ohne Tagebuch kein Fehler");
            let kaputt = Tagebuch { ziel: Some(ordner.join("fehlt").join("tagebuch.jsonl")), quellen: Vec::new() };
            assert!(kaputt.schreiben("ki", "x", "").is_err());
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn tagebuch_schwaerzt_schluessel_vor_dem_schreiben_und_vor_dem_kuerzen() {
            let ordner = ordner("tagebuch-schwaerzen");
            let datei = ordner.join("tagebuch.jsonl");
            let tagebuch = Tagebuch { ziel: Some(datei.clone()), quellen: vec![datei.clone()] };
            let roh = "Schlüssel sk-ant-api03-abcdefghijklmnop und ghp_abcdefghijklmnopqrstuvwxyz12 und cio0123456789abcdefghijklmnop";
            tagebuch.schreiben("test", roh, "demo").expect("schreiben");
            let inhalt = fs::read_to_string(&datei).expect("lesen");
            for geheim in ["abcdefghijklmnop", "ghp_", "sk-ant", "cio0123"] {
                assert!(!inhalt.contains(geheim), "{geheim} im Tagebuch: {inhalt}");
            }
            assert!(inhalt.contains("Schlüssel [geschwärzt] und [geschwärzt] und [geschwärzt]"), "{inhalt}");
            assert!(roh.contains("sk-ant-api03-abcdefghijklmnop"), "Gegenprobe: ohne Schwärzen stünde der Schlüssel im Text");
            let am_rand = format!("{}sk-ant-api03-abcdefghijklmnop", "a".repeat(Tagebuch::KUERZE - 5));
            tagebuch.schreiben("test", &am_rand, "demo").expect("schreiben");
            let letzte = tagebuch.lesen(1, None);
            let Some(JsonWert::Text(text)) = Tagebuch::feld(&letzte[0], "text") else { panic!("Text fehlt") };
            assert!(!text.contains("sk-ant") && !text.contains("api03"), "kein Schlüsselrest am Kürzungsrand: {text}");
            assert_eq!(text.chars().count(), Tagebuch::KUERZE);
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn tagebuch_kuerzt_auf_4000_zeichen_utf8_sicher() {
            assert_eq!(Tagebuch::kuerzen(""), "");
            let genau = "ö".repeat(4_000);
            assert_eq!(Tagebuch::kuerzen(&genau), genau);
            let lang = format!("{}🚢ä{}", "a".repeat(3_999), "ß".repeat(10));
            let kurz = Tagebuch::kuerzen(&lang);
            assert_eq!(kurz.chars().count(), 4_000);
            assert!(kurz.ends_with("a🚢"));
            assert_eq!(kurz.len(), 3_999 + 4);
            let zeichen = "🚢".repeat(4_001);
            assert_eq!(Tagebuch::kuerzen(&zeichen).len(), 4 * 4_000);
            let wert = Tagebuch::zeile(1.0, "ki", &lang, "p");
            assert_eq!(json(Tagebuch::feld(&wert, "text")), JsonSchreiber::ZEILE.text(&text(kurz)));
        }

        #[test]
        fn tagebuch_liest_wie_python() {
            let ordner = ordner("tagebuch-lesen");
            let [erste, zweite, fehlt] = ["eins.jsonl", "zwei.jsonl", "fehlt.jsonl"].map(|name| ordner.join(name));
            let zeile = |zeit: &str, art: &str, text: &str| format!("{{\"zeit\": {zeit}, \"art\": \"{art}\", \"projekt\": \"\", \"text\": \"{text}\"}}");
            let mut eins = vec![
                zeile("5", "ki", "e5"),
                "kaputt".into(),
                String::new(),
                "[1, 2]".into(),
                "7".into(),
                zeile("1.5", "lauf", "e1"),
                "{\"art\": \"ki\", \"text\": \"ohne zeit\"}".into(),
                zeile("\"spaet\"", "ki", "zeit als text"),
            ];
            eins.push(zeile("3", "ki", "e3"));
            let mut roh = eins.join("\r\n").into_bytes();
            roh.extend_from_slice(b"\n\xff\xfe\n");
            roh.extend_from_slice(zeile("4", "du", "ung\u{fc}ltig").as_bytes());
            fs::write(&erste, roh).expect("schreiben");
            fs::write(&zweite, format!("{}\n{}\n", zeile("2", "ki", "z2"), zeile("5", "ki", "z5"))).expect("schreiben");
            fs::create_dir_all(ordner.join("verzeichnis.jsonl")).expect("Ordner");
            let tagebuch = Tagebuch { ziel: None, quellen: vec![erste.clone(), fehlt, ordner.join("verzeichnis.jsonl"), zweite.clone()] };
            let texte = |eintraege: Vec<JsonWert>| {
                eintraege
                    .iter()
                    .map(|eintrag| Tagebuch::feld(eintrag, "text").and_then(|text| if let JsonWert::Text(text) = text { Some(text.clone()) } else { None }).unwrap_or_default())
                    .collect::<Vec<String>>()
            };
            assert_eq!(texte(tagebuch.lesen(100, None)), ["ohne zeit", "zeit als text", "e1", "z2", "e3", "ungültig", "e5", "z5"]);
            assert_eq!(texte(tagebuch.lesen(3, None)), ["ungültig", "e5", "z5"]);
            assert_eq!(texte(tagebuch.lesen(0, None)).len(), 8, "anzahl 0 liefert wie Pythons [-0:] alles");
            assert_eq!(texte(tagebuch.lesen(100, Some(&["lauf", "du"]))), ["e1", "ungültig"]);
            assert!(tagebuch.lesen(100, Some(&[])).is_empty());
            let viele: String = (0..450).map(|nummer| format!("{}\n", zeile(&nummer.to_string(), "ki", &nummer.to_string()))).collect();
            fs::write(&zweite, viele).expect("schreiben");
            let nur_zwei = Tagebuch { ziel: None, quellen: vec![zweite] };
            let gelesen = texte(nur_zwei.lesen(1_000, None));
            assert_eq!(gelesen.len(), 400);
            assert_eq!(gelesen.first().map(String::as_str), Some("50"));
            assert_eq!(gelesen.last().map(String::as_str), Some("449"));
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn tagebuch_trennt_zeilen_wie_pythons_splitlines() {
            assert_eq!(Tagebuch::zeilen("a\r\nb\rc\u{2028}d\u{85}e\n\nf\u{b}g\u{c}h\u{1c}i\u{1d}j\u{1e}k\u{2029}l\n"), ["a", "b", "c", "d", "e", "", "f", "g", "h", "i", "j", "k", "l"]);
            assert_eq!(Tagebuch::zeilen(""), Vec::<&str>::new());
            assert_eq!(Tagebuch::zeilen("\n"), [""]);
            assert_eq!(Tagebuch::zeilen("a\r"), ["a"]);
            assert_eq!(Tagebuch::zeilen("a\r\r\nb"), ["a", "", "b"]);
            assert_eq!(Tagebuch::zeilen("ohne Ende"), ["ohne Ende"]);
            let ordner = ordner("tagebuch-trenner");
            let datei = ordner.join("tagebuch.jsonl");
            let tagebuch = Tagebuch { ziel: Some(datei.clone()), quellen: vec![datei] };
            tagebuch.eintragen(1.0, "ki", "mit\u{2028}Trenner", "").expect("eintragen");
            tagebuch.eintragen(2.0, "ki", "heil", "").expect("eintragen");
            let gelesen = tagebuch.lesen(10, None);
            assert_eq!(gelesen.len(), 1, "Python verliert diese Zeile ebenso");
            assert_eq!(json(Tagebuch::feld(&gelesen[0], "text")), "\"heil\"");
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn tagebuch_rundreise_der_beispieldatei_byte_fuer_byte() {
            let ordner = ordner("tagebuch-beispiel");
            let alt = ordner.join("alt.jsonl");
            let neu = ordner.join("neu.jsonl");
            fs::write(&alt, TAGEBUCH).expect("schreiben");
            let gelesen = Tagebuch { ziel: None, quellen: vec![alt] }.lesen(400, None);
            assert_eq!(gelesen.len(), 3);
            let schreiber = Tagebuch { ziel: Some(neu.clone()), quellen: Vec::new() };
            for eintrag in &gelesen {
                let feld = |name: &str| match Tagebuch::feld(eintrag, name) {
                    Some(JsonWert::Text(text)) => text.clone(),
                    anders => panic!("{name}: {anders:?}"),
                };
                schreiber.eintragen(Tagebuch::zeit(eintrag), &feld("art"), &feld("text"), &feld("projekt")).expect("eintragen");
            }
            assert_eq!(fs::read(&neu).expect("lesen"), TAGEBUCH);
            let arten = Tagebuch { ziel: None, quellen: vec![neu] }.lesen(400, Some(&["ki", "regeln"]));
            assert_eq!(arten.iter().map(|eintrag| JsonSchreiber::ZEILE.text(eintrag)).collect::<Vec<_>>(), gelesen[1..].iter().map(|eintrag| JsonSchreiber::ZEILE.text(eintrag)).collect::<Vec<_>>());
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        fn form(name: &str) -> JsonSchreiber {
            match name {
                "ki-kasse.json" => JsonSchreiber::KASSE,
                _ if name.starts_with("briefe/") => JsonSchreiber::ZEILE,
                _ => JsonSchreiber::DATEI,
            }
        }

        #[test]
        fn beispieldateien_ueberstehen_die_rundreise_byte_fuer_byte() {
            for (name, roh) in BEISPIELE {
                let wert = JsonLeser::lesen(roh).unwrap_or_else(|fehler| panic!("{name}: {fehler}"));
                assert_eq!(form(name).text(&wert).as_bytes(), roh, "{name}");
            }
            let mut neu = String::new();
            for zeile in TAGEBUCH.split_inclusive(|&byte| byte == b'\n') {
                let wert = JsonLeser::lesen(zeile.strip_suffix(b"\n").expect("Zeilenende")).expect("Tagebuchzeile");
                neu.push_str(&JsonSchreiber::ZEILE.text(&wert));
                neu.push('\n');
            }
            assert_eq!(neu.as_bytes(), TAGEBUCH);
            assert_eq!(TAGEBUCH.iter().filter(|&&byte| byte == b'\n').count(), 3);
        }

        #[test]
        fn beispieldateien_brauchen_ihre_form() {
            for (name, roh) in BEISPIELE {
                let wert = JsonLeser::lesen(roh).expect("lesbar");
                let fremde = [JsonSchreiber::DATEI, JsonSchreiber::ZEILE, JsonSchreiber::KASSE].into_iter().filter(|fremd| fremd.text(&wert) != form(name).text(&wert)).count();
                let erwartet = if name == "einstellungen.json" { 1 } else { 2 };
                assert_eq!(fremde, erwartet, "{name}");
            }
            let zustand = String::from_utf8_lossy(BEISPIELE[0].1);
            for python in ["1e+16", "1e-05", "-0.0", "5e-324", "1.7976931348623157e+308", "12345678901234567890123", "\\u0001", "\u{7f}", "🚢", "\\\"unused\\\""] {
                assert!(zustand.contains(python), "{python}");
            }
            assert!(String::from_utf8_lossy(BEISPIELE[3].1).contains("\\u00f6lm\\u00fchle"));
        }

        #[test]
        fn ablegen_schreibt_beispieldateien_unveraendert() {
            let ordner = env::temp_dir().join(format!("werft-beispiele-{}", std::process::id()));
            fs::create_dir_all(ordner.join("briefe")).expect("Ordner");
            for (name, roh) in BEISPIELE {
                let ziel = ordner.join(name);
                form(name).ablegen(&ziel, &JsonLeser::lesen(roh).expect("lesbar")).expect("ablegen");
                assert_eq!(fs::read(&ziel).expect("lesen"), roh, "{name}");
            }
            let tagebuch = ordner.join("tagebuch.jsonl");
            for zeile in TAGEBUCH.split(|&byte| byte == b'\n').filter(|zeile| !zeile.is_empty()) {
                JsonSchreiber::anhaengen(&tagebuch, &JsonLeser::lesen(zeile).expect("Tagebuchzeile")).expect("anhaengen");
            }
            assert_eq!(fs::read(&tagebuch).expect("lesen"), TAGEBUCH);
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        fn briefnamen(briefe: &[Brief]) -> Vec<String> {
            briefe.iter().map(Brief::name).collect()
        }

        #[test]
        fn uhr_stempelt_briefnamen_wie_pythons_strftime() {
            assert_eq!(Uhr::stempel(1_765_262_165), "20251209-073605");
            assert_eq!(Uhr::stempel(1_751_328_000), "20250701-020000");
            assert_eq!(Uhr::stempel(1_743_296_399), "20250330-015959");
            assert_eq!(Uhr::stempel(1_743_296_400), "20250330-030000");
            assert_eq!(Uhr::stempel(0), "19700101-010000");
            assert_eq!(Uhr::stempel(-1), "19700101-005959");
            assert_eq!(Uhr::stempel(i64::MIN), "00010101-010000");
            assert_eq!(Uhr::stempel(i64::MAX).len(), "100000101-005959".len());
        }

        #[test]
        fn briefkasten_wirft_ein_wie_python() {
            let ordner = ordner("briefe-einwerfen");
            let kasten = Briefkasten::neu(&ordner);
            let brief = JsonLeser::lesen(BEISPIELE[1].1).expect("Beispielbrief");
            let vorher = Uhr::stempel(Uhr::jetzt() as i64);
            let pfad = kasten.einwerfen(&brief).expect("einwerfen");
            let nachher = Uhr::stempel(Uhr::jetzt() as i64);
            assert_eq!(fs::read(&pfad).expect("lesen"), BEISPIELE[1].1, "Inhalt wie json.dumps(ensure_ascii=False)");
            let name = pfad.file_name().expect("Name").to_string_lossy().into_owned();
            let teile: Vec<&str> = name.strip_suffix(".json").expect("Endung").split('-').collect();
            assert_eq!(teile.len(), 4, "{name}");
            let stempel = format!("{}-{}", teile[0], teile[1]);
            assert!(stempel == vorher || stempel == nachher, "{stempel} {vorher} {nachher}");
            assert_eq!(teile[2], std::process::id().to_string());
            let rest: u64 = teile[3].parse().expect("Nanorest");
            assert!(rest < 1_000_000 && rest.to_string() == teile[3], "Nanorest ohne führende Nullen: {name}");
            assert_eq!(eintraege(&ordner), std::slice::from_ref(&name), "keine Zwischendatei bleibt liegen");
            let gelesen = kasten.briefe().expect("lesen");
            assert_eq!(briefnamen(&gelesen), [name]);
            assert_eq!(gelesen[0].pfad, pfad);
            assert_eq!(JsonSchreiber::ZEILE.text(&JsonWert::Tafel(gelesen[0].inhalt.clone().expect("Tafel"))).as_bytes(), BEISPIELE[1].1);
            assert!(Briefkasten::neu(ordner.join("fehlt")).einwerfen(&brief).is_err(), "fehlender Ordner ist ein Fehler");
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn briefkasten_ueberschreibt_nie_und_weicht_belegten_namen_aus() {
            let ordner = ordner("briefe-kollision");
            let kasten = Briefkasten::neu(&ordner);
            let zeit = Duration::new(1_765_262_165, 123_999_999);
            let id = std::process::id();
            let eins = kasten.einwerfen_um(zeit, &tafel(&[("nummer", JsonWert::Ganz("1".into()))])).expect("eins");
            let zwei = kasten.einwerfen_um(zeit, &tafel(&[("nummer", JsonWert::Ganz("2".into()))])).expect("zwei");
            fs::write(ordner.join(format!(".20251209-073605-{id}-1.json")), "halb").expect("verwaiste Zwischendatei");
            let drei = kasten.einwerfen_um(zeit, &tafel(&[("nummer", JsonWert::Ganz("3".into()))])).expect("drei");
            let namen = [&eins, &zwei, &drei].map(|pfad| pfad.file_name().expect("Name").to_string_lossy().into_owned());
            assert_eq!(namen, [0, 1, 3].map(|rest| format!("20251209-073605-{id}-{}.json", 999_999_u64.wrapping_add(rest) % 1_000_000)));
            assert_eq!(inhalt(&eins), "{\"nummer\": 1}");
            assert_eq!(inhalt(&zwei), "{\"nummer\": 2}");
            assert_eq!(inhalt(&drei), "{\"nummer\": 3}");
            let gelesen = kasten.briefe().expect("lesen");
            assert_eq!(briefnamen(&gelesen), [&namen[1], &namen[2], &namen[0]].map(String::clone), "sortiert nach Namen");
            assert_eq!(eintraege(&ordner).iter().filter(|name| name.starts_with('.')).count(), 1, "nur die fremde Zwischendatei bleibt");
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn briefkasten_liest_keine_halbe_zwischendatei_mit_punkt_am_anfang() {
            let ordner = ordner("briefe-punkt");
            fs::write(ordner.join(".halb.json"), "{").expect("halb");
            fs::write(ordner.join("ganz.json"), "{}").expect("ganz");
            assert!(Brief::lesen(ordner.join(".halb.json")).inhalt.is_err(), "Gegenprobe: gelesen wäre die halbe Datei ein Lesefehler");
            let briefe = Briefkasten::neu(&ordner).briefe().expect("lesen");
            assert_eq!(briefnamen(&briefe), ["ganz.json"]);
            assert!(briefe.iter().all(|brief| brief.inhalt.is_ok()));
            let gerade = Briefkasten::neu(&ordner).einwerfen(&JsonWert::Tafel(Vec::new())).expect("einwerfen");
            assert_eq!(briefnamen(&Briefkasten::neu(&ordner).briefe().expect("lesen")).len(), 2);
            assert!(gerade.exists());
            assert!(
                fs::read_dir(&ordner).expect("Ordner").flatten().filter(|eintrag| eintrag.file_name().to_string_lossy().starts_with('.')).count() == 1,
                "nur die gelegte halbe Datei bleibt, die Zwischendatei verschwindet"
            );
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn briefkasten_liest_sortiert_und_meldet_unlesbares_leer() {
            let ordner = ordner("briefe-lesen");
            for (name, roh) in [
                ("b.json", &b"{\"b\": 2}"[..]),
                ("a.json", b"{\"a\": 1}"),
                (".versteckt.json", b"{\"x\": 1}"),
                (".json", b"{\"x\": 1}"),
                ("c.txt", b"{\"x\": 1}"),
                ("g.JSON", b"{\"x\": 1}"),
                ("json", b"{\"x\": 1}"),
                ("d.json", b"[1, 2]"),
                ("e.json", b"{\"e\": \xff}"),
                ("h.json", b"\xef\xbb\xbf{}"),
                ("i.json", b"{\"i\": 1} x"),
                ("j.json", b""),
                ("k.json", b"{}"),
                ("ä.json", b"{\"umlaut\": \"\xc3\xa4\"}"),
            ] {
                fs::write(ordner.join(name), roh).expect("schreiben");
            }
            fs::create_dir(ordner.join("f.json")).expect("Ordner als Brief");
            let briefe = Briefkasten::neu(&ordner).briefe().expect("lesen");
            assert_eq!(briefnamen(&briefe), ["a.json", "b.json", "d.json", "e.json", "f.json", "h.json", "i.json", "j.json", "k.json", "ä.json"]);
            let lesbar: Vec<String> = briefe.iter().filter_map(|brief| brief.inhalt.as_ref().ok()).map(|paare| JsonSchreiber::ZEILE.text(&JsonWert::Tafel(paare.clone()))).collect();
            assert_eq!(lesbar, ["{\"a\": 1}", "{\"b\": 2}", "{}", "{\"umlaut\": \"ä\"}"]);
            assert_eq!(briefe[2].inhalt.as_ref().err().map(String::as_str), Some("kein JSON-Objekt"));
            assert!(briefe[3].inhalt.as_ref().is_err_and(|grund| grund.starts_with("kein UTF-8")));
            assert!(briefe[4].inhalt.is_err(), "Ordner ist unlesbar");
            assert!(Briefkasten::neu(ordner.join("fehlt")).briefe().expect("fehlender Ordner wie Python leer").is_empty());
            assert!(Briefkasten::neu(ordner.join("a.json")).briefe().is_err(), "Datei statt Ordner ist ein Fehler");
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn briefkasten_rundreise_des_beispielbriefs() {
            let ordner = ordner("briefe-beispiel");
            let (pfad, roh) = BEISPIELE[1];
            let name = pfad.strip_prefix("briefe/").expect("Briefname");
            fs::write(ordner.join(name), roh).expect("schreiben");
            let gelesen = Briefkasten::neu(&ordner).briefe().expect("lesen");
            assert_eq!(briefnamen(&gelesen), [name]);
            let neu = ordner.join("neu");
            fs::create_dir(&neu).expect("Ordner");
            let eingeworfen = Briefkasten::neu(&neu).einwerfen(&JsonWert::Tafel(gelesen[0].inhalt.clone().expect("Tafel"))).expect("einwerfen");
            assert_eq!(fs::read(eingeworfen).expect("lesen"), roh);
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn briefkasten_nebeneinander_verliert_nichts_und_zeigt_keine_zwischendatei() {
            let ordner = ordner("briefe-nebeneinander");
            let fertig = AtomicBool::new(false);
            let (schreiber, runden) = (8_u64, 40_u64);
            std::thread::scope(|bereich| {
                let leser = bereich.spawn(|| {
                    let mut blicke = 0;
                    while !fertig.load(Ordering::Acquire) || blicke == 0 {
                        for brief in Briefkasten::neu(&ordner).briefe().expect("lesen") {
                            assert!(!brief.name().starts_with('.'), "{}", brief.name());
                            assert!(brief.inhalt.is_ok(), "halber Brief sichtbar: {}", brief.name());
                        }
                        blicke += 1;
                    }
                });
                let werfer: Vec<_> = (0..schreiber)
                    .map(|nummer| {
                        let ordner = &ordner;
                        bereich.spawn(move || {
                            let kasten = Briefkasten::neu(ordner);
                            for runde in 0..runden {
                                kasten
                                    .einwerfen(&tafel(&[("schreiber", JsonWert::Ganz(nummer.to_string())), ("runde", JsonWert::Ganz(runde.to_string())), ("text", text(&"ä".repeat(500)))]))
                                    .expect("einwerfen");
                            }
                        })
                    })
                    .collect();
                for werfer in werfer {
                    werfer.join().expect("Schreiber");
                }
                fertig.store(true, Ordering::Release);
                leser.join().expect("Leser");
            });
            let briefe = Briefkasten::neu(&ordner).briefe().expect("lesen");
            let mut gesehen: Vec<String> = briefe
                .iter()
                .map(|brief| {
                    let paare = brief.inhalt.as_ref().expect("lesbar");
                    format!("{}/{}", json(paare.iter().find(|(name, _)| name == "schreiber").map(|(_, wert)| wert)), json(paare.iter().find(|(name, _)| name == "runde").map(|(_, wert)| wert)))
                })
                .collect();
            gesehen.sort();
            gesehen.dedup();
            assert_eq!(gesehen.len() as u64, schreiber * runden, "jeder Brief genau einmal");
            assert_eq!(eintraege(&ordner).len() as u64, schreiber * runden, "keine Zwischendatei bleibt liegen");
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn briefe_befehl_listet_namen_und_inhalt_oder_lesefehler() {
            let ordner = ordner("briefe-befehl");
            let pfad = ordner.to_string_lossy().into_owned();
            assert_eq!(BriefeBefehl::run(std::slice::from_ref(&pfad)).expect("leer"), format!("Keine Briefe in {pfad}"));
            fs::write(ordner.join("1.json"), "{\"art\": \"moment\", \"projekt\": \"p\"}").expect("schreiben");
            fs::write(ordner.join("2.json"), "[]").expect("schreiben");
            fs::write(ordner.join("3\nzeile.json"), "kaputt").expect("schreiben");
            fs::write(ordner.join(".4.json"), "{}").expect("schreiben");
            assert_eq!(
                BriefeBefehl::run(std::slice::from_ref(&pfad)).expect("Ausgabe"),
                "1.json  {\"art\": \"moment\", \"projekt\": \"p\"}\n2.json  Lesefehler: kein JSON-Objekt\n3\\nzeile.json  Lesefehler: Wert erwartet an Byte 0"
            );
            assert_eq!(BriefeBefehl::run(&[]).err().as_deref(), Some(BriefeBefehl::USAGE));
            assert_eq!(BriefeBefehl::run(&[pfad.clone(), pfad.clone()]).err().as_deref(), Some(BriefeBefehl::USAGE));
            let datei = format!("{pfad}/1.json");
            assert!(BriefeBefehl::run(&[datei]).is_err_and(|fehler| fehler.starts_with("Ordner nicht lesbar")));
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        const PROJEKTE: &[u8] = BEISPIELE[2].1;
        const NEU: &str = "{\"titel\": \"  Neue Werft \", \"github\": \"Besitzer/Neue_Werft.rs\", \"budget\": \"20.555\", \"gruendung\": {\"weg\": \"python\", \"idee\": \"Eine Idee mit genug Zeichen\", \"zeit\": 1.5}}";
        const NACH_ANLEGEN: &str = "{\n \"projekte\": {\n  \"beispiel\": {\n   \"titel\": \"Beispiel\",\n   \"github\": \"besitzer/beispiel\",\n   \"budget\": 25.0,\n   \"teilung\": \"woche\"\n  },\n  \"oelmuehle\": {\n   \"titel\": \"Ölmühle Süd\",\n   \"github\": \"besitzer/oelmuehle\",\n   \"budget\": 12.35,\n   \"gruendung\": {\n    \"weg\": \"rust\",\n    \"idee\": \"Eine kleine Mühle, die Öl presst – ganz ohne Lärm.\"\n   }\n  },\n  \"neue-werft-rs\": {\n   \"titel\": \"Neue Werft\",\n   \"github\": \"Besitzer/Neue_Werft.rs\",\n   \"budget\": 20.55,\n   \"gruendung\": {\n    \"weg\": \"python\",\n    \"idee\": \"Eine Idee mit genug Zeichen\",\n    \"zeit\": 1.5\n   }\n  }\n },\n \"chat_budget\": 10.0,\n \"gesamt_budget\": 200\n}";
        const NACH_STREICHEN: &str = "{\n \"projekte\": {\n  \"beispiel\": {\n   \"titel\": \"Beispiel Zwei\",\n   \"github\": \"besitzer/beispiel\",\n   \"budget\": 6.5,\n   \"teilung\": \"woche\"\n  },\n  \"oelmuehle\": {\n   \"titel\": \"Ölmühle Süd\",\n   \"github\": \"besitzer/oelmuehle\",\n   \"budget\": 3.87,\n   \"gruendung\": {\n    \"weg\": \"rust\",\n    \"idee\": \"Eine kleine Mühle, die Öl presst – ganz ohne Lärm.\"\n   },\n   \"teilung\": \"monat\"\n  }\n },\n \"chat_budget\": 12.0,\n \"gesamt_budget\": 500.0\n}";

        fn liste_aus(name: &str, roh: &[u8]) -> (std::path::PathBuf, Projektliste) {
            let ordner = ordner(name);
            let datei = ordner.join("projekte.json");
            fs::write(&datei, roh).expect("schreiben");
            let liste = Projektliste::oeffnen(&datei);
            (ordner, liste)
        }

        fn neu(roh: &str) -> JsonWert {
            JsonLeser::lesen(roh.as_bytes()).expect("Testeingabe")
        }

        fn recht(datei: &Path) -> u32 {
            fs::metadata(datei).expect("Metadaten").permissions().mode() & 0o777
        }

        #[test]
        fn projektliste_beginnt_mit_startwert_wie_python() {
            let ordner = ordner("projektliste-start");
            let datei = ordner.join("projekte.json");
            for roh in [None, Some(&b""[..]), Some(b"{"), Some(b"[1]"), Some(b"\xff"), Some(b"null")] {
                if let Some(roh) = roh {
                    fs::write(&datei, roh).expect("schreiben");
                }
                let liste = Projektliste::oeffnen(&datei);
                assert_eq!(JsonSchreiber::ZEILE.text(&liste.daten), "{\"projekte\": {}, \"chat_budget\": 10.0}");
                assert!(liste.projekte().is_empty());
                assert_eq!((liste.budget("chat"), liste.budget("fehlt"), liste.gesamt(), liste.reserviert(None), liste.frei(None)), (10.0, 0.0, 200.0, 0.0, 200.0));
                assert_eq!(liste.teilung("fehlt"), "tag");
            }
            assert_eq!(Projektliste::laden().datei, Path::new(Ort::PROJEKTLISTE));
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn projektliste_regeln_einzeln_erfuellt_und_gebrochen() {
            let (ordner, leer) = liste_aus("projektliste-regeln", b"{\"projekte\": {}}");
            let gruendung = "\"gruendung\": {\"weg\": \"rust\", \"idee\": \"Eine Idee mit genug Zeichen\"}";
            let gut = format!("{{\"titel\": \"Ölmühle Süd\", \"github\": \"besitzer/oelmuehle\", \"budget\": 25, {gruendung}}}");
            assert!(leer.pruefen(&neu(&gut)).is_empty(), "{:?}", leer.pruefen(&neu(&gut)));
            assert!(leer.pruefen(&neu("{\"titel\": \"Öl!\", \"github\": \"a/b\", \"budget\": true}")).is_empty(), "ohne Gründung gelten Name, Weg und Idee nicht");
            let regel = |stelle: usize| crate::Anmeldung::RULES[stelle].text;
            let faelle: [(usize, String); 14] = [
                (0, format!("{{\"titel\": \"Öl!\", \"github\": \"a/b\", \"budget\": 5, {gruendung}}}")),
                (0, format!("{{\"titel\": \" .Werft\", \"github\": \"a/b\", \"budget\": 5, {gruendung}}}")),
                (1, "{\"titel\": \"Werft\", \"github\": \"a/b\", \"budget\": 5, \"gruendung\": {\"weg\": \"go\", \"idee\": \"Eine Idee mit genug Zeichen\"}}".into()),
                (1, "{\"titel\": \"Werft\", \"github\": \"a/b\", \"budget\": 5, \"gruendung\": {\"idee\": \"Eine Idee mit genug Zeichen\"}}".into()),
                (2, "{\"titel\": \"Werft\", \"github\": \"a/b\", \"budget\": 5, \"gruendung\": {\"weg\": \"rust\", \"idee\": \"neun Zchn\"}}".into()),
                (2, format!("{{\"titel\": \"Werft\", \"github\": \"a/b\", \"budget\": 5, \"gruendung\": {{\"weg\": \"rust\", \"idee\": \"{}\"}}}}", "ä".repeat(2001))),
                (3, "{\"titel\": \" A \", \"github\": \"a/b\", \"budget\": 5}".into()),
                (3, format!("{{\"titel\": \"{}\", \"github\": \"a/b\", \"budget\": 5}}", "x".repeat(41))),
                (4, "{\"titel\": \"Werft\", \"github\": \"besitzer\", \"budget\": 5}".into()),
                (4, "{\"titel\": \"Werft\", \"github\": \"a/...\", \"budget\": 5}".into()),
                (4, "{\"titel\": \"Werft\", \"github\": \"a/b\\n\", \"budget\": 5}".into()),
                (5, "{\"titel\": \"Werft\", \"github\": \"a/b\", \"budget\": 0.995}".into()),
                (5, "{\"titel\": \"Werft\", \"github\": \"a/b\", \"budget\": \"12,5\"}".into()),
                (5, "{\"titel\": \"Werft\", \"github\": \"a/b\"}".into()),
            ];
            for (stelle, fall) in &faelle {
                assert_eq!(leer.pruefen(&neu(fall)), [regel(*stelle)], "{fall}");
            }
            for (fall, wert) in [("\"x\".repeat(10)", "x".repeat(10)), ("2000", "ä".repeat(2000))] {
                let roh = format!("{{\"titel\": \"Werft\", \"github\": \"a/b\", \"budget\": 5, \"gruendung\": {{\"weg\": \"javascript\", \"idee\": \"{wert}\"}}}}");
                assert!(leer.pruefen(&neu(&roh)).is_empty(), "{fall}");
            }
            assert!(leer.pruefen(&neu(&format!("{{\"titel\": \"{}\", \"github\": \"a/b\", \"budget\": 10000.004}}", "x".repeat(40)))).is_empty());
            let (_, voll) = liste_aus(
                "projektliste-regeln",
                &JsonSchreiber::ZEILE.text(&neu(&format!("{{\"projekte\": {{{}}}}}", (0..12).map(|zahl| format!("\"p{zahl}\": {{}}")).collect::<Vec<_>>().join(", ")))).into_bytes(),
            );
            assert_eq!(voll.projekte().len(), 12);
            assert_eq!(voll.pruefen(&neu(&gut)), [regel(6)]);
            let (_, elf) = liste_aus("projektliste-regeln", b"{\"projekte\": {\"oelmuehle\": {}}}");
            assert_eq!(elf.pruefen(&neu(&gut)), [regel(7)]);
            assert!(elf.pruefen(&neu("{\"titel\": \"Werft\", \"github\": \"x/Oelmuehle2\", \"budget\": 5}")).is_empty());
            assert_eq!(elf.pruefen(&neu("{\"titel\": \"Werft\", \"github\": \"x/OELMUEHLE\", \"budget\": 5}")), [regel(7)]);
            assert_eq!(crate::Anmeldung::RULES.len(), 8);
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn projektliste_kennung_slug_und_betrag_wie_python() {
            for (repo, kennung) in [
                ("besitzer/Mein_Projekt.rs", "mein-projekt-rs"),
                ("a/b/C--D", "c--d"),
                ("LEVOGNE/Werft", "werft"),
                ("x/...", ""),
                ("", ""),
                ("/", ""),
                ("nur-name", "nur-name"),
                ("a/xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx-yz", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx-"),
                ("a/İstanbul", "i-stanbul"),
                ("a/  Grün  Weg  ", "gr-n-weg"),
                ("a/-_-a-_-", "a"),
                ("a/ÆØÅ", ""),
            ] {
                assert_eq!(Projektliste::kennung(repo), kennung, "{repo}");
            }
            for (titel, slug) in
                [("Ölmühle Süd", "oelmuehle-sued"), ("Straße 7", "strasse-7"), ("ÄÖÜ äöü ß", "aeoeue-aeoeue-ss"), ("ẞig", "ssig"), ("  Hallo Welt!  ", "hallo-welt"), ("Café", "caf"), ("a/b", "b")]
            {
                assert_eq!(Projektliste::slug(titel), slug, "{titel}");
            }
            let betraege: [(&str, Option<f64>); 21] = [
                ("null", None),
                ("true", Some(1.0)),
                ("false", None),
                ("0.5", None),
                ("1", Some(1.0)),
                ("0.995", None),
                ("1.005", Some(1.0)),
                ("10000", Some(10000.0)),
                ("10000.004", Some(10000.0)),
                ("10000.005", Some(10000.0)),
                ("10000.006", None),
                ("\"12,5\"", None),
                ("\" 7.125 \"", Some(7.12)),
                ("\"1_0\"", Some(10.0)),
                ("\"inf\"", None),
                ("\"nan\"", None),
                ("\"\"", None),
                ("[]", None),
                ("{}", None),
                ("12345678901234567890", None),
                ("37.345", Some(37.34)),
            ];
            for (roh, erwartet) in betraege {
                assert_eq!(Projektliste::betrag(&neu(roh)), erwartet, "{roh}");
            }
            for (roh, erwartet) in [("1__0", None), ("_1", None), ("1_", None), ("1_.5", None), ("1e1_0", Some(1e10)), ("\u{a0}12.5\u{3000}", Some(12.5)), (" 12.5\u{1f}", None), ("0x10", None)] {
                assert_eq!(Projektliste::zahl_aus_text(roh), erwartet, "{roh:?}");
            }
            for (zahl, gerundet) in [(0.125, 0.12), (0.375, 0.38), (2.675, 2.67), (1.005, 1.0), (0.005, 0.01), (0.045, 0.04), (162.645, 162.65), (25.0 + 12.35, 37.35)] {
                assert_eq!(Projektliste::runden(zahl), gerundet, "{zahl}");
            }
            assert!(Projektliste::runden(f64::NAN).is_nan());
            assert_eq!(Projektliste::runden(f64::INFINITY), f64::INFINITY);
        }

        #[test]
        fn projektliste_rechnet_budgets_wie_python() {
            let (ordner, liste) = liste_aus("projektliste-rechnen", PROJEKTE);
            assert_eq!((liste.budget("beispiel"), liste.budget("chat"), liste.budget("fehlt")), (25.0, 10.0, 0.0));
            assert_eq!((liste.gesamt(), liste.reserviert(None), liste.reserviert(Some("beispiel"))), (200.0, 37.35, 12.35));
            assert_eq!((liste.frei(None), liste.frei(Some("beispiel"))), (162.65, 187.65));
            assert_eq!(liste.passt(None, 162.65), None);
            assert_eq!(liste.passt(None, 162.66).as_deref(), Some("Im Gesamtbudget sind nur noch 162.65 $ frei"));
            assert_eq!(liste.passt(Some("beispiel"), 187.65), None);
            assert_eq!((liste.teilung("beispiel"), liste.teilung("oelmuehle")), ("woche", "tag"));
            let (_, ohne) = liste_aus("projektliste-rechnen", b"{\"projekte\": {\"a\": {\"budget\": 150, \"teilung\": \"jahr\"}, \"b\": {\"budget\": 100.5}, \"c\": {\"budget\": \"x\"}, \"d\": 5}}");
            assert_eq!((ohne.gesamt(), ohne.reserviert(None), ohne.frei(None)), (250.5, 250.5, 0.0));
            assert_eq!(ohne.teilung("a"), "tag", "unbekannte Teilung");
            assert_eq!(ohne.passt(None, 0.0), None);
            assert!(ohne.passt(None, 0.01).is_some());
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn projektliste_schreibwege_schreiben_wie_python() {
            let (ordner, mut liste) = liste_aus("projektliste-schreiben", PROJEKTE);
            let datei = ordner.join("projekte.json");
            assert!(liste.anlegen(&neu("{\"titel\": \"A\", \"github\": \"a/b\", \"budget\": 5}")).is_err_and(|fehler| fehler == "Der Name ist 2 bis 40 Zeichen lang"));
            assert_eq!(fs::read(&datei).expect("lesen"), PROJEKTE, "gebrochene Regel schreibt nichts");
            assert_eq!(liste.anlegen(&neu(NEU)).as_deref(), Ok("neue-werft-rs"));
            assert_eq!(inhalt(&datei), NACH_ANLEGEN);
            assert_eq!(liste.anlegen(&neu(NEU)).err().as_deref(), Some("Dieses Repo ist schon angemeldet"));
            liste.aendern("beispiel", "Beispiel Zwei", 30.0).expect("ändern");
            assert_eq!((liste.budget("beispiel"), Projektliste::oeffnen(&datei).budget("beispiel")), (30.0, 30.0));
            assert!(liste.aendern("fehlt", "x", 1.0).is_err_and(|fehler| fehler.kind() == std::io::ErrorKind::NotFound));
            liste.budget_setzen("oelmuehle", 15.5, Some("monat")).expect("Budget");
            liste.budget_setzen("beispiel", 26.0, Some("jahr")).expect("Budget");
            liste.budget_setzen("chat", 12.0, None).expect("Budget");
            assert!(liste.budget_setzen("fehlt", 1.0, None).is_err());
            let gelesen = Projektliste::oeffnen(&datei);
            assert_eq!(
                (gelesen.budget("oelmuehle"), gelesen.teilung("oelmuehle"), gelesen.budget("beispiel"), gelesen.teilung("beispiel"), gelesen.budget("chat")),
                (15.5, "monat", 26.0, "woche", 12.0)
            );
            assert_eq!(liste.gesamt_setzen(50.0).ok(), Some(true));
            assert_eq!((liste.budget("beispiel"), liste.budget("oelmuehle"), liste.budget("neue-werft-rs"), liste.gesamt()), (6.5, 3.87, 5.13, 50.0));
            assert_eq!(liste.gesamt_setzen(500.0).ok(), Some(false));
            assert_eq!(liste.budget("beispiel"), 6.5, "Erhöhen kürzt nichts");
            liste.streichen("neue-werft-rs").expect("streichen");
            liste.streichen("fehlt").expect("streichen");
            assert_eq!(inhalt(&datei), NACH_STREICHEN);
            assert_eq!(eintraege(&ordner), ["projekte.json"], "keine Zwischendatei bleibt liegen");
            let (_, mut ohne) = liste_aus("projektliste-schreiben", b"{\"projekte\": {\"a\": {\"budget\": 150}, \"b\": {\"budget\": 100.5}}}");
            assert_eq!(ohne.gesamt_setzen(100.0).ok(), Some(true));
            assert_eq!(inhalt(&datei), "{\n \"projekte\": {\n  \"a\": {\n   \"budget\": 59.88\n  },\n  \"b\": {\n   \"budget\": 40.11\n  }\n },\n \"gesamt_budget\": 100.0\n}");
            let (_, mut klein) = liste_aus("projektliste-schreiben", b"{\"projekte\": {\"a\": {\"budget\": 25}}, \"gesamt_budget\": 200}");
            klein.gesamt_setzen(2.0).expect("Gesamt");
            assert_eq!(klein.budget("a"), 1.0, "nie unter 1 $");
            let (_, mut kaputt) = liste_aus("projektliste-schreiben", b"{\"projekte\": [1]}");
            assert_eq!(kaputt.anlegen(&neu("{\"titel\": \"Werft\", \"github\": \"a/b\", \"budget\": 5}")).as_deref(), Ok("b"));
            assert_eq!(inhalt(&datei), "{\n \"projekte\": {\n  \"b\": {\n   \"titel\": \"Werft\",\n   \"github\": \"a/b\",\n   \"budget\": 5.0\n  }\n }\n}");
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn unlesbare_projektliste_wird_nicht_ueberschrieben_und_gegenprobe() {
            let ordner = ordner("projektliste-defekt");
            let datei = ordner.join("projekte.json");
            for roh in [&b"{kaputt"[..], b"", b"[1]", b"null", b"\xff"] {
                fs::write(&datei, roh).expect("schreiben");
                let mut liste = Projektliste::oeffnen(&datei);
                assert!(liste.defekt, "{}", String::from_utf8_lossy(roh));
                assert!(liste.speichern().is_err_and(|fehler| fehler.to_string().contains("unlesbar")));
                assert!(liste.streichen("x").is_err() && liste.budget_setzen("chat", 5.0, None).is_err());
                assert!(liste.anlegen(&neu("{\"titel\": \"Werft\", \"github\": \"a/b\", \"budget\": 5}")).is_err_and(|fehler| fehler.starts_with("Projektliste nicht gespeichert")));
                assert_eq!(fs::read(&datei).expect("lesen"), roh, "die Datei bleibt, wie sie ist");
            }
            fs::remove_file(&datei).expect("weg");
            let mut fehlt = Projektliste::oeffnen(&datei);
            assert!(!fehlt.defekt, "eine fehlende Datei ist keine defekte");
            fehlt.anlegen(&neu("{\"titel\": \"Werft\", \"github\": \"a/b\", \"budget\": 5}")).expect("anlegen");
            assert!(datei.exists());
            let mut heil = Projektliste::oeffnen(&datei);
            assert!(!heil.defekt);
            heil.streichen("b").expect("speichern");
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn projektliste_speichert_atomar_mit_recht_0644() {
            let (ordner, mut liste) = liste_aus("projektliste-recht", PROJEKTE);
            let datei = ordner.join("projekte.json");
            fs::set_permissions(&datei, fs::Permissions::from_mode(0o600)).expect("Recht");
            let zwischen = ordner.join(".projekte.json.tmp");
            fs::write(&zwischen, "alt").expect("Zwischendatei");
            fs::set_permissions(&zwischen, fs::Permissions::from_mode(0o600)).expect("Recht");
            liste.streichen("fehlt").expect("speichern");
            assert_eq!(recht(&datei), 0o644, "auch wenn eine alte Zwischendatei mit 0600 lag");
            assert_eq!(eintraege(&ordner), ["projekte.json"]);
            let mut gesperrt = Projektliste::oeffnen(&ordner);
            assert!(gesperrt.streichen("fehlt").is_err(), "Schreibfehler wird gemeldet");
            assert!(gesperrt.anlegen(&neu("{\"titel\": \"Werft\", \"github\": \"a/b\", \"budget\": 5}")).is_err_and(|fehler| fehler.starts_with("Projektliste nicht gespeichert")));
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn projektliste_rundreise_mit_projekte_json_byte_fuer_byte() {
            let (ordner, mut liste) = liste_aus("projektliste-rundreise", PROJEKTE);
            let datei = ordner.join("projekte.json");
            assert_eq!(liste.projekte().iter().map(|(kennung, _)| kennung.as_str()).collect::<Vec<_>>(), ["beispiel", "oelmuehle"]);
            liste.streichen("fehlt").expect("speichern");
            assert_eq!(fs::read(&datei).expect("lesen"), PROJEKTE);
            liste.anlegen(&neu(NEU)).expect("anlegen");
            liste.streichen("neue-werft-rs").expect("streichen");
            assert_eq!(fs::read(&datei).expect("lesen"), PROJEKTE, "anlegen und streichen kehren zum Ausgang zurück");
            assert_eq!(JsonSchreiber::DATEI.text(&Projektliste::oeffnen(&datei).daten).as_bytes(), PROJEKTE);
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        const KASSE: &[u8] = BEISPIELE[3].1;
        const ANDERE: &str = r#"{"monat": "2026-12", "konten": {"beispiel": {"kosten": 2.0, "tage": {"2026-12-07": 0.5, "2026-12-09": 0.75}, "reparaturen": {"2026-12-09": 4}}, "chat": {"kosten": 9.5, "tage": {"2026-12-09": 9.5}, "reparaturen": {}}}}"#;
        const MITTWOCH: i64 = 1_796_817_600;
        const GEBUCHT: &str = "{\n \"monat\": \"2026-12\",\n \"konten\": {\n  \"beispiel\": {\n   \"kosten\": 3.3916,\n   \"tage\": {\n    \"2026-12-08\": 1.2,\n    \"2026-12-09\": 2.1916\n   },\n   \"reparaturen\": {\n    \"2026-12-09\": 4\n   }\n  },\n  \"chat\": {\n   \"kosten\": 0.0,\n   \"tage\": {},\n   \"reparaturen\": {}\n  },\n  \"\\u00f6lm\\u00fchle\": {\n   \"kosten\": 0.0001,\n   \"tage\": {\n    \"2026-12-09\": 0.0001\n   },\n   \"reparaturen\": {}\n  }\n }\n}";

        fn kassen(name: &str, andere: &str) -> (std::path::PathBuf, std::path::PathBuf, Vec<std::path::PathBuf>) {
            let ordner = ordner(name);
            let eigen = ordner.join("ki-kasse.json");
            fs::write(&eigen, KASSE).expect("Kasse");
            let fremd = ordner.join("andere.json");
            fs::write(&fremd, andere).expect("andere Kasse");
            (ordner, eigen, vec![fremd])
        }

        fn projekte() -> Projektliste {
            Projektliste { datei: std::path::PathBuf::new(), daten: JsonLeser::lesen(PROJEKTE).expect("Projektliste"), defekt: false }
        }

        fn konten(kasse: &JsonWert) -> Vec<String> {
            match kasse.feld("konten") {
                Some(JsonWert::Tafel(paare)) => paare.iter().map(|(name, _)| name.clone()).collect(),
                anders => panic!("Konten fehlen: {anders:?}"),
            }
        }

        #[test]
        fn kikasse_gilt_im_eigenen_abrechnungszeitraum_wie_python() {
            let (ordner, eigen, andere) = kassen("kasse-zeitraum", ANDERE);
            let reset = (17, 10 * 3_600 + 19 * 60);
            let im_zeitraum = KiKasse::oeffnen_mit(&eigen, &andere, "beispiel", MITTWOCH, reset);
            assert_eq!(im_zeitraum.monat(), "2026-11-17T10:19", "der Schlüssel der Kasse ist der Beginn des Zeitraums");
            assert_eq!(im_zeitraum.zeitraum_tage(), (Uhr::tage(2026, 11, 17), Uhr::tage(2026, 12, 17)));
            assert_eq!(im_zeitraum.monatsende(), Uhr::tage(2026, 12, 17), "Tagesgeld und Wochengeld rechnen bis zum Reset, nicht bis zum Monatsende");
            assert_eq!(im_zeitraum.wochenstart(), Uhr::tage(2026, 12, 7));
            assert_eq!(konten(&im_zeitraum.daten).len(), 3, "eine Kasse des Kalendermonats gilt weiter, solange der Zeitraum davor begann");
            assert!(
                JsonSchreiber::ZEILE
                    .text(&im_zeitraum.lage(&Projektliste::oeffnen(&ordner.join("fehlt.json"))))
                    .contains(r#""monatstage": 30, "beginn": "2026-11-17T10:19+01:00", "ende": "2026-12-17T10:19+01:00""#)
            );
            let neu_im_zeitraum = KiKasse::oeffnen_mit(&eigen, &andere, "beispiel", MITTWOCH + 11 * 86_400, reset);
            assert_eq!(neu_im_zeitraum.monat(), "2026-12-17T10:19");
            assert_eq!(konten(&neu_im_zeitraum.daten).len(), 0, "ein neuer Zeitraum beginnt mit leerer Kasse");
            assert_eq!(konten(&neu_im_zeitraum.andere[0]).len(), 0, "auch die anderen Kassen");
            assert_eq!(neu_im_zeitraum.wochenstart(), Uhr::tage(2026, 12, 17), "die Woche beginnt nie vor dem Zeitraum");
            assert_eq!(neu_im_zeitraum.monatsende(), Uhr::tage(2027, 1, 17));
            let kalender = KiKasse::oeffnen_mit(&eigen, &andere, "beispiel", MITTWOCH + 11 * 86_400, (1, 0));
            assert_eq!((kalender.monat().as_str(), konten(&kalender.daten).len()), ("2026-12", 3), "gegenprobe: ohne eigenen Reset gilt der Kalendermonat");
            assert_eq!(kalender.wochenstart(), Uhr::tage(2026, 12, 14));
            let mut buchung = KiKasse::oeffnen_mit(&eigen, &andere, "beispiel", MITTWOCH + 11 * 86_400, reset);
            buchung.buchen_um(MITTWOCH + 11 * 86_400, 1.0, false).expect("buchen");
            let gespeichert = fs::read_to_string(&eigen).expect("Kasse");
            assert!(gespeichert.contains(r#""monat": "2026-12-17T10:19""#), "{gespeichert}");
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn kikasse_wechselt_den_monat_nach_berliner_zeit() {
            let (ordner, eigen, andere) = kassen("kasse-monat", ANDERE);
            let silvester = Uhr::tage(2027, 1, 1) * 86_400 - 3_600;
            let faelle = [
                (silvester - 1, "2026-12", "2026-12-31", 3),
                (silvester, "2027-01", "2027-01-01", 0),
                (1_774_994_399, "2026-03", "2026-03-31", 0),
                (1_774_994_400, "2026-04", "2026-04-01", 0),
                (1_764_543_599, "2025-11", "2025-11-30", 0),
                (1_764_543_600, "2025-12", "2025-12-01", 0),
                (MITTWOCH, "2026-12", "2026-12-09", 3),
            ];
            for (zeit, monat, tag, anzahl) in faelle {
                let kasse = KiKasse::oeffnen(&eigen, &andere, "beispiel", zeit);
                assert_eq!((kasse.monat().as_str(), kasse.tag().as_str()), (monat, tag), "{zeit}");
                assert_eq!(konten(&kasse.daten).len(), anzahl, "{zeit}");
                if anzahl == 0 {
                    let leer = format!("{{\"monat\": \"{monat}\", \"konten\": {{}}}}");
                    assert_eq!(JsonSchreiber::ZEILE.text(&kasse.daten), leer, "fremder Monat ergibt eine leere Kasse");
                    assert_eq!(JsonSchreiber::ZEILE.text(&kasse.andere[0]), leer, "auch die anderen Kassen");
                    assert_eq!((kasse.monat_kosten(None), kasse.gesamt()), (0.0, 0.0));
                }
            }
            let kaputt: [&[u8]; 9] = [
                b"{\"monat\": \"2026-12\", \"konten\": []}",
                b"{\"monat\": \"2026-12\", \"konten\": null}",
                b"{\"monat\": \"2026-12\", \"konten\": \"x\"}",
                b"{\"monat\": \"2026-12\"}",
                b"{\"monat\": 202612, \"konten\": {\"beispiel\": {\"kosten\": 5}}}",
                b"[1]",
                b"{\"monat\": \"2026-12\", \"konten\": {\"beispiel\"",
                b"",
                b"\xff",
            ];
            for roh in kaputt {
                fs::write(&eigen, roh).expect("schreiben");
                let kasse = KiKasse::oeffnen(&eigen, &andere, "beispiel", MITTWOCH);
                assert_eq!(JsonSchreiber::ZEILE.text(&kasse.daten), "{\"monat\": \"2026-12\", \"konten\": {}}", "{}", String::from_utf8_lossy(roh));
                assert_eq!((kasse.monat_kosten(None), kasse.gesamt()), (2.0, 11.5), "die andere Kasse zählt weiter");
            }
            fs::remove_file(&eigen).expect("löschen");
            assert!(konten(&KiKasse::oeffnen(&eigen, &andere, "beispiel", MITTWOCH).daten).is_empty(), "fehlende Datei ist eine leere Kasse");
            fs::write(&eigen, "{\"monat\": \"2026-12\", \"konten\": {\"beispiel\": {\"kosten\": 1}}, \"extra\": true}").expect("schreiben");
            let kasse = KiKasse::oeffnen(&eigen, &andere, "beispiel", MITTWOCH);
            assert_eq!(JsonSchreiber::ZEILE.text(&kasse.daten), "{\"monat\": \"2026-12\", \"konten\": {\"beispiel\": {\"kosten\": 1}}, \"extra\": true}", "Gegenprobe: passender Monat bleibt");
            assert_eq!((kasse.monat_kosten(None), kasse.gesamt()), (3.0, 12.5));
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn kikasse_rechnet_summen_und_lage_wie_python() {
            let (ordner, eigen, andere) = kassen("kasse-lage", ANDERE);
            let liste = projekte();
            let beispiel = KiKasse::oeffnen(&eigen, &andere, "beispiel", MITTWOCH);
            assert_eq!((beispiel.monat_kosten(None), beispiel.heute_kosten(), beispiel.heute_reparaturen(), beispiel.gesamt(), beispiel.woche_kosten()), (5.1416, 2.6916, 7.0, 14.6417, 4.3916));
            assert_eq!((beispiel.monat_kosten(Some("chat")), beispiel.monat_kosten(Some("fehlt"))), (9.5, 0.0));
            let python = [
                (
                    "beispiel",
                    MITTWOCH,
                    r#"{"teilung": "woche", "budget": 25.0, "monat": 5.14, "heute": 2.69, "tagesgeld": 0.98, "woche": 4.39, "wochengeld": 6.79, "rest": 19.86, "resttage": 23, "datum": "2026-12-09", "monatstage": 31, "beginn": "2026-12-01T00:00+01:00", "ende": "2027-01-01T00:00+01:00", "wochentage": 7, "wochenrest": 25}"#,
                ),
                (
                    "chat",
                    MITTWOCH,
                    r#"{"teilung": "tag", "budget": 10.0, "monat": 9.5, "heute": 9.5, "tagesgeld": 0.43, "woche": 9.5, "wochengeld": 2.8, "rest": 0.5, "resttage": 23, "datum": "2026-12-09", "monatstage": 31, "beginn": "2026-12-01T00:00+01:00", "ende": "2027-01-01T00:00+01:00", "wochentage": 7, "wochenrest": 25}"#,
                ),
                (
                    "ölmühle",
                    MITTWOCH,
                    r#"{"teilung": "tag", "budget": 0.0, "monat": 0.0, "heute": 0.0, "tagesgeld": 0.0, "woche": 0.0, "wochengeld": 0.0, "rest": 0.0, "resttage": 23, "datum": "2026-12-09", "monatstage": 31, "beginn": "2026-12-01T00:00+01:00", "ende": "2027-01-01T00:00+01:00", "wochentage": 7, "wochenrest": 25}"#,
                ),
                (
                    "chat",
                    1_764_633_600,
                    r#"{"teilung": "tag", "budget": 10.0, "monat": 0.0, "heute": 0.0, "tagesgeld": 0.33, "woche": 0, "wochengeld": 2.26, "rest": 10.0, "resttage": 30, "datum": "2025-12-02", "monatstage": 31, "beginn": "2025-12-01T00:00+01:00", "ende": "2026-01-01T00:00+01:00", "wochentage": 7, "wochenrest": 31}"#,
                ),
                (
                    "chat",
                    1_796_122_800,
                    r#"{"teilung": "tag", "budget": 10.0, "monat": 9.5, "heute": 0.0, "tagesgeld": 0.02, "woche": 0, "wochengeld": 0.1, "rest": 0.5, "resttage": 31, "datum": "2026-12-01", "monatstage": 31, "beginn": "2026-12-01T00:00+01:00", "ende": "2027-01-01T00:00+01:00", "wochentage": 6, "wochenrest": 31}"#,
                ),
                (
                    "chat",
                    1_798_455_600,
                    r#"{"teilung": "tag", "budget": 10.0, "monat": 9.5, "heute": 0.0, "tagesgeld": 0.12, "woche": 0, "wochengeld": 0.5, "rest": 0.5, "resttage": 4, "datum": "2026-12-28", "monatstage": 31, "beginn": "2026-12-01T00:00+01:00", "ende": "2027-01-01T00:00+01:00", "wochentage": 4, "wochenrest": 4}"#,
                ),
                (
                    "chat",
                    1_798_714_800,
                    r#"{"teilung": "tag", "budget": 10.0, "monat": 9.5, "heute": 0.0, "tagesgeld": 0.5, "woche": 0, "wochengeld": 0.5, "rest": 0.5, "resttage": 1, "datum": "2026-12-31", "monatstage": 31, "beginn": "2026-12-01T00:00+01:00", "ende": "2027-01-01T00:00+01:00", "wochentage": 4, "wochenrest": 4}"#,
                ),
                (
                    "chat",
                    1_803_812_400,
                    r#"{"teilung": "tag", "budget": 10.0, "monat": 0.0, "heute": 0.0, "tagesgeld": 10.0, "woche": 0, "wochengeld": 10.0, "rest": 10.0, "resttage": 1, "datum": "2027-02-28", "monatstage": 28, "beginn": "2027-02-01T00:00+01:00", "ende": "2027-03-01T00:00+01:00", "wochentage": 7, "wochenrest": 7}"#,
                ),
            ];
            for (konto, zeit, erwartet) in python {
                let lage = KiKasse::oeffnen(&eigen, &andere, konto, zeit).lage(&liste);
                assert_eq!(JsonSchreiber::ZEILE.text(&lage), erwartet, "{konto} {zeit}");
            }
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn kikasse_rundet_und_summiert_wie_python() {
            for (zahl, stellen, python) in [(0.125, 2, 0.12), (0.375, 2, 0.38), (2.675, 2, 2.67), (0.000_05, 4, 0.0001), (1.000_15, 4, 1.0002), (1.234_56, 4, 1.2346)] {
                assert_eq!(Projektliste::runden_auf(zahl, stellen), python, "round({zahl}, {stellen})");
            }
            assert_eq!((format!("{:.0}", 2.5), format!("{:.0}", 0.5), format!("{:.2}", 0.425)), ("2".to_owned(), "0".to_owned(), "0.42".to_owned()));
            assert_eq!(KiKasse::summe([0.1; 10].into_iter()), 1.0, "sum([0.1] * 10) ist in Python 1.0");
            assert_eq!(KiKasse::summe([1e100, 1.0, -1e100].into_iter()), 1.0);
            assert_eq!(KiKasse::summe([f64::INFINITY, 1.0].into_iter()), f64::INFINITY);
            assert_eq!(KiKasse::summe(std::iter::empty()), 0.0);
            let eins = |wert: Option<&JsonWert>| JsonSchreiber::ZEILE.text(&KiKasse::plus_eins(wert));
            assert_eq!(
                [eins(None), eins(Some(&JsonWert::Ganz("29".into()))), eins(Some(&JsonWert::Komma(2.0))), eins(Some(&JsonWert::Wahrheit(true))), eins(Some(&text("x")))],
                ["1", "30", "3.0", "2", "1"]
            );
            assert_eq!(eins(Some(&JsonWert::Ganz("99999999999999999999".into()))), i64::MAX.to_string(), "Überlauf bleibt am Rand");
        }

        #[test]
        fn kikasse_zaehlt_bauten_je_modell_und_rechnet_anteile_ueber_alle_kassen() {
            let (ordner, eigen, andere) = kassen("kasse-bauten", ANDERE);
            let mut kasse = KiKasse::oeffnen(&eigen, &andere, "beispiel", MITTWOCH);
            let vorher = kasse.anteile();
            for modell in ["sonnet", "sonnet", "opus", "opus", "opus", "fable"] {
                kasse.bau_zaehlen(modell).expect("zählen");
            }
            let neu = KiKasse::oeffnen(&eigen, &andere, "beispiel", MITTWOCH);
            let zahlen = neu.bauten();
            let zahl = |name: &str| zahlen.iter().find(|(modell, _)| modell == name).map_or(0, |(_, zahl)| *zahl);
            assert_eq!((zahl("sonnet"), zahl("opus"), zahl("fable")), (2, 3, 1));
            let anteile = neu.anteile();
            let anteil = |name: &str| anteile.iter().find(|(modell, _)| modell == name).map_or(0.0, |(_, anteil)| *anteil);
            let summe: i64 = zahlen.iter().map(|(_, zahl)| *zahl).sum();
            assert_eq!(anteil("fable"), (1000.0 / summe as f64).round() / 10.0);
            assert!(anteil("opus") > anteil("sonnet") && anteil("sonnet") > anteil("fable"));
            let mut zweites = KiKasse::oeffnen(&eigen, &andere, "chat", MITTWOCH);
            zweites.bau_zaehlen("haiku").expect("zählen");
            assert_eq!(zweites.bauten().iter().map(|(_, zahl)| *zahl).sum::<i64>(), summe + 1, "alle Konten zählen zusammen");
            assert!(vorher.iter().map(|(_, anteil)| *anteil).sum::<f64>() <= 100.1, "Gegenprobe: vorher gab es höchstens die Altlast");
            assert!(KiKasse::oeffnen(&eigen.with_extension("leer"), &[], "x", MITTWOCH).anteile().is_empty(), "ohne Bauten keine Anteile");
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn kikasse_sperrt_nach_denselben_grenzen_wie_python() {
            let (ordner, eigen, andere) = kassen("kasse-grenzen", ANDERE);
            let liste = projekte();
            let ruhig = text("keine Abfrage");
            let console = |monat: &str, kosten: f64| tafel(&[("monat", text(monat)), ("tower", tafel(&[("kosten", JsonWert::Komma(kosten))]))]);
            let mut beispiel = KiKasse::oeffnen(&eigen, &andere, "beispiel", MITTWOCH);
            assert_eq!((beispiel.sperre(&liste, &ruhig, true), beispiel.sperre(&liste, &ruhig, false)), (None, None));
            let chat = KiKasse::oeffnen(&eigen, &andere, "chat", MITTWOCH);
            assert_eq!(chat.sperre(&liste, &ruhig, false).as_deref(), Some("Tagesgeld von 0.43 $ verbraucht, morgen geht es weiter"));
            let oelmuehle = KiKasse::oeffnen(&eigen, &andere, "ölmühle", MITTWOCH);
            assert_eq!(oelmuehle.sperre(&liste, &ruhig, false).as_deref(), Some("Monatsbudget von 0 $ verbraucht"));
            assert_eq!(beispiel.echt(&console("2026-12", 500.0)), 500.0);
            assert_eq!(beispiel.sperre(&liste, &console("2026-12", 500.0), false).as_deref(), Some("Gesamtbudget von 200 $ für diesen Monat verbraucht"));
            assert_eq!(beispiel.sperre(&liste, &console("2026-12", 200.0), false).as_deref(), Some("Gesamtbudget von 200 $ für diesen Monat verbraucht"), "Grenze gilt ab Gleichstand");
            assert_eq!(beispiel.sperre(&liste, &console("2026-12", 199.99), false), None);
            let mit_fehler = tafel(&[("fehler", text("x")), ("monat", text("2026-12")), ("tower", tafel(&[("kosten", JsonWert::Komma(500.0))]))]);
            for anders in [
                mit_fehler,
                console("2026-11", 500.0),
                console("2026-12", 1.0),
                tafel(&[("monat", text("2026-12")), ("tower", tafel(&[]))]),
                tafel(&[("monat", text("2026-12")), ("tower", JsonWert::Liste(vec![JsonWert::Nichts]))]),
            ] {
                assert_eq!(beispiel.echt(&anders), 14.6417, "{}", JsonSchreiber::ZEILE.text(&anders));
            }
            for _ in 0..22 {
                beispiel.buchen_um(MITTWOCH, 0.0, true).expect("buchen");
            }
            assert_eq!(beispiel.heute_reparaturen(), 29.0);
            assert_eq!(beispiel.sperre(&liste, &ruhig, true), None, "29 Reparaturen sind erlaubt");
            for _ in 0..40 {
                beispiel.buchen_um(MITTWOCH, 0.0, true).expect("buchen");
            }
            assert_eq!(beispiel.heute_reparaturen(), 69.0, "Reparaturen werden nur gezählt");
            assert_eq!(beispiel.sperre(&liste, &ruhig, true), None, "keine Tagesgrenze für Reparaturen, nur das Budget sperrt (2026-12-09)");
            assert_eq!(beispiel.sperre(&liste, &ruhig, false), None);
            beispiel.buchen_um(MITTWOCH, 2.39, false).expect("buchen");
            assert_eq!((beispiel.woche_kosten(), beispiel.wochengeld(&liste)), (6.7816, 6.79));
            assert_eq!(beispiel.sperre(&liste, &ruhig, false), None);
            beispiel.buchen_um(MITTWOCH, 0.01, false).expect("buchen");
            assert_eq!(beispiel.sperre(&liste, &ruhig, false).as_deref(), Some("Wochengeld von 6.79 $ verbraucht, Montag geht es weiter"));
            beispiel.buchen_um(MITTWOCH, 18.0, false).expect("buchen");
            assert_eq!(beispiel.sperre(&liste, &ruhig, true).as_deref(), Some("Monatsbudget von 25 $ verbraucht"));
            let mut zweite = KiKasse::oeffnen(&eigen, &andere, "oelmuehle", MITTWOCH);
            zweite.buchen_um(MITTWOCH, 0.5, false).expect("buchen");
            assert_eq!((zweite.teilung(&liste), zweite.tagesgeld(&liste)), ("tag", 0.5369565217391304));
            assert_eq!(zweite.sperre(&liste, &ruhig, false), None);
            zweite.buchen_um(MITTWOCH, 0.04, false).expect("buchen");
            assert_eq!(zweite.sperre(&liste, &ruhig, false).as_deref(), Some("Tagesgeld von 0.54 $ verbraucht, morgen geht es weiter"));
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn kikasse_bucht_und_streicht_wie_python() {
            let (ordner, eigen, andere) = kassen("kasse-buchen", ANDERE);
            KiKasse::oeffnen(&eigen, &andere, "beispiel", MITTWOCH).buchen_um(MITTWOCH, 0.25, true).expect("buchen");
            KiKasse::oeffnen(&eigen, &andere, "neu", MITTWOCH).buchen_um(MITTWOCH, 1.234_56, false).expect("buchen");
            KiKasse::oeffnen(&eigen, &andere, "neu", MITTWOCH).buchen_um(MITTWOCH, 0.000_04, true).expect("buchen");
            let neu = ",\n  \"neu\": {\n   \"kosten\": 1.2346,\n   \"tage\": {\n    \"2026-12-09\": 1.2346\n   },\n   \"reparaturen\": {\n    \"2026-12-09\": 1\n   }\n  }\n }\n}";
            assert_eq!(inhalt(&eigen), format!("{}{neu}", GEBUCHT.strip_suffix("\n }\n}").expect("Ende")));
            KiKasse::oeffnen(&eigen, &andere, "neu", MITTWOCH).streichen().expect("streichen");
            assert_eq!(inhalt(&eigen), GEBUCHT);
            assert_eq!(inhalt(&andere[0]), ANDERE, "nur die eigene Kasse wird beschrieben");
            assert_eq!(eintraege(&ordner), ["andere.json", "ki-kasse.json", "ki-kasse.lock"], "Sperrdatei wie Python, keine Zwischendatei");
            let unberuehrt = "{\"monat\": \"2026-12\", \"konten\": {\"x\": null, \"y\": 1}}";
            fs::write(&eigen, unberuehrt).expect("schreiben");
            for konto in ["fehlt", "x"] {
                KiKasse::oeffnen(&eigen, &andere, konto, MITTWOCH).streichen().expect("streichen");
                assert_eq!(inhalt(&eigen), unberuehrt, "{konto}: nichts gestrichen, nichts geschrieben");
            }
            KiKasse::oeffnen(&eigen, &andere, "y", MITTWOCH).streichen().expect("streichen");
            assert_eq!(inhalt(&eigen), "{\n \"monat\": \"2026-12\",\n \"konten\": {\n  \"x\": null\n }\n}", "x bleibt, weil Python ein null-Konto nie gespeichert streicht");
            fs::write(&eigen, "{\"monat\": \"2026-12\", \"konten\": {\"beispiel\": 5, \"chat\": {\"kosten\": \"x\", \"tage\": [], \"reparaturen\": {\"2026-12-09\": 2.0}}}}").expect("schreiben");
            KiKasse::oeffnen(&eigen, &andere, "beispiel", MITTWOCH).buchen_um(MITTWOCH, 1.0, false).expect("buchen");
            KiKasse::oeffnen(&eigen, &andere, "chat", MITTWOCH).buchen_um(MITTWOCH, 0.5, true).expect("buchen");
            let leser = JsonLeser::lesen(inhalt(&eigen).as_bytes()).expect("lesbar");
            assert_eq!(
                JsonSchreiber::ZEILE.text(&leser),
                "{\"monat\": \"2026-12\", \"konten\": {\"beispiel\": {\"kosten\": 1.0, \"tage\": {\"2026-12-09\": 1.0}, \"reparaturen\": {}}, \"chat\": {\"kosten\": 0.5, \"tage\": {\"2026-12-09\": 0.5}, \"reparaturen\": {\"2026-12-09\": 3.0}}}}",
                "kaputte Konten werden beim Buchen geheilt"
            );
            fs::write(&eigen, "{\"monat\": \"2026-11\", \"konten\": {\"beispiel\": {\"kosten\": 7.0, \"tage\": {}, \"reparaturen\": {}}}}").expect("schreiben");
            let mut kasse = KiKasse::oeffnen(&eigen, &andere, "beispiel", MITTWOCH - 31 * 86_400);
            assert_eq!(kasse.monat_kosten(None), 7.0, "im November gilt die Novemberkasse");
            kasse.buchen_um(MITTWOCH, 0.5, false).expect("buchen");
            assert_eq!(
                JsonSchreiber::ZEILE.text(&kasse.daten),
                "{\"monat\": \"2026-12\", \"konten\": {\"beispiel\": {\"kosten\": 0.5, \"tage\": {\"2026-12-09\": 0.5}, \"reparaturen\": {}}}}",
                "Buchen im neuen Monat beginnt leer"
            );
            assert_eq!(kasse.monat_kosten(None), 0.5, "die anderen Kassen gelten wie in Python ab dem Öffnen");
            assert_eq!(KiKasse::oeffnen(&eigen, &andere, "beispiel", MITTWOCH).monat_kosten(None), 2.5);
            let mut ohne = KiKasse::oeffnen(&ordner.join("fehlt").join("ki-kasse.json"), &[], "beispiel", MITTWOCH);
            assert!(ohne.buchen_um(MITTWOCH, 1.0, false).is_err() && ohne.streichen().is_err(), "Schreibfehler wird gemeldet, keine Panik");
            fs::remove_file(&eigen).expect("löschen");
            let vorher = Uhr::jetzt() as i64;
            let mut jetzt = KiKasse::oeffnen(&eigen, &[], "beispiel", MITTWOCH);
            jetzt.buchen(0.5, true).expect("buchen");
            assert!(jetzt.zeit >= vorher, "buchen rechnet mit der Uhr, nicht mit der Öffnungszeit");
            let gelesen = KiKasse::oeffnen(&eigen, &[], "beispiel", jetzt.zeit);
            assert_eq!((gelesen.monat_kosten(None), gelesen.heute_kosten(), gelesen.heute_reparaturen()), (0.5, 0.5, 1.0));
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn kikasse_rundreise_mit_ki_kasse_json_byte_fuer_byte() {
            let (ordner, eigen, andere) = kassen("kasse-rundreise", ANDERE);
            let mut kasse = KiKasse::oeffnen(&eigen, &andere, "beispiel", MITTWOCH);
            assert_eq!(JsonSchreiber::KASSE.text(&kasse.daten).as_bytes(), KASSE);
            assert_eq!(konten(&kasse.daten), ["beispiel", "chat", "ölmühle"]);
            kasse.buchen_um(MITTWOCH, 0.0, false).expect("buchen");
            assert_eq!(fs::read(&eigen).expect("lesen"), KASSE, "Buchen von 0 am selben Tag ändert kein Byte");
            let mut neu = KiKasse::oeffnen(&eigen, &andere, "neu", MITTWOCH);
            neu.buchen_um(MITTWOCH, 1.0, true).expect("buchen");
            neu.streichen().expect("streichen");
            assert_eq!(fs::read(&eigen).expect("lesen"), KASSE, "buchen und streichen kehren zum Ausgang zurück");
            for (heim, datei) in [("/srv/seite", "/srv/seite/ki-kasse.json"), ("/srv/pruef", "/srv/pruef/strecke/ki-kasse.json"), ("/home/fremd", "/srv/pruef/strecke/ki-kasse.json")] {
                let ort = Ort::aus(Some(heim.into()), None, ordner.clone()).expect("Ort");
                assert_eq!(KiKasse::fuer(&ort, "beispiel").datei, Path::new(datei), "{heim}");
            }
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        mod passkeys {
            use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};

            use crate::fundament::tests::Geraet;
            use crate::{Dice, Part, Passkeys};

            const HERKUNFT: &str = "https://werft.example.org";

            fn speicher(name: &str) -> (PathBuf, Passkeys) {
                let ordner = super::super::ordner(name);
                let passkeys = Passkeys::an(&ordner.join("passkeys.json"));
                (ordner, passkeys)
            }

            fn code(passkeys: &Passkeys, jetzt: f64) -> String {
                passkeys.ausstellen(jetzt).expect("Code")
            }

            #[test]
            fn code_ist_zehn_zeichen_lang_und_steht_nur_als_hash_in_der_datei() {
                let (_, passkeys) = speicher("passkeys-code-hash");
                let code = code(&passkeys, 100.0);
                assert_eq!(code.len(), Passkeys::CODE_LAENGE);
                assert!(code.bytes().all(|zeichen| b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789".contains(&zeichen)), "{code}");
                let datei = fs::read_to_string(&passkeys.datei).expect("Datei");
                assert!(!datei.contains(&code), "Klartext in der Datei: {datei}");
                assert!(datei.contains(&crate::Secret::digest(&code)), "{datei}");
                assert_eq!(fs::metadata(&passkeys.datei).expect("Rechte").permissions().mode() & 0o777, 0o600);
                assert_eq!(Passkeys::anzeige(&code).len(), Passkeys::CODE_LAENGE + 1);
            }

            #[test]
            fn code_wird_beim_ersten_gebrauch_verbraucht() {
                let (_, passkeys) = speicher("passkeys-code-verbraucht");
                let code = code(&passkeys, 100.0);
                assert!(passkeys.verbrauchen(&code, 101.0).expect("Prüfung"), "erster Gebrauch");
                assert!(!passkeys.verbrauchen(&code, 102.0).expect("Prüfung"), "zweiter Gebrauch");
                assert!(!fs::read_to_string(&passkeys.datei).expect("Datei").contains(&crate::Secret::digest(&code)), "Hash bleibt nicht stehen");
            }

            #[test]
            fn falscher_code_verbraucht_den_richtigen_nicht() {
                let (_, passkeys) = speicher("passkeys-code-falsch");
                let code = code(&passkeys, 100.0);
                for falsch in ["", "AAAAAAAAAA", "AAAAA-AAAAA", &code[1..], &format!("{code}X"), "ÄÖÜ"] {
                    assert!(!passkeys.verbrauchen(falsch, 101.0).expect("Prüfung"), "{falsch:?}");
                }
                assert!(passkeys.verbrauchen(&code, 102.0).expect("Prüfung"), "der richtige gilt weiter");
            }

            #[test]
            fn code_gilt_bis_zum_ablauf_und_nicht_darueber() {
                let (_, passkeys) = speicher("passkeys-code-ablauf");
                let kurz = code(&passkeys, 100.0);
                assert!(passkeys.verbrauchen(&kurz, 100.0 + Passkeys::CODE_FRIST - 1.0).expect("Prüfung"), "kurz vor Ablauf");
                let spaet = code(&passkeys, 100.0);
                assert!(!passkeys.verbrauchen(&spaet, 100.0 + Passkeys::CODE_FRIST).expect("Prüfung"), "genau zum Ablauf");
                assert!(!fs::read_to_string(&passkeys.datei).expect("Datei").contains(&crate::Secret::digest(&spaet)), "abgelaufene Einträge werden entfernt");
            }

            #[test]
            fn neuer_code_ersetzt_den_alten() {
                let (_, passkeys) = speicher("passkeys-code-ersetzt");
                let alt = code(&passkeys, 100.0);
                let neu = code(&passkeys, 110.0);
                assert_ne!(alt, neu);
                assert!(!passkeys.verbrauchen(&alt, 111.0).expect("Prüfung"), "der alte Code ist ungültig");
                assert!(passkeys.verbrauchen(&neu, 112.0).expect("Prüfung"));
            }

            #[test]
            fn eingabe_wird_in_gross_und_ohne_trenner_geprueft() {
                let (_, passkeys) = speicher("passkeys-code-eingabe");
                let code = code(&passkeys, 100.0);
                let getippt = format!(" {} ", Passkeys::anzeige(&code).to_ascii_lowercase());
                assert!(passkeys.verbrauchen(&getippt, 101.0).expect("Prüfung"), "{getippt}");
            }

            #[test]
            fn gleichzeitige_versuche_verbrauchen_den_code_genau_einmal() {
                let (_, passkeys) = speicher("passkeys-code-gleichzeitig");
                let code = code(&passkeys, 100.0);
                let passkeys = std::sync::Arc::new(passkeys);
                let treffer: usize = (0..8)
                    .map(|_| {
                        let (passkeys, code) = (std::sync::Arc::clone(&passkeys), code.clone());
                        std::thread::spawn(move || usize::from(passkeys.verbrauchen(&code, 101.0).expect("Prüfung")))
                    })
                    .collect::<Vec<_>>()
                    .into_iter()
                    .map(|faden| faden.join().expect("Faden"))
                    .sum();
                assert_eq!(treffer, 1);
            }

            #[test]
            fn passkey_wird_atomar_gespeichert_und_wieder_gelesen() {
                let (ordner, passkeys) = speicher("passkeys-speichern");
                assert_eq!((passkeys.anzahl(), passkeys.nutzer(), passkeys.alle().len()), (0, None, 0));
                let mut geraet = Geraet::neu();
                let (eins, zwei) = (geraet.passkey(HERKUNFT), geraet.passkey(HERKUNFT));
                let nutzer = webauthn_rs::prelude::Uuid::new_v4();
                assert_eq!(passkeys.hinzufuegen(nutzer, "Handy", &eins, 200.0).expect("Speichern"), 1);
                assert_eq!(passkeys.hinzufuegen(webauthn_rs::prelude::Uuid::new_v4(), "Laptop", &zwei, 201.0).expect("Speichern"), 2);
                assert_eq!(passkeys.nutzer(), Some(nutzer), "der Nutzer bleibt der erste");
                let gelesen = passkeys.alle();
                assert_eq!(gelesen.len(), 2);
                assert_eq!(gelesen[0].cred_id(), eins.cred_id());
                assert_eq!(gelesen[1].cred_id(), zwei.cred_id());
                assert_eq!(fs::metadata(&passkeys.datei).expect("Rechte").permissions().mode() & 0o777, 0o600);
                let namen: Vec<String> = fs::read_dir(&ordner).expect("Ordner").map(|eintrag| eintrag.expect("Eintrag").file_name().to_string_lossy().into_owned()).collect();
                assert!(namen.iter().all(|name| !name.ends_with(".tmp")), "keine Zwischendatei: {namen:?}");
            }

            fn ergebnis(geraet: &mut Geraet, passkeys: &[webauthn_rs::prelude::Passkey]) -> webauthn_rs::prelude::AuthenticationResult {
                let webauthn = Geraet::webauthn(HERKUNFT);
                let (optionen, zustand) = webauthn.start_passkey_authentication(passkeys).expect("Start");
                let anmeldedaten = geraet.bestaetigen(HERKUNFT, optionen);
                webauthn.finish_passkey_authentication(&anmeldedaten, &zustand).expect("Ende")
            }

            #[test]
            fn erneuern_schreibt_den_neuen_zaehler_und_laesst_fremde_ergebnisse_in_ruhe() {
                let (_, passkeys) = speicher("passkeys-erneuern");
                let mut geraet = Geraet::neu();
                let passkey = geraet.passkey(HERKUNFT);
                passkeys.hinzufuegen(webauthn_rs::prelude::Uuid::new_v4(), "Handy", &passkey, 200.0).expect("Speichern");
                let vorher = fs::read(&passkeys.datei).expect("Datei");
                let mut fremdes_geraet = Geraet::neu();
                let fremder = fremdes_geraet.passkey(HERKUNFT);
                let fremdes_ergebnis = ergebnis(&mut fremdes_geraet, &[fremder]);
                assert!(!passkeys.erneuern(&fremdes_ergebnis).expect("Erneuern"), "ein fremdes Ergebnis ändert nichts");
                assert_eq!(fs::read(&passkeys.datei).expect("Datei"), vorher, "Gegenprobe: die Datei bleibt, wie sie war");
                let eigenes = ergebnis(&mut geraet, &passkeys.alle());
                assert!(passkeys.erneuern(&eigenes).expect("Erneuern"), "der Zähler des Geräts ist gestiegen");
                assert_ne!(fs::read(&passkeys.datei).expect("Datei"), vorher, "der neue Stand steht in der Datei");
                assert_eq!(passkeys.alle().len(), 1);
                assert_eq!(passkeys.alle()[0].cred_id(), passkey.cred_id());
                assert_eq!(passkeys.anzahl(), 1);
                let nach_erneuern = fs::read(&passkeys.datei).expect("Datei");
                assert!(!passkeys.erneuern(&eigenes).expect("Erneuern"), "dasselbe Ergebnis noch einmal ändert nichts");
                assert_eq!(fs::read(&passkeys.datei).expect("Datei"), nach_erneuern);
                assert_eq!(fs::metadata(&passkeys.datei).expect("Rechte").permissions().mode() & 0o777, 0o600);
            }

            #[test]
            fn code_und_passkeys_stehen_nebeneinander_in_derselben_datei() {
                let (_, passkeys) = speicher("passkeys-nebeneinander");
                let mut geraet = Geraet::neu();
                passkeys.hinzufuegen(webauthn_rs::prelude::Uuid::new_v4(), "Handy", &geraet.passkey(HERKUNFT), 200.0).expect("Speichern");
                let code = code(&passkeys, 300.0);
                assert_eq!(passkeys.anzahl(), 1, "ein neuer Code löscht keinen Passkey");
                assert!(passkeys.verbrauchen(&code, 301.0).expect("Prüfung"));
                assert_eq!(passkeys.anzahl(), 1, "ein verbrauchter Code löscht keinen Passkey");
            }

            #[test]
            fn die_grenze_von_32_passkeys_wird_gemeldet_und_nichts_geaendert() {
                let (_, passkeys) = speicher("passkeys-grenze");
                let passkey = Geraet::neu().passkey(HERKUNFT);
                let nutzer = webauthn_rs::prelude::Uuid::new_v4();
                for stelle in 1..=32 {
                    assert_eq!(passkeys.hinzufuegen(nutzer, "Gerät", &passkey, 200.0).expect("Speichern"), stelle);
                }
                let fehler = passkeys.hinzufuegen(nutzer, "Gerät", &passkey, 200.0).expect_err("Grenze");
                assert!(fehler.to_string().contains("Höchstens 32"), "{fehler}");
                assert_eq!(passkeys.anzahl(), 32);
            }

            #[test]
            fn unlesbare_eintraege_werden_uebersprungen_ohne_panik() {
                let (_, passkeys) = speicher("passkeys-unlesbar");
                fs::write(&passkeys.datei, r#"{"nutzer": "kein-uuid", "passkeys": [{"name": "x", "daten": "{}"}, {"name": "y"}, 5], "codes": [7, {"hash": 3}]}"#).expect("Datei");
                assert_eq!((passkeys.anzahl(), passkeys.nutzer(), passkeys.alle().len()), (3, None, 0));
                assert!(!passkeys.verbrauchen("AAAAAAAAAA", 1.0).expect("Prüfung"));
            }

            #[test]
            fn beliebige_dateien_und_eingaben_bringen_nichts_zum_absturz() {
                const ZEICHEN: &[u8] = b"{}[]\":, 0123456789abcdefABCDEF-nulltruefalse\\\xc3\xa4";
                let (_, passkeys) = speicher("passkeys-fuzz");
                let mut dice = Dice::new(0x9A55_0001);
                for _ in 0..Dice::rounds(300) {
                    let laenge = (dice.zahl() % 120) as usize;
                    let roh: Vec<u8> = (0..laenge).map(|_| ZEICHEN[(dice.zahl() % ZEICHEN.len() as u64) as usize]).collect();
                    fs::write(&passkeys.datei, &roh).expect("Datei");
                    let eingabe = String::from_utf8_lossy(&roh).into_owned();
                    let _ = (passkeys.anzahl(), passkeys.nutzer(), passkeys.alle().len());
                    assert!(!passkeys.verbrauchen(&eingabe, 1.0).expect("Prüfung"), "{eingabe:?}");
                    assert!(Passkeys::normal(&eingabe).chars().all(|zeichen| zeichen.is_ascii_uppercase() || zeichen.is_ascii_digit()));
                }
            }

            #[test]
            fn regel_der_datei_verlangt_einen_vorhandenen_ordner() {
                let (ordner, passkeys) = speicher("passkeys-regel");
                assert!(passkeys.broken().is_empty());
                let fremd = Passkeys::an(&ordner.join("fehlt").join("passkeys.json"));
                assert_eq!(fremd.broken(), vec!["Die Datei der Passkeys liegt in einem Ordner"]);
            }
        }

        mod abos {
            use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc};

            use crate::fundament::tests::fundament::mitschreiben;
            use crate::{Abo, Abos, Dice, JsonLeser, JsonWert, Part, Secret, VapidSchluessel};

            const SCHLUESSEL: &str = "BGa4N1PI79lboMR_YrwCiCsgp35DRvedt7opHcf0yM3iOBTSoQYqQLwWxAfRKE6tsDnReWmhsImkhDF_DBdkNSU";
            const GEHEIMNIS: &str = "EvcWjEgzr4rbvhfi3yds0A";
            const FCM: &str = "https://fcm.googleapis.com/fcm/send/geheimer-pfad-1";

            fn speicher(name: &str) -> (PathBuf, Abos, VapidSchluessel) {
                let ordner = super::super::ordner(name);
                let (abos, schluessel) = (Abos::an(&ordner.join("push.json")), VapidSchluessel::an(&ordner.join("vapid.json")));
                (ordner, abos, schluessel)
            }

            fn anfrage(endpoint: &str, p256dh: &str, auth: &str, name: &str) -> JsonWert {
                let text = |wert: &str| serde_json::to_string(wert).expect("Text");
                JsonLeser::lesen(format!(r#"{{"endpoint": {}, "keys": {{"p256dh": {}, "auth": {}}}, "name": {}}}"#, text(endpoint), text(p256dh), text(auth), text(name)).as_bytes()).expect("JSON")
            }

            fn abo(endpoint: &str, name: &str) -> Abo {
                Abo::lesen(&anfrage(endpoint, SCHLUESSEL, GEHEIMNIS, name), 100.0).expect("gültiges Abo")
            }

            #[test]
            fn das_vapid_paar_entsteht_einmal_ist_brauchbar_und_nur_fuer_den_besitzer_lesbar() {
                let (_, _, schluessel) = speicher("vapid-einmal");
                assert!(schluessel.privat().is_none() && schluessel.oeffentlich().is_none());
                let (neu, protokoll) = mitschreiben(|| schluessel.sicherstellen(100.0));
                assert!(neu.expect("Schlüssel"), "beim ersten Mal entsteht ein Paar");
                let privat = schluessel.privat().expect("privat");
                let oeffentlich = schluessel.oeffentlich().expect("öffentlich");
                assert_eq!(Secret::entbase64url(&privat).map(|bytes| bytes.len()), Some(32));
                let punkt = Secret::entbase64url(&oeffentlich).expect("Punkt");
                assert_eq!((punkt.len(), punkt[0]), (65, 4), "unkomprimierter P-256-Punkt");
                assert_eq!(fs::metadata(&schluessel.datei).expect("Rechte").permissions().mode() & 0o777, 0o600);
                assert!(protokoll.contains("was=erzeugt"), "{protokoll}");
                assert!(!protokoll.contains(&privat), "der private Schlüssel steht nicht im Protokoll: {protokoll}");
                let vorher = fs::read(&schluessel.datei).expect("Datei");
                assert!(!schluessel.sicherstellen(200.0).expect("zweites Mal"), "Gegenprobe: ein vorhandenes Paar bleibt");
                assert_eq!(fs::read(&schluessel.datei).expect("Datei"), vorher);
                assert_eq!(schluessel.oeffentlich().as_deref(), Some(oeffentlich.as_str()));
            }

            #[test]
            fn ein_kaputter_schluessel_wird_nie_ueberschrieben() {
                let (_, _, schluessel) = speicher("vapid-kaputt");
                for kaputt in ["", "kein json", r#"{"privat": 5}"#, r#"{"privat": "zu kurz"}"#, r#"{"x": 1}"#] {
                    fs::write(&schluessel.datei, kaputt).expect("Datei");
                    assert!(schluessel.privat().is_none(), "{kaputt:?}");
                    assert!(schluessel.sicherstellen(100.0).is_err(), "{kaputt:?}");
                    assert_eq!(fs::read_to_string(&schluessel.datei).expect("Datei"), kaputt, "nichts überschrieben");
                }
                fs::remove_file(&schluessel.datei).expect("weg");
                assert!(schluessel.sicherstellen(100.0).expect("neu"), "Gegenprobe: ohne Datei entsteht ein Paar");
            }

            #[test]
            fn zwei_gleichzeitige_einrichtungen_erzeugen_genau_ein_paar() {
                let (_, _, schluessel) = speicher("vapid-gleichzeitig");
                let schluessel = Arc::new(schluessel);
                let faeden: Vec<_> = (0..6)
                    .map(|_| {
                        let schluessel = Arc::clone(&schluessel);
                        std::thread::spawn(move || usize::from(schluessel.sicherstellen(100.0).expect("Schlüssel")))
                    })
                    .collect();
                let neu: usize = faeden.into_iter().map(|faden| faden.join().expect("Faden")).sum();
                assert_eq!(neu, 1);
                assert!(schluessel.privat().is_some());
            }

            #[test]
            fn abos_gelten_je_geraet_atomar_und_mit_recht_0600() {
                let (_, abos, _) = speicher("abos-geraet");
                assert_eq!((abos.anzahl(), abos.alle().len()), (0, 0));
                let handy = abo(FCM, "Handy");
                assert_eq!(abos.abonnieren(&handy).expect("Handy"), 1);
                assert_eq!(abos.abonnieren(&abo("https://updates.push.services.mozilla.com/wpush/v2/zwei", "Laptop")).expect("Laptop"), 2);
                assert_eq!(fs::metadata(&abos.datei).expect("Rechte").permissions().mode() & 0o777, 0o600);
                let umbenannt = abo(FCM, "Neues Handy");
                assert_eq!(abos.abonnieren(&umbenannt).expect("erneut"), 2, "dasselbe Gerät ersetzt seinen Eintrag");
                let alle = abos.alle();
                assert_eq!(alle.iter().map(|abo| abo.name.as_str()).collect::<Vec<_>>(), ["Neues Handy", "Laptop"]);
                assert_eq!(alle[0].geraet, Abo::kennung(FCM));
                assert_eq!((alle[0].endpoint.as_str(), alle[0].p256dh.as_str(), alle[0].auth.as_str()), (FCM, SCHLUESSEL, GEHEIMNIS));
                assert!(
                    !fs::read_dir(abos.datei.parent().expect("Ordner")).expect("Ordner").flatten().any(|eintrag| eintrag.file_name().to_string_lossy().starts_with(".push")),
                    "keine Zwischendatei bleibt"
                );
            }

            #[test]
            fn abmelden_entfernt_nur_das_eine_geraet_und_unbekanntes_aendert_nichts() {
                let (_, abos, _) = speicher("abos-abmelden");
                abos.abonnieren(&abo(FCM, "Handy")).expect("Handy");
                abos.abonnieren(&abo("https://web.push.apple.com/zwei", "iPad")).expect("iPad");
                let vorher = fs::read(&abos.datei).expect("Datei");
                assert!(!abos.abmelden("https://fcm.googleapis.com/fcm/send/anderer").expect("unbekannt"));
                assert_eq!(fs::read(&abos.datei).expect("Datei"), vorher, "Gegenprobe: nichts geändert");
                assert!(abos.abmelden(FCM).expect("Handy weg"));
                assert_eq!(abos.alle().iter().map(|abo| abo.name.as_str()).collect::<Vec<_>>(), ["iPad"]);
                assert!(!abos.abmelden(FCM).expect("zweites Mal"));
            }

            #[test]
            fn die_grenze_von_32_geraeten_haelt_und_ein_vorhandenes_geraet_darf_trotzdem_erneuern() {
                let (_, abos, _) = speicher("abos-grenze");
                for nummer in 0..Abos::GRENZE {
                    abos.abonnieren(&abo(&format!("https://fcm.googleapis.com/fcm/send/g{nummer}"), "Gerät")).expect("Gerät");
                }
                let vorher = fs::read(&abos.datei).expect("Datei");
                let fehler = abos.abonnieren(&abo("https://fcm.googleapis.com/fcm/send/zuviel", "Gerät")).expect_err("Grenze");
                assert!(fehler.to_string().contains("Höchstens 32"), "{fehler}");
                assert_eq!(fs::read(&abos.datei).expect("Datei"), vorher);
                assert_eq!(abos.abonnieren(&abo("https://fcm.googleapis.com/fcm/send/g3", "Erneuert")).expect("erneuert"), 32);
                assert_eq!(abos.anzahl(), 32);
            }

            #[test]
            fn gleichzeitige_anmeldungen_verlieren_kein_abo() {
                let (_, abos, _) = speicher("abos-gleichzeitig");
                let abos = Arc::new(abos);
                let faeden: Vec<_> = (0..12)
                    .map(|nummer| {
                        let abos = Arc::clone(&abos);
                        std::thread::spawn(move || abos.abonnieren(&abo(&format!("https://fcm.googleapis.com/fcm/send/t{nummer}"), "Gerät")).expect("Gerät"))
                    })
                    .collect();
                for faden in faeden {
                    faden.join().expect("Faden");
                }
                assert_eq!(abos.alle().len(), 12);
            }

            #[test]
            fn entfernen_mehrerer_geraete_geschieht_in_einem_schritt() {
                let (_, abos, _) = speicher("abos-entfernen");
                let endpunkte: Vec<String> = (0..4).map(|nummer| format!("https://fcm.googleapis.com/fcm/send/e{nummer}")).collect();
                for endpunkt in &endpunkte {
                    abos.abonnieren(&abo(endpunkt, "Gerät")).expect("Gerät");
                }
                let weg = vec![Abo::kennung(&endpunkte[1]), Abo::kennung(&endpunkte[3]), "gibtsnicht".to_owned()];
                assert_eq!(abos.entfernen(&weg).expect("entfernen"), 2);
                assert_eq!(abos.alle().iter().map(|abo| abo.endpoint.clone()).collect::<Vec<_>>(), [endpunkte[0].clone(), endpunkte[2].clone()]);
                assert_eq!(abos.entfernen(&[]).expect("nichts"), 0);
            }

            #[test]
            fn jede_regel_des_abos_wird_einmal_gebrochen_und_einmal_gehalten() {
                let gut = |endpoint: &str| Abo::lesen(&anfrage(endpoint, SCHLUESSEL, GEHEIMNIS, "Handy"), 1.0);
                assert!(gut(FCM).is_ok() && gut("https://wns2-par02p.notify.windows.com/w/?token=x").is_ok(), "Gegenprobe: öffentliche Push-Stellen gelten");
                let endpunkt = "Der Endpunkt ist eine https-Adresse einer öffentlichen Push-Stelle";
                for schlecht in [
                    "http://fcm.googleapis.com/x",
                    "https://127.0.0.1/x",
                    "https://192.168.178.38/x",
                    "https://[::1]/x",
                    "https://localhost/x",
                    "https://tower.local/x",
                    "https://dienst.internal/x",
                    "https://nutzer:pass@fcm.googleapis.com/x",
                    "https://fcm.googleapis.com:8443/x",
                    "https://fcm.googleapis.com/x#teil",
                    "https://einwort/x",
                    "ftp://fcm.googleapis.com/x",
                    "fcm.googleapis.com/x",
                    "",
                    "https://fcm.googleapis.com/\n",
                ] {
                    assert!(gut(schlecht).err().is_some_and(|regeln| regeln == vec![endpunkt]), "{schlecht:?}");
                }
                let lang = format!("https://fcm.googleapis.com/{}", "a".repeat(Abo::ENDPUNKT));
                assert!(gut(&lang).is_err(), "zu lang");
                let mut punkt = vec![4_u8; 65];
                let falsche_laenge = Secret::base64url(&punkt[..64]);
                punkt[0] = 2;
                let komprimiert = Secret::base64url(&punkt);
                for schluessel in [falsche_laenge.as_str(), komprimiert.as_str(), "", "kein base64!", "A"] {
                    let fehler = Abo::lesen(&anfrage(FCM, schluessel, GEHEIMNIS, "Handy"), 1.0).err().expect("Schlüssel");
                    assert_eq!(fehler, vec!["Das Gerät hat einen unkomprimierten P-256-Schlüssel"], "{schluessel:?}");
                }
                for geheimnis in [Secret::base64url(&[7_u8; 15]).as_str(), Secret::base64url(&[7_u8; 17]).as_str(), "", "%%"] {
                    let fehler = Abo::lesen(&anfrage(FCM, SCHLUESSEL, geheimnis, "Handy"), 1.0).err().expect("Geheimnis");
                    assert_eq!(fehler, vec!["Das Geheimnis der Anmeldung hat 16 Bytes"], "{geheimnis:?}");
                }
                let mut verfaelscht = abo(FCM, "Handy");
                verfaelscht.geraet = "andere".into();
                assert_eq!(verfaelscht.broken(), vec!["Die Gerätekennung gehört zum Endpunkt"]);
                assert_eq!(Abos::an(&PathBuf::from("/nicht/da/push.json")).broken(), vec!["Die Datei der Abos liegt in einem Ordner"]);
                assert_eq!(VapidSchluessel::an(&PathBuf::from("/nicht/da/vapid.json")).broken(), vec!["Die Datei des VAPID-Schlüssels liegt in einem Ordner"]);
            }

            #[test]
            fn der_name_wird_gereinigt_gekuerzt_und_hat_einen_standard() {
                assert_eq!(abo(FCM, "  Handy\u{7}\n von mir  ").name, "Handy von mir");
                assert_eq!(abo(FCM, &"ä".repeat(90)).name.chars().count(), Abo::NAME);
                for leer in ["", "   ", "\n\t"] {
                    assert_eq!(abo(FCM, leer).name, Abo::STANDARDNAME, "{leer:?}");
                }
            }

            #[test]
            fn unlesbare_eintraege_werden_uebersprungen_und_gueltige_bleiben() {
                let (_, abos, _) = speicher("abos-unlesbar");
                let gut = abo(FCM, "Handy");
                let text = crate::JsonSchreiber::ZEILE.text(&gut.eintrag());
                fs::write(&abos.datei, format!(r#"{{"abos": [5, {{"geraet": "x"}}, {{"endpoint": "http://a"}}, {text}, null]}}"#)).expect("Datei");
                assert_eq!((abos.anzahl(), abos.alle().len()), (5, 1));
                assert_eq!(abos.alle()[0].geraet, gut.geraet);
            }

            #[test]
            fn beliebige_dateien_und_anfragen_bringen_nichts_zum_absturz() {
                const ZEICHEN: &[u8] = b"{}[]\":, 0123456789abcdefABCDEF-_nulltruefalse\\\xc3\xa4httpsfcm.googleapis.com/endpointkeysp256dhauthabosgeraet";
                let (_, abos, schluessel) = speicher("abos-fuzz");
                let mut dice = Dice::new(0xAB05_0001);
                for _ in 0..Dice::rounds(300) {
                    let laenge = (dice.zahl() % 160) as usize;
                    let roh: Vec<u8> = (0..laenge).map(|_| ZEICHEN[(dice.zahl() % ZEICHEN.len() as u64) as usize]).collect();
                    fs::write(&abos.datei, &roh).expect("Datei");
                    fs::write(&schluessel.datei, &roh).expect("Datei");
                    let _ = (abos.anzahl(), abos.alle(), schluessel.privat(), schluessel.oeffentlich());
                    if let Ok(daten) = JsonLeser::lesen(&roh) {
                        if let Ok(abo) = Abo::lesen(&daten, 1.0) {
                            assert!(abo.broken().is_empty());
                        }
                        let _ = Abo::aus_eintrag(&daten);
                    }
                    let text = String::from_utf8_lossy(&roh).into_owned();
                    assert!(Abo::lesen(&anfrage(&text, &text, &text, &text), 1.0).is_err(), "{text:?}");
                    let _ = (Secret::entbase64url(&text), Abo::endpunkt_passt(&text));
                    assert!(abos.abmelden(&text).is_ok());
                }
            }
        }

        mod kostenbuch {
            use std::{fs, path::PathBuf, sync::Arc};

            use crate::{JsonLeser, JsonSchreiber, JsonWert, Kostenbuch, Ort};

            const PRUEF: &[u8] = include_bytes!("../tests/beispiele/kostenbuch/pruef.jsonl");
            const SEITE: &[u8] = include_bytes!("../tests/beispiele/kostenbuch/seite.jsonl");
            const AUFTRAEGE: &[u8] = include_bytes!("../tests/beispiele/kostenbuch/auftraege.json");
            const ERWARTET: &[u8] = include_bytes!("../tests/beispiele/kostenbuch/erwartet.json");
            const STRECKE: &str = include_str!("../strecke/strecke.py");

            fn aufbau(name: &str, pruef: &[u8], seite: &[u8]) -> (PathBuf, Kostenbuch) {
                let ordner = super::super::ordner(name);
                let (eine, andere) = (ordner.join("pruef.jsonl"), ordner.join("seite.jsonl"));
                fs::write(&eine, pruef).expect("schreiben");
                fs::write(&andere, seite).expect("schreiben");
                (ordner, Kostenbuch::neu(vec![eine, andere]))
            }

            fn erwartet() -> JsonWert {
                JsonLeser::lesen(ERWARTET).expect("erwartet.json")
            }

            fn text(wert: &JsonWert) -> String {
                JsonSchreiber::ZEILE.text(wert)
            }

            fn feld<'a>(wert: &'a JsonWert, name: &str) -> &'a JsonWert {
                wert.feld(name).unwrap_or_else(|| panic!("Feld {name} fehlt"))
            }

            #[test]
            fn die_dateien_sind_wortgleich_die_von_python() {
                let zeile = r#"KOSTENBUECHER = {PRUEF: STRECKE / "kostenbuch.jsonl", SEITENHEIM: SEITENHEIM / "kostenbuch.jsonl"}"#;
                assert!(STRECKE.contains(zeile));
                assert!(STRECKE.contains(r#"PRUEF = Path("/srv/pruef")"#) && STRECKE.contains(r#"SEITENHEIM = Path("/srv/seite")"#));
                assert!(STRECKE.contains(r#"STRECKE = PRUEF / "strecke""#));
                let soll: Vec<PathBuf> = vec!["/srv/pruef/strecke/kostenbuch.jsonl".into(), "/srv/seite/kostenbuch.jsonl".into()];
                assert_eq!(Kostenbuch::standard().quellen, soll);
                assert_eq!(Ort::KOSTENBUECHER.len(), 2);
            }

            #[test]
            fn bericht_gesamt_und_je_projekt_gleicht_python_zeichen_fuer_zeichen() {
                let (ordner, buch) = aufbau("kostenbuch-bericht", PRUEF, SEITE);
                let erwartet = erwartet();
                assert_eq!(text(&buch.bericht(None)), text(feld(&erwartet, "gesamt")));
                let Some(JsonWert::Tafel(projekte)) = erwartet.feld("projekte") else { panic!("projekte") };
                assert_eq!(projekte.len(), 4);
                for (kennung, soll) in projekte {
                    assert_eq!(text(&buch.bericht(Some(kennung))), text(soll), "{kennung}");
                }
                fs::remove_dir_all(&ordner).expect("aufräumen");
            }

            #[test]
            fn hochrechnung_je_projekt_und_auftrag_gleicht_python_zeichen_fuer_zeichen() {
                let (ordner, buch) = aufbau("kostenbuch-hochrechnung", PRUEF, SEITE);
                let erwartet = erwartet();
                let Ok(JsonWert::Liste(faelle)) = JsonLeser::lesen(AUFTRAEGE) else { panic!("auftraege.json") };
                assert_eq!(faelle.len(), 10);
                let mut mit_ziel = 0;
                for fall in &faelle {
                    let (Some(JsonWert::Text(name)), Some(JsonWert::Text(kennung)), Some(auftrag)) = (fall.feld("fall"), fall.feld("kennung"), fall.feld("auftrag")) else { panic!("Fall") };
                    let soll = feld(feld(&erwartet, "hochrechnung"), name);
                    let ist = buch.hochrechnung(kennung, auftrag).unwrap_or(JsonWert::Nichts);
                    assert_eq!(text(&ist), text(soll), "{name}");
                    mit_ziel += usize::from(matches!(ist.feld("ziel"), Some(JsonWert::Tafel(_))));
                }
                assert_eq!(mit_ziel, 2, "zwei Fälle rechnen das Ziel vor");
                fs::remove_dir_all(&ordner).expect("aufräumen");
            }

            #[test]
            fn fremde_zeilen_und_kaputte_bytes_aendern_nichts() {
                let mut pruef = PRUEF.to_vec();
                pruef.extend_from_slice(
                    b"\xff\xfe kaputt\n{\"betrag\": 1.0, \"konto\": \"werft\"\n[]\nnull\n\"text\"\n{\"betrag\": null}\n{\"betrag\": [1]}\n{\"betrag\": {}}\n\r\n\n{\"betrag\": \"3\"}\n",
                );
                let (ordner, buch) = aufbau("kostenbuch-fremd", &pruef, SEITE);
                let erwartet = erwartet();
                assert_eq!(text(&buch.bericht(None)), text(feld(&erwartet, "gesamt")));
                assert_eq!(text(&buch.bericht(Some("alpha"))), text(feld(feld(&erwartet, "projekte"), "alpha")));
                let Some(JsonWert::Ganz(zahl)) = feld(&erwartet, "gesamt").feld("buchungen") else { panic!("Zahl") };
                assert_eq!(zahl, "16");
                fs::remove_dir_all(&ordner).expect("aufräumen");
            }

            #[test]
            fn ohne_dateien_oder_mit_verzeichnissen_bleibt_das_buch_leer() {
                let ordner = super::super::ordner("kostenbuch-leer");
                fs::create_dir_all(ordner.join("verzeichnis.jsonl")).expect("Ordner");
                let buch = Kostenbuch::neu(vec![ordner.join("fehlt.jsonl"), ordner.join("verzeichnis.jsonl")]);
                assert!(buch.zeilen().is_empty());
                let bericht = buch.bericht(None);
                assert_eq!(text(&bericht), r#"{"gesamt": 0, "seit": null, "buchungen": 0, "projekte": {}, "modelle": {}, "ziele": {}, "zeitraeume": {}, "posten": []}"#);
                assert_eq!(text(&buch.bericht(Some("x"))), text(&bericht));
                let auftrag = JsonLeser::lesen(br#"{"id": "a", "teile": []}"#).expect("Auftrag");
                assert_eq!(text(&buch.hochrechnung("x", &auftrag).expect("Ergebnis")), r#"{"bisher": 0, "fertig": 0, "teile": 0, "je_teil": null, "gesamt": null, "ziel": null}"#);
                assert!(Kostenbuch::neu(Vec::new()).bericht(None).feld("posten").is_some());
                fs::remove_dir_all(&ordner).expect("aufräumen");
            }

            #[test]
            fn zwischenspeicher_je_datei_liest_nur_bei_neuer_marke_und_hat_eine_gegenprobe() {
                let (ordner, buch) = aufbau("kostenbuch-speicher", PRUEF, SEITE);
                let erste = buch.zeilen();
                let zweite = buch.zeilen();
                assert_eq!(erste.len(), zweite.len());
                assert!(erste.iter().zip(&zweite).all(|(links, rechts)| Arc::ptr_eq(links, rechts)), "unveränderte Dateien werden nicht neu gelesen");
                let gleiche_marke = Kostenbuch::neu(vec![ordner.join("pruef.jsonl")]);
                assert!(gleiche_marke.zeilen().iter().all(|zeile| erste.iter().any(|alt| Arc::ptr_eq(alt, zeile))), "der Zwischenspeicher gilt je Datei und für jedes Buch");
                let mut neu = PRUEF.to_vec();
                neu.extend_from_slice(b"{\"zeit\": 1796900000.0, \"konto\": \"werft\", \"betrag\": 100.0}\n");
                fs::write(ordner.join("pruef.jsonl"), &neu).expect("schreiben");
                let danach = buch.zeilen();
                assert_eq!(danach.len(), erste.len() + 1, "eine neue Größe löst das erneute Lesen aus");
                assert!(!danach.iter().zip(&erste).all(|(links, rechts)| Arc::ptr_eq(links, rechts)));
                assert!(text(feld(&buch.bericht(None), "projekte")).contains("119.85"));
                fs::remove_file(ordner.join("pruef.jsonl")).expect("löschen");
                assert_eq!(buch.zeilen().len(), 4, "eine verschwundene Datei wird übersprungen");
                fs::remove_dir_all(&ordner).expect("aufräumen");
            }
        }
    }
}
