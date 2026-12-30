use std::{
    collections::{BTreeMap, HashMap},
    env,
    ffi::OsString,
    fmt::Write as _,
    fs,
    io::{self, BufRead, Write as _},
    net::{IpAddr, Ipv6Addr},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json,
    extract::rejection::JsonRejection,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::MethodRouter,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::Semaphore,
};

pub(crate) enum Tier<const RANK: u8> {}
pub(crate) trait Part: Sized + 'static {
    type Level;
    const NAME: &'static str;
    const RULES: &'static [Rule<Self>] = &[];

    fn log(event: &str, fields: &[(&str, &str)]) {
        Log::write(Self::NAME, event, fields);
    }

    fn broken(&self) -> Vec<&'static str> {
        Self::RULES.iter().filter(|rule| !(rule.holds)(self)).map(|rule| rule.text).collect()
    }

    fn commands(&self) -> Vec<Command> {
        Vec::new()
    }
}

pub(crate) trait Foundation: Part<Level = Tier<1>> {
    const LAYER: &'static str = "Fundament";
}

pub(crate) trait Storage: Part<Level = Tier<2>> {
    const LAYER: &'static str = "Speicher";
}

pub(crate) trait Domain: Part<Level = Tier<3>> {
    const LAYER: &'static str = "Fachbereich";
}

pub(crate) trait Interface: Part<Level = Tier<5>> {
    const LAYER: &'static str = "Schnittstelle";
}

pub(crate) trait Control: Part<Level = Tier<6>> {
    const LAYER: &'static str = "Schaltzentrale";
}

macro_rules! parts {
    ($layer:ident = $rank:literal: $($name:ident),+ $(,)?) => {
        $(
            impl Part for $name {
                type Level = Tier<$rank>;
                const NAME: &'static str = stringify!($name);
            }

            impl $layer for $name {}

            const _: &str = <$name as $layer>::LAYER;
        )+
    };
}

pub(crate) struct Rule<C: 'static> {
    pub(crate) text: &'static str,
    pub(crate) holds: fn(&C) -> bool,
}

impl<C: 'static> Part for Rule<C> {
    type Level = Tier<1>;
    const NAME: &'static str = "Rule";
}

impl<C: 'static> Foundation for Rule<C> {}

pub(crate) struct Log {
    pub(crate) quelle: String,
    pub(crate) was: String,
    pub(crate) wo: String,
    pub(crate) dauer: String,
    pub(crate) ergebnis: String,
    pub(crate) mehr: String,
}

impl Part for Log {
    type Level = Tier<1>;
    const NAME: &'static str = "Log";
    const RULES: &'static [Rule<Self>] = &[Rule { text: "Kein Schlüssel und kein Token im Protokoll", holds: |log| !Log::verraet(&log.zeile()) }];
}

impl Foundation for Log {}

impl Log {
    pub(crate) const LEER: &'static str = "-";
    pub(crate) const MASKE: &'static str = "***";
    pub(crate) const VERBORGEN: &'static str = "[verborgen]";
    pub(crate) const GESCHWAERZT: &'static str = "[geschwärzt]";
    pub(crate) const CRATES_PRAEFIX: &'static str = "cio";
    pub(crate) const CRATES_LAENGE: usize = 24;
    pub(crate) const LAENGE: usize = 200;
    pub(crate) const PRAEFIXE: &'static [&'static str] = &["github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "sk-ant-", "x-access-token:"];
    pub(crate) const ANMELDUNG: &'static [&'static str] = &["authorization:", "basic ", "bearer "];
    pub(crate) const GEHEIME_FELDER: &'static [&'static str] = &["schluessel", "schlüssel", "token", "secret", "geheim", "passw", "authorization", "api_key", "apikey"];
    pub(crate) const MINDESTLAENGE: usize = 8;

    pub(crate) fn starten() {
        use tracing_subscriber::layer::SubscriberExt as _;
        let registry = tracing_subscriber::registry();
        let gesetzt = match tracing_journald::layer() {
            Ok(journald) => tracing::subscriber::set_global_default(registry.with(journald.with_syslog_identifier("werft".into()))),
            Err(_) => tracing::subscriber::set_global_default(registry.with(tracing_subscriber::fmt::layer().with_writer(io::stderr).with_ansi(false).without_time())),
        };
        if gesetzt.is_err() {
            eprintln!("Log bereits eingerichtet");
        }
    }

    pub(crate) fn write(source: &str, event: &str, fields: &[(&str, &str)]) {
        let log = Self::neu(source, event, fields);
        let log = if log.broken().is_empty() { log } else { Self::verborgen(source) };
        tracing::info!(quelle = %log.quelle, was = %log.was, wo = %log.wo, dauer = %log.dauer, ergebnis = %log.ergebnis, mehr = %log.mehr, "{}", log.zeile());
    }

    pub(crate) fn neu(source: &str, event: &str, fields: &[(&str, &str)]) -> Self {
        let mut log = Self::roh(source, event, &[]);
        let mut mehr = Vec::new();
        for (key, value) in fields {
            let wert = if Self::geheimes_feld(key) { Self::MASKE.to_string() } else { Self::reinigen(value) };
            match *key {
                "wo" => log.wo = wert,
                "dauer" => log.dauer = wert,
                "ergebnis" => log.ergebnis = wert,
                _ => mehr.push(format!("{key}={wert}")),
            }
        }
        log.quelle = Self::reinigen(source);
        log.was = Self::reinigen(event);
        log.mehr = if mehr.is_empty() { Self::LEER.to_string() } else { mehr.join(" ") };
        log
    }

    pub(crate) fn roh(source: &str, event: &str, fields: &[(&str, &str)]) -> Self {
        let feld = |name: &str| fields.iter().find(|(key, _)| *key == name).map_or(Self::LEER.to_string(), |(_, value)| value.to_string());
        let mehr: Vec<String> = fields.iter().filter(|(key, _)| !["wo", "dauer", "ergebnis"].contains(key)).map(|(key, value)| format!("{key}={value}")).collect();
        Self {
            quelle: source.to_string(),
            was: event.to_string(),
            wo: feld("wo"),
            dauer: feld("dauer"),
            ergebnis: feld("ergebnis"),
            mehr: if mehr.is_empty() { Self::LEER.to_string() } else { mehr.join(" ") },
        }
    }

    pub(crate) fn verborgen(source: &str) -> Self {
        Self::roh(&Self::reinigen(source), Self::VERBORGEN, &[])
    }

    pub(crate) fn zeile(&self) -> String {
        format!("{} {} wo={} dauer={} ergebnis={} {}", self.quelle, self.was, self.wo, self.dauer, self.ergebnis, self.mehr)
    }

    pub(crate) fn geheimes_feld(key: &str) -> bool {
        let klein = key.to_lowercase();
        Self::GEHEIME_FELDER.iter().any(|teil| klein.contains(teil))
    }

    pub(crate) fn geheimnisse() -> MutexGuard<'static, Vec<String>> {
        static GEHEIM: Mutex<Vec<String>> = Mutex::new(Vec::new());
        GEHEIM.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn verbergen(geheimnis: &str) {
        if geheimnis.chars().count() < Self::MINDESTLAENGE {
            return;
        }
        let mut geheim = Self::geheimnisse();
        if !geheim.iter().any(|bekannt| bekannt == geheimnis) {
            geheim.push(geheimnis.to_string());
        }
    }

    pub(crate) fn tokenzeichen(zeichen: char) -> bool {
        zeichen.is_ascii_alphanumeric() || "-_.+/=~".contains(zeichen)
    }

    pub(crate) fn treffer(text: &str) -> Option<(usize, usize)> {
        let klein = text.to_ascii_lowercase();
        let bekannt = Self::geheimnisse().iter().filter_map(|geheim| text.find(geheim.as_str()).map(|start| (start, start + geheim.len()))).min();
        let praefix = Self::PRAEFIXE
            .iter()
            .filter_map(|praefix| klein.find(praefix).map(|start| (start, start + praefix.len())))
            .map(|(start, ende)| (start, Self::wortende(text, ende)))
            .filter(|(start, ende)| ende - start > 0)
            .min();
        let anmeldung = Self::ANMELDUNG.iter().filter_map(|wort| klein.find(wort).map(|start| start + wort.len())).filter_map(|nach| Self::anmeldewert(text, nach)).min();
        let zugang = Self::zugangsdaten(text);
        let crates = Self::cratesschluessel(text);
        [bekannt, praefix, anmeldung, zugang, crates].into_iter().flatten().filter(|(start, ende)| ende > start).min()
    }

    pub(crate) fn wortende(text: &str, ab: usize) -> usize {
        text[ab..].char_indices().find(|(_, zeichen)| !Self::tokenzeichen(*zeichen) && *zeichen != ':').map_or(text.len(), |(stelle, _)| ab + stelle)
    }

    pub(crate) fn anmeldewert(text: &str, nach: usize) -> Option<(usize, usize)> {
        let start = nach + text[nach..].len() - text[nach..].trim_start().len();
        let ende = Self::wortende(text, start);
        let wort = &text[start..ende];
        let schema = ["basic", "bearer", "token"].iter().any(|schema| wort.eq_ignore_ascii_case(schema));
        if schema {
            return Self::anmeldewert(text, ende);
        }
        (ende - start >= Self::MINDESTLAENGE).then_some((start, ende))
    }

    pub(crate) fn zugangsdaten(text: &str) -> Option<(usize, usize)> {
        text.match_indices("://").find_map(|(stelle, schema)| {
            let start = stelle + schema.len();
            let ende = text[start..].find(|zeichen: char| zeichen == '/' || zeichen.is_whitespace()).map_or(text.len(), |weiter| start + weiter);
            text[start..ende].rfind('@').map(|at| (start, start + at)).filter(|(von, bis)| bis > von && &text[*von..*bis] != Self::MASKE)
        })
    }

    pub(crate) fn verraet(text: &str) -> bool {
        Self::treffer(text).is_some()
    }

    pub(crate) fn reinigen(text: &str) -> String {
        let rest: String = text.chars().map(|zeichen| if zeichen.is_control() { '?' } else { zeichen }).collect();
        Self::schwaerzen_mit(&rest, Self::MASKE).chars().take(Self::LAENGE).collect()
    }

    pub(crate) fn schwaerzen(text: &str) -> String {
        Self::schwaerzen_mit(text, Self::GESCHWAERZT)
    }

    pub(crate) fn schwaerzen_mit(text: &str, maske: &str) -> String {
        let mut rest = text.to_owned();
        let mut sauber = String::new();
        while let Some((start, ende)) = Self::treffer(&rest) {
            sauber.push_str(&rest[..start]);
            sauber.push_str(maske);
            rest.drain(..ende);
        }
        sauber.push_str(&rest);
        sauber
    }

    pub(crate) fn cratesschluessel(text: &str) -> Option<(usize, usize)> {
        text.match_indices(Self::CRATES_PRAEFIX).find_map(|(start, wort)| {
            let ab = start + wort.len();
            let laenge = text[ab..].bytes().take_while(u8::is_ascii_alphanumeric).count();
            (laenge >= Self::CRATES_LAENGE).then_some((start, ab + laenge))
        })
    }
}

pub(crate) struct Command {
    pub(crate) name: String,
    pub(crate) path: String,
    pub(crate) route: MethodRouter,
}

impl Command {
    pub(crate) fn new(name: impl Into<String>, path: impl Into<String>, route: MethodRouter) -> Self {
        Self { name: name.into(), path: path.into(), route }
    }

    pub(crate) fn named(name: &str) -> bool {
        let Some((area, verb)) = name.split_once('.') else { return false };
        area.starts_with(|c: char| c.is_ascii_lowercase())
            && area.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            && verb.starts_with(|c: char| c.is_ascii_lowercase())
            && !verb.ends_with('_')
            && !verb.contains("__")
            && verb.chars().all(|c| c.is_ascii_lowercase() || c == '_')
    }
}

impl Part for Command {
    type Level = Tier<1>;
    const NAME: &'static str = "Command";
    const RULES: &'static [Rule<Self>] =
        &[Rule { text: "Name nach dem Schema bereich.verb", holds: |command| Command::named(&command.name) }, Rule { text: "Pfad beginnt mit /", holds: |command| command.path.starts_with('/') }];
}

impl Foundation for Command {}

pub(crate) struct Settings {
    pub(crate) production: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) static_dir: PathBuf,
    pub(crate) database: PathBuf,
    pub(crate) proxy: Option<IpAddr>,
    pub(crate) rate: u32,
}

impl Settings {
    pub(crate) const BODY_LIMIT: usize = 2 * 1024 * 1024;
    pub(crate) const SESSION_SECONDS: i64 = 14 * 24 * 3600;

    pub(crate) fn from_env() -> Result<Self, String> {
        let production = env::var("APP_ENV").unwrap_or_default().trim().eq_ignore_ascii_case("production");
        let port =
            env::var("APP_PORT").unwrap_or_else(|_| "8000".into()).trim().parse::<u16>().ok().filter(|port| *port != 0).ok_or_else(|| "APP_PORT muss eine Zahl von 1 bis 65535 sein.".to_string())?;
        let rate = env::var("APP_RATE").unwrap_or_else(|_| "300".into()).trim().parse::<u32>().ok().filter(|rate| *rate >= 1).ok_or_else(|| "APP_RATE muss eine Zahl ab 1 sein.".to_string())?;
        let static_dir = PathBuf::from(env::var("APP_STATIC").unwrap_or_else(|_| "static".into()));
        if !static_dir.join("index.html").is_file() {
            return Err(format!("Statischer Ordner ohne index.html: {}", static_dir.display()));
        }
        let proxy = Self::proxy(&env::var("APP_PROXY").unwrap_or_default())?;
        Ok(Self {
            production,
            host: env::var("APP_HOST").unwrap_or_else(|_| "127.0.0.1".into()).trim().to_string(),
            port,
            static_dir,
            database: PathBuf::from(env::var("APP_DB").unwrap_or_else(|_| "daten.sqlite".into())),
            proxy,
            rate,
        })
    }

    pub(crate) fn proxy(text: &str) -> Result<Option<IpAddr>, String> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(None);
        }
        text.parse().map(Some).map_err(|_| "APP_PROXY muss die IP-Adresse des vertrauten Proxys sein.".to_string())
    }

    pub(crate) fn csrf_cookie(&self) -> &'static str {
        if self.production { "__Host-csrf" } else { "csrf" }
    }

    pub(crate) fn session_cookie(&self) -> &'static str {
        if self.production { "__Host-session" } else { "session" }
    }
}

pub(crate) struct Problem {
    pub(crate) status: StatusCode,
    pub(crate) code: &'static str,
    pub(crate) message: &'static str,
    pub(crate) fields: BTreeMap<String, String>,
    pub(crate) retry: Option<u64>,
}

impl Problem {
    pub(crate) fn new(status: StatusCode, code: &'static str, message: &'static str) -> Self {
        Self { status, code, message, fields: BTreeMap::new(), retry: None }
    }

    pub(crate) fn validation(field: &str, message: &str) -> Self {
        Self::fields(BTreeMap::from([(field.to_string(), message.to_string())]))
    }

    pub(crate) fn fields(fields: BTreeMap<String, String>) -> Self {
        Self { fields, ..Self::new(StatusCode::UNPROCESSABLE_ENTITY, "validation", "Bitte Eingaben prüfen.") }
    }

    pub(crate) fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", "Nicht gefunden.")
    }

    pub(crate) fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", "Bitte anmelden.")
    }

    pub(crate) fn forbidden() -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", "Keine Berechtigung.")
    }

    pub(crate) fn too_many(message: &'static str, retry: u64) -> Self {
        Self { retry: Some(retry), ..Self::new(StatusCode::TOO_MANY_REQUESTS, "too_many", message) }
    }

    pub(crate) fn internal() -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "Interner Fehler. Bitte später erneut versuchen.")
    }

    pub(crate) fn too_large() -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, "too_large", "Die Anfrage ist zu groß.")
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let body = json!({ "error": { "code": self.code, "message": self.message, "fields": self.fields } });
        let mut response = (self.status, Json(body)).into_response();
        if let Some(retry) = self.retry {
            response.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(retry));
        }
        response
    }
}

pub(crate) struct SecurityLog;

impl SecurityLog {
    pub(crate) fn event(name: &str, fields: &[(&str, &str)]) {
        Log::write("sicherheit", name, fields);
    }
}

pub(crate) struct Secret;

impl Secret {
    pub(crate) fn hex(bytes: &[u8]) -> String {
        let mut text = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            let _ = write!(text, "{byte:02x}");
        }
        text
    }

    pub(crate) fn base64(bytes: &[u8]) -> String {
        const ZEICHEN: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for gruppe in bytes.chunks(3) {
            let zahl = gruppe.iter().enumerate().fold(0u32, |zahl, (stelle, byte)| zahl | (u32::from(*byte) << (16 - 8 * stelle)));
            for stelle in 0..4 {
                let zeichen = if stelle <= gruppe.len() { ZEICHEN[((zahl >> (18 - 6 * stelle)) & 63) as usize] } else { b'=' };
                text.push(char::from(zeichen));
            }
        }
        text
    }

    pub(crate) fn entbase64(text: &str) -> Option<Vec<u8>> {
        let wert = |zeichen: u8| match zeichen {
            b'A'..=b'Z' => Some(zeichen - b'A'),
            b'a'..=b'z' => Some(zeichen - b'a' + 26),
            b'0'..=b'9' => Some(zeichen - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        };
        let mut ziffern: Vec<u8> = Vec::with_capacity(text.len());
        let mut fuellung = 0_usize;
        for zeichen in text.bytes() {
            if zeichen == b'=' {
                fuellung += 1;
            } else if let Some(ziffer) = wert(zeichen) {
                if fuellung > 0 {
                    return None;
                }
                ziffern.push(ziffer);
            }
        }
        if !(ziffern.len() + fuellung).is_multiple_of(4) || fuellung > 2 || ziffern.len() % 4 == 1 {
            return None;
        }
        let mut bytes = Vec::with_capacity(ziffern.len() * 3 / 4);
        for gruppe in ziffern.chunks(4) {
            let zahl = gruppe.iter().enumerate().fold(0_u32, |zahl, (stelle, ziffer)| zahl | (u32::from(*ziffer) << (18 - 6 * stelle)));
            bytes.extend((0..gruppe.len() - 1).map(|stelle| ((zahl >> (16 - 8 * stelle)) & 0xff) as u8));
        }
        Some(bytes)
    }

    pub(crate) fn base64url(bytes: &[u8]) -> String {
        Self::base64(bytes).trim_end_matches('=').replace('+', "-").replace('/', "_")
    }

    pub(crate) fn entbase64url(text: &str) -> Option<Vec<u8>> {
        if text.is_empty() || !text.bytes().all(|zeichen| zeichen.is_ascii_alphanumeric() || zeichen == b'-' || zeichen == b'_') {
            return None;
        }
        let fuellung = match text.len() % 4 {
            0 => "",
            2 => "==",
            3 => "=",
            _ => return None,
        };
        Self::entbase64(&format!("{}{fuellung}", text.replace('-', "+").replace('_', "/")))
    }

    pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
        if !text.len().is_multiple_of(2) || !text.is_ascii() {
            return None;
        }
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok()).collect()
    }

    pub(crate) fn random(length: usize) -> Option<Vec<u8>> {
        let mut bytes = vec![0u8; length];
        getrandom::fill(&mut bytes).ok()?;
        Some(bytes)
    }

    pub(crate) fn token() -> Option<String> {
        Self::random(32).map(|bytes| Self::hex(&bytes))
    }

    pub(crate) fn digest(text: &str) -> String {
        Self::hex(&Sha256::digest(text.as_bytes()))
    }

    pub(crate) fn equal(left: &[u8], right: &[u8]) -> bool {
        left.len() == right.len() && left.iter().zip(right).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    }
}

pub(crate) struct Vapid;

impl Vapid {
    const SCHLUESSEL: i32 = 32;

    pub(crate) fn erzeugen() -> Result<String, String> {
        let fehler = |grund: openssl::error::ErrorStack| format!("VAPID-Schlüssel nicht erzeugbar: {grund}");
        let gruppe = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).map_err(fehler)?;
        let schluessel = openssl::ec::EcKey::generate(&gruppe).map_err(fehler)?;
        let roh = schluessel.private_key().to_vec_padded(Self::SCHLUESSEL).map_err(fehler)?;
        let text = Secret::base64url(&roh);
        Self::oeffentlich(&text).map(|_| text)
    }

    pub(crate) fn oeffentlich(privat: &str) -> Result<String, String> {
        if Secret::entbase64url(privat).is_none_or(|bytes| bytes.len() != Self::SCHLUESSEL as usize) {
            return Err("VAPID-Schlüssel unbrauchbar: erwartet sind 32 Bytes in base64url".to_owned());
        }
        let bauer = web_push::VapidSignatureBuilder::from_base64_no_sub(privat).map_err(|fehler| format!("VAPID-Schlüssel unbrauchbar: {fehler}"))?;
        Ok(Secret::base64url(&bauer.get_public_key()))
    }
}

pub(crate) struct Cookies;

impl Cookies {
    pub(crate) fn get(headers: &HeaderMap, name: &str) -> Option<String> {
        headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .find(|(key, value)| *key == name && !value.is_empty())
            .map(|(_, value)| value.to_string())
    }
}

pub(crate) struct Throttle {
    pub(crate) limit: u32,
    pub(crate) window: Duration,
    pub(crate) entries: Mutex<HashMap<String, (Instant, u32)>>,
}

impl Throttle {
    pub(crate) const SIZE: usize = 10_000;

    pub(crate) fn new(limit: u32, seconds: u64) -> Self {
        Self { limit, window: Duration::from_secs(seconds), entries: Mutex::new(HashMap::new()) }
    }

    pub(crate) fn remaining(&self, start: Instant, now: Instant) -> u64 {
        ((start + self.window).saturating_duration_since(now).as_secs_f64().ceil() as u64).max(1)
    }

    pub(crate) fn entries(&self) -> MutexGuard<'_, HashMap<String, (Instant, u32)>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn current(&self, entries: &mut HashMap<String, (Instant, u32)>, key: &str, now: Instant) -> (Instant, u32) {
        let known = entries.get(key).copied();
        if let Some((start, count)) = known.filter(|&(start, _)| now.duration_since(start) < self.window) {
            return (start, count);
        }
        if known.is_none() && entries.len() >= Self::SIZE {
            entries.retain(|_, &mut (start, _)| now.duration_since(start) < self.window);
            if entries.len() >= Self::SIZE {
                entries.clear();
            }
        }
        (now, 0)
    }

    pub(crate) fn take(&self, key: &str) -> u64 {
        let mut entries = self.entries();
        let now = Instant::now();
        let (start, count) = self.current(&mut entries, key, now);
        if count >= self.limit {
            return self.remaining(start, now);
        }
        entries.insert(key.to_string(), (start, count + 1));
        0
    }

    pub(crate) fn give(&self, key: &str) {
        let mut entries = self.entries();
        if let Some(entry) = entries.get_mut(key)
            && entry.1 > 1
        {
            entry.1 -= 1;
        } else {
            entries.remove(key);
        }
    }

    pub(crate) fn hit(&self, key: &str) -> (u64, bool) {
        let mut entries = self.entries();
        let now = Instant::now();
        let (start, count) = self.current(&mut entries, key, now);
        let count = count + 1;
        entries.insert(key.to_string(), (start, count));
        if count <= self.limit {
            return (0, false);
        }
        (self.remaining(start, now), count == self.limit + 1)
    }

    pub(crate) fn clear(&self, key: &str) {
        self.entries().remove(key);
    }
}

pub(crate) struct Passwords;

impl Passwords {
    pub(crate) const COST: u8 = 17;
    pub(crate) const BLOCKS: u32 = 8;
    pub(crate) const LANES: u32 = 1;
    pub(crate) const LENGTH: usize = 32;
    pub(crate) const MINIMUM: usize = 10;
    pub(crate) const PARALLEL: usize = 4;

    pub(crate) fn derive(password: &str, salt: &[u8], cost: u8, blocks: u32, lanes: u32, length: usize) -> Option<Vec<u8>> {
        let params = scrypt::Params::new(cost, blocks, lanes).ok()?;
        let mut output = vec![0u8; length];
        scrypt::scrypt(password.as_bytes(), salt, &params, &mut output).ok()?;
        Some(output)
    }

    pub(crate) fn hash(password: &str) -> Option<String> {
        let salt = Secret::random(16)?;
        let digest = Self::derive(password, &salt, Self::COST, Self::BLOCKS, Self::LANES, Self::LENGTH)?;
        Some(format!("scrypt${}${}${}${}${}", Self::COST, Self::BLOCKS, Self::LANES, Secret::hex(&salt), Secret::hex(&digest)))
    }

    pub(crate) fn verify(password: &str, stored: &str) -> bool {
        let parts: Vec<&str> = stored.split('$').collect();
        let ["scrypt", cost, blocks, lanes, salt, digest] = parts.as_slice() else { return false };
        let (Ok(cost), Ok(blocks), Ok(lanes), Some(salt), Some(expected)) = (cost.parse::<u8>(), blocks.parse::<u32>(), lanes.parse::<u32>(), Secret::unhex(salt), Secret::unhex(digest)) else {
            return false;
        };
        if !((10..=20).contains(&cost) && (1..=16).contains(&blocks) && (1..=4).contains(&lanes) && (16..=64).contains(&expected.len())) {
            return false;
        }
        Self::derive(password, &salt, cost, blocks, lanes, expected.len()).is_some_and(|actual| Secret::equal(&actual, &expected))
    }

    pub(crate) async fn gated<T: Send + 'static>(job: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        static GATE: Semaphore = Semaphore::const_new(Passwords::PARALLEL);
        let permit = GATE.acquire().await.ok()?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            job()
        })
        .await
        .ok()
    }

    pub(crate) async fn check(password: String, stored: String) -> bool {
        Self::gated(move || Self::verify(&password, &stored)).await.unwrap_or(false)
    }

    pub(crate) async fn make(password: String) -> Result<String, Problem> {
        Self::gated(move || Self::hash(&password)).await.flatten().ok_or_else(Problem::internal)
    }
}

pub(crate) struct Input {
    pub(crate) body: Map<String, Value>,
    pub(crate) fields: BTreeMap<String, String>,
}

impl Input {
    pub(crate) const ROLES: &'static [&'static str] = &["admin", "user"];

    pub(crate) fn read(payload: Result<Json<Value>, JsonRejection>) -> Result<Self, Problem> {
        match payload {
            Ok(Json(Value::Object(body))) => Ok(Self { body, fields: BTreeMap::new() }),
            Ok(_) => Err(Problem::validation("_", "Ungültiger Wert.")),
            Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => Err(Problem::too_large()),
            Err(JsonRejection::JsonSyntaxError(_)) => Err(Problem::validation("_", "Ungültige Daten.")),
            Err(_) => Err(Problem::validation("_", "Ungültiger Wert.")),
        }
    }

    pub(crate) fn id(text: &str) -> i64 {
        if text.is_empty() || text.len() > 18 || !text.bytes().all(|b| b.is_ascii_digit()) {
            return 0;
        }
        text.parse().unwrap_or(0)
    }

    pub(crate) fn fail(&mut self, field: &str, message: &str) {
        self.fields.entry(field.to_string()).or_insert_with(|| message.to_string());
    }

    pub(crate) fn present(&self, field: &str) -> bool {
        !matches!(self.body.get(field), None | Some(Value::Null))
    }

    pub(crate) fn string(&mut self, field: &str, max: usize, trim: bool) -> String {
        let text = match self.body.get(field) {
            None => {
                self.fail(field, "Pflichtfeld.");
                return String::new();
            }
            Some(Value::String(text)) => if trim { text.trim() } else { text.as_str() }.to_string(),
            Some(_) => {
                self.fail(field, "Text erwartet.");
                return String::new();
            }
        };
        match text.chars().count() {
            0 => self.fail(field, "Pflichtfeld."),
            count if count > max => self.fail(field, "Zu lang."),
            _ => return text,
        }
        String::new()
    }

    pub(crate) fn text(&mut self, field: &str, max: usize) -> String {
        self.string(field, max, true)
    }

    pub(crate) fn secret(&mut self, field: &str, max: usize) -> String {
        self.string(field, max, false)
    }

    pub(crate) fn password(&mut self, field: &str) -> String {
        let password = self.secret(field, 200);
        if !password.is_empty() && password.chars().count() < Passwords::MINIMUM {
            self.fail(field, &format!("Mindestens {} Zeichen.", Passwords::MINIMUM));
        }
        password
    }

    pub(crate) fn mail(text: &str) -> Option<String> {
        let email = text.trim().to_lowercase();
        let (local, domain) = email.split_once('@').unwrap_or(("", ""));
        let dotted = domain.trim_matches('.').contains('.') && !domain.starts_with('.') && !domain.ends_with('.');
        if email.matches('@').count() != 1 || local.is_empty() || !dotted || email.chars().any(char::is_whitespace) {
            return None;
        }
        Some(email)
    }

    pub(crate) fn email(&mut self, field: &str) -> String {
        let email = self.text(field, 254);
        if email.is_empty() {
            return email;
        }
        Self::mail(&email).unwrap_or_else(|| {
            self.fail(field, "Bitte gültige E-Mail-Adresse.");
            email.to_lowercase()
        })
    }

    pub(crate) fn choice(&mut self, field: &str, options: &[&str]) -> String {
        match self.body.get(field) {
            None => self.fail(field, "Pflichtfeld."),
            Some(Value::String(value)) if options.contains(&value.as_str()) => return value.clone(),
            Some(_) => self.fail(field, "Ungültiger Wert."),
        }
        String::new()
    }

    pub(crate) fn maybe<T>(&mut self, field: &str, read: impl FnOnce(&mut Self) -> T) -> Option<T> {
        if self.present(field) { Some(read(self)) } else { None }
    }

    pub(crate) fn flag(&mut self, field: &str) -> Option<bool> {
        match self.body.get(field) {
            None | Some(Value::Null) => None,
            Some(Value::Bool(value)) => Some(*value),
            Some(_) => {
                self.fail(field, "Ja oder Nein erwartet.");
                None
            }
        }
    }

    pub(crate) fn done(self) -> Result<(), Problem> {
        if self.fields.is_empty() { Ok(()) } else { Err(Problem::fields(self.fields)) }
    }
}

pub(crate) struct Number;

impl Number {
    pub(crate) fn clean(value: Option<f64>) -> Value {
        match value {
            None => Value::Null,
            Some(number) if number.fract() == 0.0 && number.abs() < 1e15 => json!(number as i64),
            Some(number) => json!(number),
        }
    }

    pub(crate) fn text(value: f64) -> String {
        Self::clean(Some(value)).to_string().replace('.', ",")
    }
}

pub(crate) struct Ort {
    pub(crate) heim: PathBuf,
    pub(crate) port: u16,
    pub(crate) code: PathBuf,
    pub(crate) tls: PathBuf,
    pub(crate) wurzel: PathBuf,
}

impl Ort {
    pub(crate) const STANDARDHEIM: &'static str = "/srv/pruef";
    pub(crate) const STANDARDPORT: u16 = 443;
    pub(crate) const PRUEF: &'static str = "/srv/pruef";
    pub(crate) const SEITENHEIM: &'static str = "/srv/seite";
    pub(crate) const FREIGABEHEIM: &'static str = "/srv/freigabe";
    pub(crate) const AUFTRAG: &'static str = "/srv/auftrag";
    pub(crate) const PROJEKTE: &'static str = "/srv/pruef/projekte";
    pub(crate) const STRECKE: &'static str = "/srv/pruef/strecke";
    pub(crate) const BERICHTE: &'static str = "/srv/pruef/berichte";
    pub(crate) const KI: &'static str = "/srv/pruef/ki";
    pub(crate) const CLAUDE: &'static str = "/usr/local/lib/strecke/claude";
    pub(crate) const ZUSTAND: &'static str = "/srv/pruef/strecke/zustand.json";
    pub(crate) const WARTESCHLANGE: &'static str = "/srv/pruef/strecke/warteschlange.json";
    pub(crate) const REGELN: &'static str = "/srv/pruef/strecke/regeln";
    pub(crate) const MOMENT: &'static str = "/srv/pruef/strecke/moment";
    pub(crate) const ROADMAP: &'static str = "/srv/pruef/strecke/roadmap";
    pub(crate) const SPERRE: &'static str = "/srv/pruef/strecke/lauf.lock";
    pub(crate) const ANTHROPIC_SPERRE: &'static str = "/srv/pruef/strecke/anthropic-sperre.json";
    pub(crate) const TLS: &'static str = "/srv/seite/tls";
    pub(crate) const ANWEISUNGEN: &'static str = "/srv/seite/anweisungen.json";
    pub(crate) const VORSCHLAEGE: &'static str = "/srv/auftrag/vorschlag";
    pub(crate) const ENTSCHEIDUNGEN: &'static str = "/srv/auftrag/entscheidung";
    pub(crate) const WUENSCHE: &'static str = "/srv/auftrag/wunsch";
    pub(crate) const AKTUALISIERUNG: &'static str = "/srv/auftrag/aktualisierung";
    pub(crate) const PAKETE: &'static str = "/srv/auftrag/pakete";
    pub(crate) const VORSCHAUBRIEFE: &'static str = "/srv/auftrag/vorschau";
    pub(crate) const VORSCHAU: &'static str = "/srv/vorschau";
    pub(crate) const VORSCHAUSTAND: &'static str = "/srv/vorschau/werft/stand.json";
    pub(crate) const SCHLUESSELBRIEFE: &'static str = "/srv/auftrag/schluessel";
    pub(crate) const TRESORSTAND: &'static str = "/srv/auftrag/tresor.json";
    pub(crate) const CONSOLE: &'static str = "/srv/auftrag/console.json";
    pub(crate) const PROJEKTLISTE: &'static str = "/srv/seite/projekte.json";
    pub(crate) const PASSKEYS: &'static str = "/srv/seite/passkeys.json";
    pub(crate) const VAPID: &'static str = "/srv/seite/vapid.json";
    pub(crate) const ABOS: &'static str = "/srv/seite/push.json";
    pub(crate) const STAND: &'static str = "/srv/auftrag/stand.json";
    pub(crate) const ARBEIT: &'static str = "/srv/freigabe/arbeit";
    pub(crate) const TRESOR: &'static str = "/srv/freigabe/.config/freigabe";
    pub(crate) const EINSTELLUNGEN: &'static str = "/etc/werft/einstellungen.json";
    pub(crate) const PROGRAMM: &'static str = "/opt/strecke";
    pub(crate) const PROGRAMM_NEU: &'static str = "/opt/strecke.neu";
    pub(crate) const PROGRAMM_ALT: &'static str = "/opt/strecke.alt";
    pub(crate) const TAGEBUECHER: &'static [(&'static str, &'static str)] =
        &[(Self::PRUEF, "/srv/pruef/strecke/tagebuch.jsonl"), (Self::SEITENHEIM, "/srv/seite/tagebuch.jsonl"), (Self::FREIGABEHEIM, "/srv/auftrag/tagebuch.jsonl")];
    pub(crate) const KASSE: &'static str = "/srv/pruef/strecke/ki-kasse.json";
    pub(crate) const KASSEN: &'static [(&'static str, &'static str)] = &[(Self::PRUEF, Self::KASSE), (Self::SEITENHEIM, "/srv/seite/ki-kasse.json")];
    pub(crate) const KOSTENBUECHER: &'static [(&'static str, &'static str)] = &[(Self::PRUEF, "/srv/pruef/strecke/kostenbuch.jsonl"), (Self::SEITENHEIM, "/srv/seite/kostenbuch.jsonl")];

    pub(crate) fn umgebung() -> Result<Self, String> {
        let code = env::current_exe().and_then(fs::canonicalize).ok().and_then(|programm| programm.parent().map(Path::to_path_buf)).unwrap_or_else(|| PathBuf::from(Self::PROGRAMM));
        Self::aus(env::var_os("HOME"), env::var_os("WERFT_PORT"), code).map(|ort| ort.mit_tls(env::var_os("WERFT_TLS")).mit_wurzel(env::var_os("WERFT_WURZEL")))
    }

    pub(crate) fn mit_wurzel(mut self, wurzel: Option<OsString>) -> Self {
        if let Some(wurzel) = wurzel.filter(|wurzel| !wurzel.is_empty()) {
            self.wurzel = PathBuf::from(wurzel);
        }
        self
    }

    pub(crate) fn wurzel(&self) -> &Path {
        &self.wurzel
    }

    pub(crate) fn mit_tls(mut self, tls: Option<OsString>) -> Self {
        if let Some(tls) = tls.filter(|tls| !tls.is_empty()) {
            self.tls = PathBuf::from(tls);
        }
        self
    }

    pub(crate) fn tls(&self) -> &Path {
        &self.tls
    }

    pub(crate) fn aus(heim: Option<OsString>, port: Option<OsString>, code: PathBuf) -> Result<Self, String> {
        let heim = match heim {
            None => PathBuf::from(Self::STANDARDHEIM),
            Some(heim) if heim.is_empty() => PathBuf::from("."),
            Some(heim) => PathBuf::from(heim),
        };
        let port = match port {
            None => Self::STANDARDPORT,
            Some(roh) => roh.to_str().and_then(|text| text.trim().parse().ok()).ok_or_else(|| format!("WERFT_PORT ist keine gültige Portnummer: {}", roh.to_string_lossy()))?,
        };
        Ok(Self { heim, port, code, tls: PathBuf::from(Self::TLS), wurzel: PathBuf::from("/") })
    }

    pub(crate) fn fest(pfad: &'static str) -> &'static Path {
        Path::new(pfad)
    }

    pub(crate) fn lesen_unter(pfad: &Path, basis: &Path) -> io::Result<String> {
        let name = pfad.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        let eltern = pfad.parent().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("{name} hat keinen Ordner")))?;
        if !fs::canonicalize(eltern)?.starts_with(fs::canonicalize(basis)?) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{name} liegt nicht unter {}", basis.display())));
        }
        let vorher = fs::symlink_metadata(pfad)?;
        if !vorher.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{name} ist keine gewöhnliche Datei")));
        }
        let mut datei = fs::File::open(pfad)?;
        let nachher = datei.metadata()?;
        if (vorher.dev(), vorher.ino()) != (nachher.dev(), nachher.ino()) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{name} hat sich beim Öffnen verändert")));
        }
        let mut roh = Vec::new();
        io::Read::read_to_end(&mut datei, &mut roh)?;
        Ok(String::from_utf8_lossy(&roh).into_owned())
    }

    pub(crate) fn heim(&self) -> &Path {
        &self.heim
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    pub(crate) fn code(&self) -> &Path {
        &self.code
    }

    pub(crate) fn seite(&self) -> PathBuf {
        self.code.join("seite")
    }

    pub(crate) fn ntfy(&self) -> PathBuf {
        self.heim.join(".config").join("ntfy.conf")
    }

    pub(crate) fn schluessel(&self) -> PathBuf {
        self.heim.join(".config").join("pruef").join("anthropic-key")
    }

    pub(crate) fn tagebuch(&self) -> Option<&'static Path> {
        self.zugeordnet(Self::TAGEBUECHER)
    }

    pub(crate) fn kasse(&self) -> &'static Path {
        self.zugeordnet(Self::KASSEN).unwrap_or(Self::fest(Self::KASSE))
    }

    pub(crate) fn zugeordnet(&self, tafel: &'static [(&'static str, &'static str)]) -> Option<&'static Path> {
        tafel.iter().find(|(heim, _)| self.heim == Path::new(heim)).map(|(_, datei)| Self::fest(datei))
    }
}

pub(crate) struct Uhr;

impl Uhr {
    pub(crate) const LEER: &'static str = "–";
    pub(crate) const TAG: i64 = 86_400;
    pub(crate) const WINTERZEIT: i64 = 3_600;
    pub(crate) const SOMMERZEIT: i64 = 7_200;
    pub(crate) const WECHSELSTUNDE: i64 = 3_600;
    pub(crate) const ERSTE: i64 = -62_135_596_800;
    pub(crate) const LETZTE: i64 = 253_402_300_799;
    pub(crate) const REGEL_SEIT: i64 = 1981;
    pub(crate) const EU_REGEL_SEIT: i64 = 1996;

    pub(crate) fn jetzt() -> f64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |zeit| zeit.as_secs_f64())
    }

    pub(crate) fn text(sekunden: f64) -> String {
        if sekunden == 0.0 || !sekunden.is_finite() {
            return Self::LEER.into();
        }
        let ganz = sekunden.floor();
        if ganz < Self::ERSTE as f64 || ganz > Self::LETZTE as f64 {
            return Self::LEER.into();
        }
        let (_, monat, tag, rest) = Self::ortszeit(ganz as i64);
        format!("{tag:02}.{monat:02}. {:02}:{:02}", rest / 3_600, rest % 3_600 / 60)
    }

    pub(crate) fn stempel(sekunden: i64) -> String {
        let (jahr, monat, tag, rest) = Self::ortszeit(sekunden.clamp(Self::ERSTE, Self::LETZTE));
        format!("{jahr:04}{monat:02}{tag:02}-{:02}{:02}{:02}", rest / 3_600, rest % 3_600 / 60, rest % 60)
    }

    pub(crate) fn minute(sekunden: f64) -> String {
        let ganz = if sekunden.is_finite() { sekunden.floor() as i64 } else { 0 };
        let (jahr, monat, tag, rest) = Self::ortszeit(ganz.clamp(Self::ERSTE, Self::LETZTE));
        format!("{jahr:04}-{monat:02}-{tag:02}T{:02}:{:02}", rest / 3_600, rest % 3_600 / 60)
    }

    pub(crate) fn ortszeit(utc: i64) -> (i64, i64, i64, i64) {
        let lokal = utc + Self::versatz(utc);
        let (jahr, monat, tag) = Self::datum(lokal.div_euclid(Self::TAG));
        (jahr, monat, tag, lokal.rem_euclid(Self::TAG))
    }

    pub(crate) fn ortstag(utc: i64) -> i64 {
        let utc = utc.clamp(Self::ERSTE, Self::LETZTE);
        (utc + Self::versatz(utc)).div_euclid(Self::TAG)
    }

    pub(crate) fn tagtext(tage: i64) -> String {
        let (jahr, monat, tag) = Self::datum(tage);
        format!("{jahr:04}-{monat:02}-{tag:02}")
    }

    pub(crate) fn monattext(tage: i64) -> String {
        let (jahr, monat, _) = Self::datum(tage);
        format!("{jahr:04}-{monat:02}")
    }

    pub(crate) fn monatsanfang(tage: i64) -> i64 {
        let (jahr, monat, _) = Self::datum(tage);
        Self::tage(jahr, monat, 1)
    }

    pub(crate) fn mitternacht(tage: i64) -> i64 {
        let lokal = tage.clamp(Self::ERSTE.div_euclid(Self::TAG), Self::LETZTE.div_euclid(Self::TAG)) * Self::TAG;
        [Self::WINTERZEIT, Self::SOMMERZEIT].into_iter().map(|versatz| lokal - versatz).find(|utc| lokal - Self::versatz(*utc) == *utc).unwrap_or(lokal - Self::WINTERZEIT)
    }

    pub(crate) fn wandzeit(tage: i64, sekunde: i64) -> (i64, i64) {
        let tage = tage.clamp(Self::ERSTE.div_euclid(Self::TAG), Self::LETZTE.div_euclid(Self::TAG));
        let lokal = tage * Self::TAG + sekunde.clamp(0, Self::TAG - 1);
        [Self::SOMMERZEIT, Self::WINTERZEIT]
            .into_iter()
            .find(|versatz| Self::versatz(lokal - versatz) == *versatz)
            .map_or((lokal - Self::WINTERZEIT, Self::WINTERZEIT), |versatz| (lokal - versatz, versatz))
    }

    pub(crate) fn isominute(tage: i64, sekunde: i64) -> String {
        let (_, versatz) = Self::wandzeit(tage, sekunde);
        let sekunde = sekunde.clamp(0, Self::TAG - 1);
        let minuten = versatz / 60;
        format!("{}T{:02}:{:02}{}{:02}:{:02}", Self::tagtext(tage), sekunde / 3_600, sekunde % 3_600 / 60, if minuten < 0 { '-' } else { '+' }, minuten.abs() / 60, minuten.abs() % 60)
    }

    pub(crate) fn utc_text(sekunden: i64) -> String {
        let sekunden = sekunden.clamp(Self::ERSTE, Self::LETZTE);
        let (jahr, monat, tag) = Self::datum(sekunden.div_euclid(Self::TAG));
        let rest = sekunden.rem_euclid(Self::TAG);
        format!("{jahr:04}-{monat:02}-{tag:02}T{:02}:{:02}:{:02}Z", rest / 3_600, rest % 3_600 / 60, rest % 60)
    }

    pub(crate) fn wochentag(tage: i64) -> i64 {
        (tage + 3).rem_euclid(7)
    }

    pub(crate) fn dauer(sekunden: i64) -> String {
        match sekunden {
            ..120 => format!("{sekunden} s"),
            120..7_200 => format!("{} min", sekunden / 60),
            7_200..172_800 => format!("{} h", sekunden / 3_600),
            _ => format!("{} Tage", sekunden / Self::TAG),
        }
    }

    pub(crate) fn versatz(utc: i64) -> i64 {
        if Self::sommer(utc) { Self::SOMMERZEIT } else { Self::WINTERZEIT }
    }

    pub(crate) fn sommer(utc: i64) -> bool {
        let (jahr, _, _) = Self::datum(utc.div_euclid(Self::TAG));
        if jahr < Self::REGEL_SEIT {
            return false;
        }
        let ende = if jahr >= Self::EU_REGEL_SEIT { 10 } else { 9 };
        let beginn = Self::letzter_sonntag(jahr, 3) * Self::TAG + Self::WECHSELSTUNDE;
        let schluss = Self::letzter_sonntag(jahr, ende) * Self::TAG + Self::WECHSELSTUNDE;
        (beginn..schluss).contains(&utc)
    }

    pub(crate) fn letzter_sonntag(jahr: i64, monat: i64) -> i64 {
        let letzter = Self::tage(jahr, monat + 1, 1) - 1;
        letzter - (letzter + 4).rem_euclid(7)
    }

    pub(crate) fn tage(jahr: i64, monat: i64, tag: i64) -> i64 {
        let jahr = if monat <= 2 { jahr - 1 } else { jahr };
        let aera = jahr.div_euclid(400);
        let im_zyklus = jahr - aera * 400;
        let im_jahr = (153 * ((monat + 9) % 12) + 2) / 5 + tag - 1;
        aera * 146_097 + im_zyklus * 365 + im_zyklus / 4 - im_zyklus / 100 + im_jahr - 719_468
    }

    pub(crate) fn datum(tage: i64) -> (i64, i64, i64) {
        let verschoben = tage + 719_468;
        let aera = verschoben.div_euclid(146_097);
        let im_zyklus = verschoben - aera * 146_097;
        let jahr = (im_zyklus - im_zyklus / 1_460 + im_zyklus / 36_524 - im_zyklus / 146_096) / 365;
        let im_jahr = im_zyklus - (365 * jahr + jahr / 4 - jahr / 100);
        let teil = (5 * im_jahr + 2) / 153;
        let tag = im_jahr - (153 * teil + 2) / 5 + 1;
        let monat = if teil < 10 { teil + 3 } else { teil - 9 };
        (jahr + aera * 400 + i64::from(monat <= 2), monat, tag)
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(test, derive(PartialEq))]
pub(crate) enum JsonWert {
    Nichts,
    Wahrheit(bool),
    Ganz(String),
    Komma(f64),
    Text(String),
    Liste(Vec<JsonWert>),
    Tafel(Vec<(String, JsonWert)>),
}

impl JsonWert {
    pub(crate) fn feld(&self, name: &str) -> Option<&JsonWert> {
        match self {
            Self::Tafel(paare) => paare.iter().find(|(vorhanden, _)| vorhanden == name).map(|(_, wert)| wert),
            _ => None,
        }
    }

    pub(crate) fn feld_mut(&mut self, name: &str) -> Option<&mut JsonWert> {
        match self {
            Self::Tafel(paare) => paare.iter_mut().find(|(vorhanden, _)| vorhanden == name).map(|(_, wert)| wert),
            _ => None,
        }
    }

    pub(crate) fn setzen(&mut self, name: &str, wert: JsonWert) {
        let Self::Tafel(paare) = self else { return };
        match paare.iter_mut().find(|(vorhanden, _)| vorhanden == name) {
            Some(paar) => paar.1 = wert,
            None => paare.push((name.to_owned(), wert)),
        }
    }
}

pub(crate) struct JsonLeser {
    pub(crate) text: String,
    pub(crate) stelle: usize,
    pub(crate) tiefe: usize,
}

impl JsonLeser {
    pub(crate) const TIEFE: usize = 500;
    pub(crate) const STELLEN: usize = 4_300;

    pub(crate) fn datei_tafel<P: Part>(datei: &Path) -> Option<Vec<(String, JsonWert)>> {
        let grund = match fs::read(datei) {
            Ok(roh) => match Self::lesen(&roh) {
                Ok(JsonWert::Tafel(paare)) => return Some(paare),
                Ok(_) => {
                    P::log("keine_tafel", &[("datei", &datei.to_string_lossy())]);
                    return None;
                }
                Err(fehler) => fehler,
            },
            Err(fehler) if fehler.kind() == io::ErrorKind::NotFound => return None,
            Err(fehler) => fehler.to_string(),
        };
        P::log("unlesbar", &[("datei", &datei.to_string_lossy()), ("grund", &grund)]);
        None
    }

    pub(crate) fn lesen(roh: &[u8]) -> Result<JsonWert, String> {
        let text = String::from_utf8(roh.to_vec()).map_err(|fehler| format!("kein UTF-8 ab Byte {}", fehler.utf8_error().valid_up_to()))?;
        let mut leser = JsonLeser { text, stelle: 0, tiefe: 0 };
        leser.leer();
        let wert = leser.wert()?;
        leser.leer();
        if leser.stelle < leser.text.len() {
            return Err(leser.fehler("Daten nach dem Ende"));
        }
        Ok(wert)
    }

    pub(crate) fn lesen_anfrage(roh: &[u8]) -> Result<JsonWert, String> {
        let text = Self::dekodieren(roh)?;
        Self::lesen(text.as_bytes())
    }

    fn dekodieren(roh: &[u8]) -> Result<String, String> {
        const BOM8: &[u8] = &[0xef, 0xbb, 0xbf];
        let kein_utf8 = |fehler: std::string::FromUtf8Error| format!("kein UTF-8 ab Byte {}", fehler.utf8_error().valid_up_to());
        let utf16 = |rest: &[u8], gross: bool| -> Result<String, String> {
            let (paare, uebrig) = rest.as_chunks::<2>();
            if !uebrig.is_empty() {
                return Err("UTF-16 endet mitten im Zeichen".to_owned());
            }
            char::decode_utf16(paare.iter().map(|paar| if gross { u16::from_be_bytes(*paar) } else { u16::from_le_bytes(*paar) }))
                .collect::<Result<String, _>>()
                .map_err(|_| "UTF-16 mit einzelnem Ersatzzeichen".to_owned())
        };
        let utf32 = |rest: &[u8], gross: bool| -> Result<String, String> {
            let (gruppen, uebrig) = rest.as_chunks::<4>();
            if !uebrig.is_empty() {
                return Err("UTF-32 endet mitten im Zeichen".to_owned());
            }
            gruppen
                .iter()
                .map(|gruppe| char::from_u32(if gross { u32::from_be_bytes(*gruppe) } else { u32::from_le_bytes(*gruppe) }))
                .collect::<Option<String>>()
                .ok_or_else(|| "UTF-32 mit ungültigem Zeichen".to_owned())
        };
        match roh {
            [0xff, 0xfe, 0, 0, rest @ ..] => utf32(rest, false),
            [0, 0, 0xfe, 0xff, rest @ ..] => utf32(rest, true),
            [0xff, 0xfe, rest @ ..] => utf16(rest, false),
            [0xfe, 0xff, rest @ ..] => utf16(rest, true),
            _ if roh.starts_with(BOM8) => String::from_utf8(roh[BOM8.len()..].to_vec()).map_err(kein_utf8),
            [0, nach, ..] if roh.len() >= 4 => {
                if *nach != 0 {
                    utf16(roh, true)
                } else {
                    utf32(roh, true)
                }
            }
            [_, 0, dritte, vierte, ..] => {
                if *dritte != 0 || *vierte != 0 {
                    utf16(roh, false)
                } else {
                    utf32(roh, false)
                }
            }
            [0, _] => utf16(roh, true),
            [_, 0] => utf16(roh, false),
            _ => String::from_utf8(roh.to_vec()).map_err(kein_utf8),
        }
    }

    pub(crate) fn fehler(&self, was: &str) -> String {
        format!("{was} an Byte {}", self.stelle)
    }

    pub(crate) fn byte(&self) -> Option<u8> {
        self.text.as_bytes().get(self.stelle).copied()
    }

    pub(crate) fn rest(&self) -> &[u8] {
        self.text.as_bytes().get(self.stelle..).unwrap_or_default()
    }

    pub(crate) fn leer(&mut self) {
        while matches!(self.byte(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.stelle += 1;
        }
    }

    pub(crate) fn erwarten(&mut self, zeichen: u8, was: &str) -> Result<(), String> {
        if self.byte() != Some(zeichen) {
            return Err(self.fehler(was));
        }
        self.stelle += 1;
        Ok(())
    }

    pub(crate) fn wert(&mut self) -> Result<JsonWert, String> {
        match self.byte() {
            Some(b'{') => self.tiefer(Self::tafel),
            Some(b'[') => self.tiefer(Self::liste),
            Some(b'"') => self.zeichenkette().map(JsonWert::Text),
            Some(b'n') => self.wort("null", JsonWert::Nichts),
            Some(b't') => self.wort("true", JsonWert::Wahrheit(true)),
            Some(b'f') => self.wort("false", JsonWert::Wahrheit(false)),
            Some(b'N') => self.wort("NaN", JsonWert::Komma(f64::NAN)),
            Some(b'I') => self.wort("Infinity", JsonWert::Komma(f64::INFINITY)),
            Some(b'-') if self.rest().starts_with(b"-I") => self.wort("-Infinity", JsonWert::Komma(f64::NEG_INFINITY)),
            Some(b'-' | b'0'..=b'9') => self.zahl(),
            _ => Err(self.fehler("Wert erwartet")),
        }
    }

    pub(crate) fn wort(&mut self, wort: &str, wert: JsonWert) -> Result<JsonWert, String> {
        if !self.rest().starts_with(wort.as_bytes()) {
            return Err(self.fehler("Wert erwartet"));
        }
        self.stelle += wort.len();
        Ok(wert)
    }

    pub(crate) fn tiefer(&mut self, teil: fn(&mut Self) -> Result<JsonWert, String>) -> Result<JsonWert, String> {
        if self.tiefe >= Self::TIEFE {
            return Err(self.fehler("Zu tief verschachtelt"));
        }
        self.tiefe += 1;
        let wert = teil(self);
        self.tiefe -= 1;
        wert
    }

    pub(crate) fn liste(&mut self) -> Result<JsonWert, String> {
        self.stelle += 1;
        self.leer();
        let mut werte = Vec::new();
        if self.byte() == Some(b']') {
            self.stelle += 1;
            return Ok(JsonWert::Liste(werte));
        }
        loop {
            werte.push(self.wert()?);
            self.leer();
            match self.byte() {
                Some(b',') => {
                    self.stelle += 1;
                    self.leer();
                }
                Some(b']') => {
                    self.stelle += 1;
                    return Ok(JsonWert::Liste(werte));
                }
                _ => return Err(self.fehler("Komma oder ] erwartet")),
            }
        }
    }

    pub(crate) fn tafel(&mut self) -> Result<JsonWert, String> {
        self.stelle += 1;
        self.leer();
        let mut paare: Vec<(String, JsonWert)> = Vec::new();
        let mut stellen: HashMap<String, usize> = HashMap::new();
        if self.byte() == Some(b'}') {
            self.stelle += 1;
            return Ok(JsonWert::Tafel(paare));
        }
        loop {
            if self.byte() != Some(b'"') {
                return Err(self.fehler("Name in Anführungszeichen erwartet"));
            }
            let name = self.zeichenkette()?;
            self.leer();
            self.erwarten(b':', "Doppelpunkt erwartet")?;
            self.leer();
            let wert = self.wert()?;
            match stellen.get(&name).and_then(|&stelle| paare.get_mut(stelle)) {
                Some(paar) => paar.1 = wert,
                None => {
                    stellen.insert(name.clone(), paare.len());
                    paare.push((name, wert));
                }
            }
            self.leer();
            match self.byte() {
                Some(b',') => {
                    self.stelle += 1;
                    self.leer();
                }
                Some(b'}') => {
                    self.stelle += 1;
                    return Ok(JsonWert::Tafel(paare));
                }
                _ => return Err(self.fehler("Komma oder } erwartet")),
            }
        }
    }

    pub(crate) fn ziffern(&mut self) -> usize {
        let anfang = self.stelle;
        while matches!(self.byte(), Some(b'0'..=b'9')) {
            self.stelle += 1;
        }
        self.stelle - anfang
    }

    pub(crate) fn zahl(&mut self) -> Result<JsonWert, String> {
        let anfang = self.stelle;
        if self.byte() == Some(b'-') {
            self.stelle += 1;
        }
        match self.byte() {
            Some(b'0') => self.stelle += 1,
            Some(b'1'..=b'9') => {
                self.ziffern();
            }
            _ => return Err(self.fehler("Ziffer erwartet")),
        }
        let ganz = self.stelle;
        if self.byte() == Some(b'.') && matches!(self.text.as_bytes().get(self.stelle + 1), Some(b'0'..=b'9')) {
            self.stelle += 1;
            self.ziffern();
        }
        if matches!(self.byte(), Some(b'e' | b'E')) {
            let vorher = self.stelle;
            self.stelle += 1;
            if matches!(self.byte(), Some(b'+' | b'-')) {
                self.stelle += 1;
            }
            if self.ziffern() == 0 {
                self.stelle = vorher;
            }
        }
        let text = self.text.get(anfang..self.stelle).ok_or_else(|| self.fehler("Zahl unlesbar"))?;
        if self.stelle > ganz {
            return text.parse().map(JsonWert::Komma).map_err(|_| self.fehler("Zahl unlesbar"));
        }
        let ziffern = text.trim_start_matches('-');
        if ziffern.len() > Self::STELLEN {
            return Err(self.fehler("Ganzzahl mit mehr als 4300 Stellen"));
        }
        Ok(JsonWert::Ganz(if ziffern == "0" { ziffern.into() } else { text.into() }))
    }

    pub(crate) fn zeichenkette(&mut self) -> Result<String, String> {
        self.stelle += 1;
        let mut text = String::new();
        loop {
            let anfang = self.stelle;
            while matches!(self.byte(), Some(byte) if byte != b'"' && byte != b'\\' && byte >= 0x20) {
                self.stelle += 1;
            }
            text.push_str(self.text.get(anfang..self.stelle).ok_or_else(|| self.fehler("Zeichenkette unlesbar"))?);
            match self.byte() {
                Some(b'"') => {
                    self.stelle += 1;
                    return Ok(text);
                }
                Some(b'\\') => {
                    self.stelle += 1;
                    text.push(self.flucht()?);
                }
                Some(_) => return Err(self.fehler("Steuerzeichen in Zeichenkette")),
                None => return Err(self.fehler("Zeichenkette nicht beendet")),
            }
        }
    }

    pub(crate) fn flucht(&mut self) -> Result<char, String> {
        let zeichen = match self.byte() {
            Some(b'"') => '"',
            Some(b'\\') => '\\',
            Some(b'/') => '/',
            Some(b'b') => '\u{8}',
            Some(b'f') => '\u{c}',
            Some(b'n') => '\n',
            Some(b'r') => '\r',
            Some(b't') => '\t',
            Some(b'u') => return self.einheit(),
            _ => return Err(self.fehler("Unbekannte Flucht")),
        };
        self.stelle += 1;
        Ok(zeichen)
    }

    pub(crate) fn einheit(&mut self) -> Result<char, String> {
        let erste = self.hex()?;
        if !(0xD800..0xE000).contains(&erste) {
            return char::from_u32(erste).ok_or_else(|| self.fehler("Kein Zeichen"));
        }
        if erste < 0xDC00 && self.rest().starts_with(b"\\u") {
            self.stelle += 1;
            let zweite = self.hex()?;
            if (0xDC00..0xE000).contains(&zweite) {
                return char::from_u32(0x10000 + ((erste - 0xD800) << 10) + (zweite - 0xDC00)).ok_or_else(|| self.fehler("Kein Zeichen"));
            }
        }
        Err(self.fehler("Einzelnes Ersatzzeichen"))
    }

    pub(crate) fn hex(&mut self) -> Result<u32, String> {
        self.stelle += 1;
        let ziffern = self.rest().get(..4).filter(|ziffern| ziffern.iter().all(u8::is_ascii_hexdigit)).ok_or_else(|| self.fehler("Vier Hex-Ziffern erwartet"))?;
        let wert = ziffern.iter().fold(0, |summe, &ziffer| summe * 16 + char::from(ziffer).to_digit(16).unwrap_or(0));
        self.stelle += 4;
        Ok(wert)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct JsonSchreiber {
    pub(crate) einzug: Option<usize>,
    pub(crate) ascii: bool,
}

impl JsonSchreiber {
    pub(crate) const DATEI: Self = Self { einzug: Some(1), ascii: false };
    pub(crate) const ZEILE: Self = Self { einzug: None, ascii: false };
    pub(crate) const KASSE: Self = Self { einzug: Some(1), ascii: true };
    pub(crate) const ANFRAGE: Self = Self { einzug: None, ascii: true };
    pub(crate) const WECHSEL: i32 = 16;

    pub(crate) fn text(self, wert: &JsonWert) -> String {
        let mut aus = String::new();
        self.wert(&mut aus, wert, 0);
        aus
    }

    pub(crate) fn ablegen(self, ziel: &Path, wert: &JsonWert) -> io::Result<()> {
        self.ablegen_mit(ziel, wert, None)
    }

    pub(crate) fn ablegen_mit(self, ziel: &Path, wert: &JsonWert, recht: Option<u32>) -> io::Result<()> {
        let name = ziel.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Ziel ohne Dateinamen"))?;
        let mut zwischenname = OsString::from(".");
        zwischenname.push(name);
        zwischenname.push(".tmp");
        let zwischen = ziel.with_file_name(zwischenname);
        let ergebnis = fs::File::create(&zwischen)
            .and_then(|mut datei| {
                if let Some(recht) = recht {
                    datei.set_permissions(fs::Permissions::from_mode(recht))?;
                }
                datei.write_all(self.text(wert).as_bytes())?;
                datei.sync_all()
            })
            .and_then(|()| fs::rename(&zwischen, ziel));
        if ergebnis.is_err() {
            let _ = fs::remove_file(&zwischen);
        }
        ergebnis
    }

    pub(crate) fn anhaengen(ziel: &Path, wert: &JsonWert) -> io::Result<()> {
        let mut zeile = Self::ZEILE.text(wert);
        zeile.push('\n');
        fs::OpenOptions::new().create(true).append(true).open(ziel)?.write_all(zeile.as_bytes())
    }

    pub(crate) fn wert(self, aus: &mut String, wert: &JsonWert, ebene: usize) {
        match wert {
            JsonWert::Nichts => aus.push_str("null"),
            JsonWert::Wahrheit(wahr) => aus.push_str(if *wahr { "true" } else { "false" }),
            JsonWert::Ganz(ziffern) => aus.push_str(ziffern),
            JsonWert::Komma(zahl) => Self::komma(aus, *zahl),
            JsonWert::Text(text) => self.zeichenkette(aus, text),
            JsonWert::Liste(werte) => self.folge(aus, ['[', ']'], werte, ebene, |schreiber, aus, wert, ebene| schreiber.wert(aus, wert, ebene)),
            JsonWert::Tafel(paare) => self.folge(aus, ['{', '}'], paare, ebene, |schreiber, aus, (name, wert), ebene| {
                schreiber.zeichenkette(aus, name);
                aus.push_str(": ");
                schreiber.wert(aus, wert, ebene);
            }),
        }
    }

    pub(crate) fn folge<T>(self, aus: &mut String, klammern: [char; 2], teile: &[T], ebene: usize, teil: impl Fn(Self, &mut String, &T, usize)) {
        aus.push(klammern[0]);
        if !teile.is_empty() {
            for (stelle, eintrag) in teile.iter().enumerate() {
                if stelle > 0 {
                    aus.push_str(if self.einzug.is_some() { "," } else { ", " });
                }
                self.zeile(aus, ebene + 1);
                teil(self, aus, eintrag, ebene + 1);
            }
            self.zeile(aus, ebene);
        }
        aus.push(klammern[1]);
    }

    pub(crate) fn zeile(self, aus: &mut String, ebene: usize) {
        if let Some(breite) = self.einzug {
            aus.push('\n');
            aus.extend(std::iter::repeat_n(' ', breite.saturating_mul(ebene)));
        }
    }

    pub(crate) fn zeichenkette(self, aus: &mut String, text: &str) {
        aus.push('"');
        for zeichen in text.chars() {
            match zeichen {
                '"' => aus.push_str("\\\""),
                '\\' => aus.push_str("\\\\"),
                '\n' => aus.push_str("\\n"),
                '\r' => aus.push_str("\\r"),
                '\t' => aus.push_str("\\t"),
                '\u{8}' => aus.push_str("\\b"),
                '\u{c}' => aus.push_str("\\f"),
                ' '..='~' => aus.push(zeichen),
                _ if zeichen < ' ' || self.ascii => {
                    for einheit in zeichen.encode_utf16(&mut [0; 2]) {
                        let _ = write!(aus, "\\u{einheit:04x}");
                    }
                }
                _ => aus.push(zeichen),
            }
        }
        aus.push('"');
    }

    pub(crate) fn komma(aus: &mut String, zahl: f64) {
        if zahl.is_nan() {
            return aus.push_str("NaN");
        }
        if zahl.is_infinite() {
            return aus.push_str(if zahl > 0.0 { "Infinity" } else { "-Infinity" });
        }
        let kurz = format!("{zahl:e}");
        let stellen = kurz.split('e').next().map_or(1, |mantisse| mantisse.bytes().filter(u8::is_ascii_digit).count());
        let genau = format!("{:.*e}", stellen.saturating_sub(1), zahl);
        let wissenschaftlich = if genau.parse::<f64>().map(f64::to_bits) == Ok(zahl.to_bits()) { genau } else { kurz };
        let Some((mantisse, hoch)) = wissenschaftlich.split_once('e') else {
            return aus.push_str(&wissenschaftlich);
        };
        let Ok(hoch) = hoch.parse::<i32>() else {
            return aus.push_str(&wissenschaftlich);
        };
        if let Some(betrag) = mantisse.strip_prefix('-') {
            aus.push('-');
            return Self::ziffern(aus, betrag, hoch);
        }
        Self::ziffern(aus, mantisse, hoch);
    }

    pub(crate) fn ziffern(aus: &mut String, mantisse: &str, hoch: i32) {
        let ziffern: String = mantisse.chars().filter(char::is_ascii_digit).collect();
        let stellen = ziffern.len();
        match usize::try_from(hoch) {
            Ok(ganz) if hoch < Self::WECHSEL => match ziffern.split_at_checked(ganz + 1) {
                Some((vorn, hinten)) if !hinten.is_empty() => {
                    let _ = write!(aus, "{vorn}.{hinten}");
                }
                _ => {
                    aus.push_str(&ziffern);
                    aus.extend(std::iter::repeat_n('0', (ganz + 1).saturating_sub(stellen)));
                    aus.push_str(".0");
                }
            },
            Err(_) if hoch >= -4 => {
                aus.push_str("0.");
                aus.extend(std::iter::repeat_n('0', hoch.unsigned_abs() as usize - 1));
                aus.push_str(&ziffern);
            }
            _ => {
                let (erste, rest) = ziffern.split_at_checked(1).unwrap_or((&ziffern, ""));
                aus.push_str(erste);
                if !rest.is_empty() {
                    let _ = write!(aus, ".{rest}");
                }
                let _ = write!(aus, "e{}{:02}", if hoch < 0 { '-' } else { '+' }, hoch.unsigned_abs());
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Netz {
    pub(crate) breite: u8,
    pub(crate) zahl: u128,
    pub(crate) laenge: u8,
}

impl Netz {
    pub(crate) const V4: u8 = 32;
    pub(crate) const V6: u8 = 128;
    pub(crate) const GRUPPEN: usize = 8;
    pub(crate) const ZEICHEN_V6: usize = 45;

    pub(crate) fn adresse(text: &str) -> Option<Self> {
        Self::v4(text).map(|zahl| Self::neu(Self::V4, u128::from(zahl), Self::V4)).or_else(|| Self::v6_adresse(text).map(|zahl| Self::neu(Self::V6, zahl, Self::V6)))
    }

    pub(crate) fn cidr(text: &str) -> Option<Self> {
        let mut teile = text.split('/');
        let adresse = teile.next()?;
        let maske = teile.next();
        if teile.next().is_some() {
            return None;
        }
        Self::v4(adresse)
            .and_then(|zahl| Some(Self::neu(Self::V4, u128::from(zahl), maske.map_or(Some(Self::V4), |maske| Self::praefix(maske, Self::V4).or_else(|| Self::v4_maske(maske)))?)))
            .or_else(|| Some(Self::neu(Self::V6, Self::v6_adresse(adresse)?, maske.map_or(Some(Self::V6), |maske| Self::praefix(maske, Self::V6))?)))
    }

    pub(crate) fn neu(breite: u8, zahl: u128, laenge: u8) -> Self {
        let netz = Self { breite, zahl: 0, laenge: laenge.min(breite) };
        Self { zahl: zahl & netz.maske(), ..netz }
    }

    pub(crate) fn maske(&self) -> u128 {
        let alle = u128::MAX.checked_shr(u32::from(Self::V6.saturating_sub(self.breite))).unwrap_or(0);
        u128::MAX.checked_shl(u32::from(self.breite.saturating_sub(self.laenge))).unwrap_or(0) & alle
    }

    pub(crate) fn v4_text(&self) -> Option<String> {
        let zahl = u32::try_from(self.zahl).ok().filter(|_| self.breite == Self::V4)?;
        let [a, b, c, d] = zahl.to_be_bytes();
        Some(format!("{a}.{b}.{c}.{d}/{}", self.laenge))
    }

    pub(crate) fn enthaelt(&self, adresse: &Self) -> bool {
        self.breite == adresse.breite && adresse.zahl & self.maske() == self.zahl
    }

    pub(crate) fn v4(text: &str) -> Option<u32> {
        let mut zahl = 0_u32;
        let mut anzahl = 0;
        for oktett in text.split('.') {
            anzahl += 1;
            if anzahl > 4 || oktett.is_empty() || oktett.len() > 3 || !oktett.bytes().all(|byte| byte.is_ascii_digit()) || (oktett.len() > 1 && oktett.starts_with('0')) {
                return None;
            }
            let wert: u8 = oktett.parse().ok()?;
            zahl = (zahl << 8) | u32::from(wert);
        }
        (anzahl == 4).then_some(zahl)
    }

    pub(crate) fn v6_adresse(text: &str) -> Option<u128> {
        if text.contains('/') {
            return None;
        }
        match text.split_once('%') {
            None => Self::v6(text),
            Some((adresse, bereich)) if !bereich.is_empty() && !bereich.contains('%') => Self::v6(adresse),
            Some(_) => None,
        }
    }

    pub(crate) fn v6(text: &str) -> Option<u128> {
        if text.is_empty() || text.chars().count() > Self::ZEICHEN_V6 {
            return None;
        }
        let stuecke: Vec<&str> = text.split(':').collect();
        if stuecke.len() < 3 {
            return None;
        }
        let (vorn, v4) = match stuecke.split_last() {
            Some((letztes, vorn)) if letztes.contains('.') => (vorn, Some(Self::v4(letztes)?)),
            _ => (stuecke.as_slice(), None),
        };
        let mut teile = vorn.iter().map(|stueck| Self::gruppe(stueck)).collect::<Option<Vec<Option<u16>>>>()?;
        if let Some(v4) = v4 {
            teile.extend([Some((v4 >> 16) as u16), Some((v4 & 0xFFFF) as u16)]);
        }
        let anzahl = teile.len();
        if anzahl > Self::GRUPPEN + 1 {
            return None;
        }
        let mut luecken = (1..anzahl - 1).filter(|&stelle| teile[stelle].is_none());
        let luecke = luecken.next();
        if luecken.next().is_some() {
            return None;
        }
        let (hoch, tief) = match luecke {
            Some(stelle) => {
                let hoch = if teile[0].is_none() { stelle - 1 } else { stelle };
                let tief = if teile[anzahl - 1].is_none() { anzahl - stelle - 2 } else { anzahl - stelle - 1 };
                if (teile[0].is_none() && hoch != 0) || (teile[anzahl - 1].is_none() && tief != 0) || hoch + tief >= Self::GRUPPEN {
                    return None;
                }
                (hoch, tief)
            }
            None if anzahl != Self::GRUPPEN || teile[0].is_none() || teile[anzahl - 1].is_none() => return None,
            None => (anzahl, 0),
        };
        let mut zahl = 0_u128;
        for teil in teile[..hoch].iter().chain(std::iter::repeat_n(&Some(0), Self::GRUPPEN - hoch - tief)).chain(&teile[anzahl - tief..]) {
            zahl = (zahl << 16) | u128::from((*teil)?);
        }
        Some(zahl)
    }

    pub(crate) fn gruppe(text: &str) -> Option<Option<u16>> {
        match text.len() {
            0 => Some(None),
            1..=4 if text.bytes().all(|byte| byte.is_ascii_hexdigit()) => u16::from_str_radix(text, 16).ok().map(Some),
            _ => None,
        }
    }

    pub(crate) fn praefix(text: &str, breite: u8) -> Option<u8> {
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let ziffern = text.trim_start_matches('0');
        if ziffern.len() > 3 {
            return None;
        }
        let wert: u16 = if ziffern.is_empty() { 0 } else { ziffern.parse().ok()? };
        u8::try_from(wert).ok().filter(|&laenge| laenge <= breite)
    }

    pub(crate) fn v4_maske(text: &str) -> Option<u8> {
        let zahl = Self::v4(text)?;
        [zahl, !zahl].into_iter().find(|maske| maske.leading_ones() + maske.trailing_zeros() == u32::from(Self::V4)).and_then(|maske| u8::try_from(maske.leading_ones()).ok())
    }
}

pub(crate) struct Einstellungen {
    pub(crate) werte: Vec<(String, JsonWert)>,
}

impl Part for Einstellungen {
    type Level = Tier<1>;
    const NAME: &'static str = "Einstellungen";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Die Adresse ist eine IP-Adresse", holds: |einstellungen| matches!(einstellungen.wert("adresse"), Some(JsonWert::Text(text)) if Netz::adresse(text).is_some()) },
        Rule {
            text: "Die Netze sind gültige Netze",
            holds: |einstellungen| matches!(einstellungen.wert("netze"), Some(JsonWert::Liste(netze)) if !netze.is_empty() && netze.iter().all(|netz| matches!(netz, JsonWert::Text(text) if Netz::cidr(text).is_some()))),
        },
        Rule { text: "Die öffentliche Adresse ist eine https-Adresse ohne Pfad", holds: |einstellungen| einstellungen.leer_oder("oeffentlich", |text| Einstellungen::herkunft(text).is_some()) },
        Rule { text: "Die Proxy-Adresse ist eine IP-Adresse", holds: |einstellungen| einstellungen.leer_oder("proxy", |text| text.parse::<IpAddr>().is_ok()) },
        Rule { text: "Die Relying-Party-ID ist ein Rechnername", holds: |einstellungen| einstellungen.leer_oder("rp_id", |text| Einstellungen::rechnername(&text.to_ascii_lowercase()).is_some()) },
    ];
}

impl Foundation for Einstellungen {}

impl Einstellungen {
    pub(crate) const ADRESSE: &'static str = "127.0.0.1";
    pub(crate) const NETZE: &'static [&'static str] = &["127.0.0.0/8"];
    pub(crate) const AUTOR: &'static str = "Werft";
    pub(crate) const MAIL: &'static str = "werft@localhost";
    pub(crate) const STARTPAKET: &'static str = "https://github.com/LEVOGNE/Startpaket.git";
    pub(crate) const RECHNER: usize = 253;
    pub(crate) const TEIL: usize = 63;
    pub(crate) const HTTPS: u16 = 443;

    pub(crate) fn standard() -> Self {
        let text = |wert: &str| JsonWert::Text(wert.to_owned());
        let werte = [
            ("adresse", text(Self::ADRESSE)),
            ("netze", JsonWert::Liste(Self::NETZE.iter().map(|netz| text(netz)).collect())),
            ("autor", text(Self::AUTOR)),
            ("mail", text(Self::MAIL)),
            ("dienste", JsonWert::Liste(Vec::new())),
            ("gesperrt", JsonWert::Liste(Vec::new())),
            ("startpaket", text(Self::STARTPAKET)),
        ];
        Self { werte: werte.into_iter().map(|(name, wert)| (name.to_owned(), wert)).collect() }
    }

    pub(crate) fn laden() -> Self {
        Self::lesen(Ort::fest(Ort::EINSTELLUNGEN))
    }

    pub(crate) fn lesen(datei: &Path) -> Self {
        let mut einstellungen = Self::standard();
        match fs::read(datei) {
            Ok(roh) => match JsonLeser::lesen(&roh) {
                Ok(JsonWert::Tafel(paare)) => einstellungen.mischen(paare),
                Ok(_) => Self::log("keine_tafel", &[("datei", &datei.to_string_lossy())]),
                Err(fehler) => Self::log("unlesbar", &[("datei", &datei.to_string_lossy()), ("grund", &fehler)]),
            },
            Err(fehler) if fehler.kind() == io::ErrorKind::NotFound => {}
            Err(fehler) => Self::log("unlesbar", &[("datei", &datei.to_string_lossy()), ("grund", &fehler.to_string())]),
        }
        let gebrochen = einstellungen.broken();
        if gebrochen.is_empty() {
            return einstellungen;
        }
        Self::log("zurueckgefallen", &[("datei", &datei.to_string_lossy()), ("regeln", &gebrochen.join("; "))]);
        Self::standard()
    }

    pub(crate) fn mischen(&mut self, paare: Vec<(String, JsonWert)>) {
        for (name, wert) in paare {
            match self.werte.iter_mut().find(|(vorhanden, _)| *vorhanden == name) {
                Some(paar) => paar.1 = wert,
                None => self.werte.push((name, wert)),
            }
        }
    }

    pub(crate) fn wert(&self, schluessel: &str) -> Option<&JsonWert> {
        self.werte.iter().find(|(name, _)| name == schluessel).map(|(_, wert)| wert)
    }

    pub(crate) fn im_netz(&self, adresse: &str) -> bool {
        let Some(adresse) = Netz::adresse(adresse) else { return false };
        matches!(self.wert("netze"), Some(JsonWert::Liste(netze)) if netze.iter().any(|netz| matches!(netz, JsonWert::Text(text) if Netz::cidr(text).is_some_and(|netz| netz.enthaelt(&adresse)))))
    }

    pub(crate) fn json(&self) -> JsonWert {
        JsonWert::Tafel(self.werte.clone())
    }

    pub(crate) fn leer_oder(&self, schluessel: &str, gueltig: impl Fn(&str) -> bool) -> bool {
        match self.wert(schluessel) {
            None | Some(JsonWert::Nichts) => true,
            Some(JsonWert::Text(text)) => text.trim().is_empty() || gueltig(text.trim()),
            Some(_) => false,
        }
    }

    pub(crate) fn oeffentlich(&self) -> Option<String> {
        match self.wert("oeffentlich") {
            Some(JsonWert::Text(text)) => Self::herkunft(text.trim()),
            _ => None,
        }
    }

    pub(crate) fn rp_id(&self) -> Option<String> {
        match self.wert("rp_id") {
            Some(JsonWert::Text(text)) => Self::rechnername(&text.trim().to_ascii_lowercase()),
            _ => None,
        }
    }

    pub(crate) fn proxy(&self) -> Option<IpAddr> {
        match self.wert("proxy") {
            Some(JsonWert::Text(text)) => text.trim().parse().ok(),
            _ => None,
        }
    }

    pub(crate) fn herkunft(text: &str) -> Option<String> {
        let text = text.to_ascii_lowercase();
        let rest = text.strip_prefix("https://")?;
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let (host, port) = match rest.strip_prefix('[') {
            Some(klammer) => {
                let (adresse, danach) = klammer.split_once(']')?;
                let adresse: Ipv6Addr = adresse.parse().ok()?;
                (format!("[{adresse}]"), Self::anschluss(danach.strip_prefix(':'), danach.is_empty())?)
            }
            None => match rest.split_once(':') {
                Some((host, port)) => (Self::rechnername(host)?, Self::anschluss(Some(port), false)?),
                None => (Self::rechnername(rest)?, None),
            },
        };
        Some(match port {
            Some(port) => format!("https://{host}:{port}"),
            None => format!("https://{host}"),
        })
    }

    pub(crate) fn rechnername(text: &str) -> Option<String> {
        let gut = !text.is_empty()
            && text.len() <= Self::RECHNER
            && text.split('.').all(|teil| {
                (1..=Self::TEIL).contains(&teil.len()) && !teil.starts_with('-') && !teil.ends_with('-') && teil.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            });
        gut.then(|| text.to_owned())
    }

    pub(crate) fn anschluss(text: Option<&str>, ohne: bool) -> Option<Option<u16>> {
        match text {
            None if ohne => Some(None),
            None => None,
            Some(text) if text.is_empty() || text.len() > 5 || !text.bytes().all(|byte| byte.is_ascii_digit()) => None,
            Some(text) => text.parse::<u16>().ok().filter(|&port| port != 0).map(|port| Some(port).filter(|&port| port != Self::HTTPS)),
        }
    }
}

pub(crate) struct Ausgabe {
    pub(crate) code: i32,
    pub(crate) aus: String,
    pub(crate) fehler: String,
}

#[derive(Debug)]
pub(crate) enum Fehlschlag {
    Start { kopf: String, grund: String },
    Zeit { kopf: String, wo: String, sekunden: u64 },
    Code { kopf: String, meldung: String },
    Ordner { wo: String, grund: String },
}

impl std::fmt::Display for Fehlschlag {
    fn fmt(&self, ziel: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Start { kopf, grund } => write!(ziel, "{kopf} ließ sich nicht starten: {grund}"),
            Self::Zeit { kopf, wo, sekunden } => write!(ziel, "{kopf} in {wo}: Zeitlimit {sekunden} s überschritten"),
            Self::Code { kopf, meldung } => write!(ziel, "{kopf} scheiterte: {meldung}"),
            Self::Ordner { wo, grund } => write!(ziel, "{wo} ließ sich nicht anlegen: {grund}"),
        }
    }
}

pub(crate) trait Prozess: Foundation {
    fn starten(&self, befehl: &Befehl) -> Result<Ausgabe, Fehlschlag>;

    fn stroemen(&self, befehl: &Befehl, zeile: &mut dyn FnMut(&str)) -> Result<Ausgabe, Fehlschlag> {
        let ausgabe = self.starten(befehl)?;
        ausgabe.aus.lines().for_each(&mut *zeile);
        Ok(ausgabe)
    }
}

pub(crate) struct Befehl {
    pub(crate) argumente: Vec<OsString>,
    pub(crate) ordner: Option<PathBuf>,
    pub(crate) umgebung: Option<Vec<(OsString, OsString)>>,
    pub(crate) eingabe: Option<String>,
    pub(crate) zeit: Duration,
}

impl Part for Befehl {
    type Level = Tier<1>;
    const NAME: &'static str = "Befehl";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Ein Programm ist angegeben", holds: |befehl| befehl.argumente.first().is_some_and(|programm| !programm.is_empty()) },
        Rule { text: "Die Zeitgrenze ist größer als null", holds: |befehl| !befehl.zeit.is_zero() },
    ];
}

impl Foundation for Befehl {}

impl Befehl {
    pub(crate) const ZEIT: Duration = Duration::from_secs(600);
    pub(crate) const KOPF: usize = 3;
    pub(crate) const MELDUNG: usize = 1500;

    pub(crate) fn neu<T: Into<OsString>>(argumente: impl IntoIterator<Item = T>) -> Self {
        Self { argumente: argumente.into_iter().map(Into::into).collect(), ordner: None, umgebung: None, eingabe: None, zeit: Self::ZEIT }
    }

    pub(crate) fn im(mut self, ordner: impl Into<PathBuf>) -> Self {
        self.ordner = Some(ordner.into());
        self
    }

    pub(crate) fn mit_umgebung(mut self, umgebung: Vec<(OsString, OsString)>) -> Self {
        self.umgebung = Some(umgebung);
        self
    }

    pub(crate) fn mit_eingabe(mut self, eingabe: Option<&str>) -> Self {
        self.eingabe = eingabe.map(str::to_string);
        self
    }

    pub(crate) fn mit_zeit(mut self, zeit: Duration) -> Self {
        self.zeit = zeit;
        self
    }

    pub(crate) fn kopf(&self) -> String {
        self.argumente.iter().take(Self::KOPF).map(|teil| teil.to_string_lossy()).collect::<Vec<_>>().join(" ")
    }

    pub(crate) fn wo(&self) -> String {
        self.ordner.as_ref().map_or_else(|| ".".to_string(), |ordner| ordner.to_string_lossy().into_owned())
    }

    pub(crate) fn ende(text: &str) -> String {
        let text = text.trim();
        let zahl = text.chars().count();
        text.chars().skip(zahl.saturating_sub(Self::MELDUNG)).collect()
    }

    pub(crate) fn ersetzen(&self) -> Fehlschlag {
        use std::os::unix::process::CommandExt as _;
        let gebrochen = self.broken();
        let start = |grund: String| Fehlschlag::Start { kopf: self.kopf(), grund };
        let Some((programm, argumente)) = self.argumente.split_first().filter(|_| gebrochen.is_empty()) else { return start(gebrochen.join("; ")) };
        let mut aufruf = std::process::Command::new(programm);
        aufruf.args(argumente);
        if let Some(ordner) = &self.ordner {
            aufruf.current_dir(ordner);
        }
        if let Some(umgebung) = &self.umgebung {
            aufruf.env_clear().envs(umgebung.iter().map(|(name, wert)| (name, wert)));
        }
        Self::log(&self.kopf(), &[("wo", &self.wo()), ("ergebnis", "Prozess wird ersetzt")]);
        let fehlschlag = start(aufruf.exec().to_string());
        Self::log(&self.kopf(), &[("wo", &self.wo()), ("ergebnis", &fehlschlag.to_string())]);
        fehlschlag
    }

    pub(crate) fn ausfuehren(&self, prozess: &impl Prozess) -> Result<String, Fehlschlag> {
        let ausgabe = self.roh(prozess)?;
        self.pruefen(&ausgabe)?;
        Ok(ausgabe.aus.trim().to_string())
    }

    pub(crate) fn pruefen(&self, ausgabe: &Ausgabe) -> Result<(), Fehlschlag> {
        if ausgabe.code == 0 {
            return Ok(());
        }
        let meldung = if ausgabe.fehler.is_empty() { &ausgabe.aus } else { &ausgabe.fehler };
        Err(Fehlschlag::Code { kopf: self.kopf(), meldung: Self::ende(meldung) })
    }

    pub(crate) fn roh(&self, prozess: &impl Prozess) -> Result<Ausgabe, Fehlschlag> {
        self.gefuehrt(|| prozess.starten(self))
    }

    pub(crate) fn strom(&self, prozess: &impl Prozess, zeile: &mut dyn FnMut(&str)) -> Result<Ausgabe, Fehlschlag> {
        self.gefuehrt(|| prozess.stroemen(self, zeile))
    }

    pub(crate) fn gefuehrt(&self, lauf: impl FnOnce() -> Result<Ausgabe, Fehlschlag>) -> Result<Ausgabe, Fehlschlag> {
        let gebrochen = self.broken();
        if !gebrochen.is_empty() {
            let fehlschlag = Fehlschlag::Start { kopf: self.kopf(), grund: gebrochen.join("; ") };
            Self::log(&self.kopf(), &[("wo", &self.wo()), ("dauer", "0.0 s"), ("ergebnis", &fehlschlag.to_string())]);
            return Err(fehlschlag);
        }
        let beginn = Instant::now();
        let ergebnis = lauf();
        let dauer = format!("{:.1} s", beginn.elapsed().as_secs_f64());
        let bericht = match &ergebnis {
            Ok(ausgabe) => format!("Code {}", ausgabe.code),
            Err(fehlschlag) => fehlschlag.to_string(),
        };
        Self::log(&self.kopf(), &[("wo", &self.wo()), ("dauer", &dauer), ("ergebnis", &bericht)]);
        ergebnis
    }
}

#[derive(Clone)]
pub(crate) struct Prozesse;

impl Prozesse {
    pub(crate) const TAKT: Duration = Duration::from_millis(50);

    pub(crate) fn lesen(mut rohr: impl io::Read + Send + 'static) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut roh = Vec::new();
            let _ = rohr.read_to_end(&mut roh);
            String::from_utf8_lossy(&roh).into_owned()
        })
    }

    pub(crate) fn code(status: std::process::ExitStatus) -> i32 {
        use std::os::unix::process::ExitStatusExt as _;
        status.code().or_else(|| status.signal().map(|signal| -signal)).unwrap_or(-1)
    }

    pub(crate) fn abbrechen(kind: &mut std::process::Child) {
        let _ = kind.kill();
        let _ = kind.wait();
    }

    pub(crate) const GNADENFRIST: Duration = Duration::from_secs(2);
    pub(crate) const ABWARTEN: Duration = Duration::from_secs(10);
    pub(crate) const NACHLESEN: Duration = Duration::from_secs(15);

    pub(crate) fn vorbereiten(befehl: &Befehl) -> Result<std::process::Command, Fehlschlag> {
        let (programm, argumente) = befehl.argumente.split_first().ok_or_else(|| Fehlschlag::Start { kopf: befehl.kopf(), grund: "kein Programm".to_string() })?;
        let mut aufruf = std::process::Command::new(programm);
        aufruf.args(argumente);
        if let Some(ordner) = &befehl.ordner {
            aufruf.current_dir(ordner);
        }
        if let Some(umgebung) = &befehl.umgebung {
            aufruf.env_clear().envs(umgebung.iter().map(|(name, wert)| (name, wert)));
        }
        Ok(aufruf)
    }

    pub(crate) fn gruppe_beenden(kind: &mut std::process::Child) {
        let gruppe = format!("-{}", kind.id());
        let senden = |signal: &str| Befehl::neu(["kill", signal, "--", &gruppe]).mit_zeit(Self::ABWARTEN).roh(&Prozesse).is_ok_and(|ausgabe| ausgabe.code == 0);
        if senden("-TERM") {
            std::thread::sleep(Self::GNADENFRIST);
            senden("-KILL");
        }
        let ende = Instant::now() + Self::ABWARTEN;
        while matches!(kind.try_wait(), Ok(None)) && Instant::now() < ende {
            std::thread::sleep(Self::TAKT);
        }
    }

    pub(crate) fn zeilen(rohr: impl io::Read + Send + 'static, sender: std::sync::mpsc::Sender<String>) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let mut rohr = io::BufReader::new(rohr);
            let mut puffer = Vec::new();
            loop {
                puffer.clear();
                match rohr.read_until(b'\n', &mut puffer) {
                    Ok(0) | Err(_) => break,
                    Ok(_) if sender.send(String::from_utf8_lossy(&puffer).into_owned()).is_err() => break,
                    Ok(_) => {}
                }
            }
        })
    }
}

impl Prozess for Prozesse {
    fn stroemen(&self, befehl: &Befehl, zeile: &mut dyn FnMut(&str)) -> Result<Ausgabe, Fehlschlag> {
        use std::{os::unix::process::CommandExt as _, process::Stdio, sync::mpsc};
        let start = |grund: String| Fehlschlag::Start { kopf: befehl.kopf(), grund };
        let mut aufruf = Self::vorbereiten(befehl)?;
        aufruf.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).process_group(0);
        let mut kind = aufruf.spawn().map_err(|fehler| start(fehler.to_string()))?;
        let (sender, empfaenger) = mpsc::channel();
        let mut leser = kind.stdout.take().map(|rohr| Self::zeilen(rohr, sender));
        let ende = Instant::now() + befehl.zeit;
        let status = loop {
            match kind.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if Instant::now() >= ende => break None,
                Ok(None) => {}
                Err(grund) => {
                    Self::gruppe_beenden(&mut kind);
                    return Err(start(grund.to_string()));
                }
            }
            let warten = Self::TAKT.min(ende.saturating_duration_since(Instant::now()));
            match empfaenger.recv_timeout(warten) {
                Ok(text) => zeile(&text),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => std::thread::sleep(warten),
            }
        };
        Self::gruppe_beenden(&mut kind);
        let frist = Instant::now() + Self::NACHLESEN;
        let mut fertig = false;
        while !fertig {
            match empfaenger.recv_timeout(frist.saturating_duration_since(Instant::now())) {
                Ok(text) => zeile(&text),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    if let Some(leser) = leser.take() {
                        let _ = leser.join();
                    }
                    fertig = true;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => fertig = true,
            }
        }
        match status {
            Some(status) => Ok(Ausgabe { code: Self::code(status), aus: String::new(), fehler: String::new() }),
            None => Err(Fehlschlag::Zeit { kopf: befehl.kopf(), wo: befehl.wo(), sekunden: befehl.zeit.as_secs() }),
        }
    }

    fn starten(&self, befehl: &Befehl) -> Result<Ausgabe, Fehlschlag> {
        use std::process::Stdio;
        let start = |grund: String| Fehlschlag::Start { kopf: befehl.kopf(), grund };
        let mut aufruf = Self::vorbereiten(befehl)?;
        aufruf.stdin(if befehl.eingabe.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut kind = aufruf.spawn().map_err(|fehler| start(fehler.to_string()))?;
        let schreiber = kind.stdin.take().zip(befehl.eingabe.clone()).map(|(mut rohr, text)| {
            std::thread::spawn(move || {
                let _ = rohr.write_all(text.as_bytes());
            })
        });
        let aus = kind.stdout.take().map(Self::lesen);
        let fehler = kind.stderr.take().map(Self::lesen);
        let ende = Instant::now() + befehl.zeit;
        let mut takt = Duration::from_millis(1);
        let status = loop {
            match kind.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() >= ende => {
                    Self::abbrechen(&mut kind);
                    return Err(Fehlschlag::Zeit { kopf: befehl.kopf(), wo: befehl.wo(), sekunden: befehl.zeit.as_secs() });
                }
                Ok(None) => {
                    std::thread::sleep(takt.min(ende.saturating_duration_since(Instant::now())));
                    takt = (takt * 2).min(Self::TAKT);
                }
                Err(grund) => {
                    Self::abbrechen(&mut kind);
                    return Err(start(grund.to_string()));
                }
            }
        };
        if let Some(schreiber) = schreiber {
            let _ = schreiber.join();
        }
        let sammeln = |leser: Option<std::thread::JoinHandle<String>>| leser.and_then(|leser| leser.join().ok()).unwrap_or_default();
        Ok(Ausgabe { code: Self::code(status), aus: sammeln(aus), fehler: sammeln(fehler) })
    }
}

pub(crate) struct Git<P: Prozess = Prozesse> {
    pub(crate) ordner: PathBuf,
    pub(crate) umgebung: Vec<(OsString, OsString)>,
    pub(crate) quelle: String,
    pub(crate) prozess: P,
}

impl<P: Prozess> Part for Git<P> {
    type Level = Tier<1>;
    const NAME: &'static str = "Git";
}

impl<P: Prozess> Foundation for Git<P> {}

#[cfg_attr(not(test), expect(dead_code))]
impl Git {
    pub(crate) fn neu(ordner: impl Into<PathBuf>, schluessel: Option<&str>) -> Self {
        Self::mit(ordner, schluessel, Self::QUELLE, Prozesse)
    }
}

impl<P: Prozess> Git<P> {
    pub(crate) const QUELLE: &'static str = "https://github.com/";
    pub(crate) const KOPFZEILE: &'static str = "http.https://github.com/.extraheader";

    pub(crate) fn mit(ordner: impl Into<PathBuf>, schluessel: Option<&str>, quelle: &str, prozess: P) -> Self {
        let mut umgebung: Vec<(OsString, OsString)> = env::vars_os().collect();
        Self::setzen(&mut umgebung, "GIT_TERMINAL_PROMPT", "0");
        if let Some(schluessel) = schluessel.filter(|schluessel| !schluessel.is_empty()) {
            let anmeldung = Secret::base64(format!("x-access-token:{schluessel}").as_bytes());
            Log::verbergen(schluessel);
            Log::verbergen(&anmeldung);
            Self::setzen(&mut umgebung, "GIT_CONFIG_COUNT", "1");
            Self::setzen(&mut umgebung, "GIT_CONFIG_KEY_0", Self::KOPFZEILE);
            Self::setzen(&mut umgebung, "GIT_CONFIG_VALUE_0", &format!("AUTHORIZATION: basic {anmeldung}"));
        }
        Self { ordner: ordner.into(), umgebung, quelle: quelle.to_string(), prozess }
    }

    pub(crate) fn setzen(umgebung: &mut Vec<(OsString, OsString)>, name: &str, wert: &str) {
        match umgebung.iter_mut().find(|(bekannt, _)| bekannt == name) {
            Some((_, alt)) => *alt = wert.into(),
            None => umgebung.push((name.into(), wert.into())),
        }
    }

    pub(crate) fn befehl(&self, argumente: Vec<OsString>) -> Befehl {
        Befehl::neu(argumente).mit_umgebung(self.umgebung.clone())
    }

    pub(crate) fn aufruf(&self, argumente: &[&str], eingabe: Option<&str>) -> Result<String, Fehlschlag> {
        self.befehl(self.alle(argumente)).mit_eingabe(eingabe).ausfuehren(&self.prozess)
    }

    pub(crate) fn flicken(&self, argumente: &[&str]) -> Result<String, Fehlschlag> {
        let befehl = self.befehl(self.alle(argumente));
        let ausgabe = befehl.roh(&self.prozess)?;
        befehl.pruefen(&ausgabe)?;
        Ok(ausgabe.aus)
    }

    fn alle(&self, argumente: &[&str]) -> Vec<OsString> {
        let mut alle: Vec<OsString> = vec!["git".into(), "-C".into(), self.ordner.clone().into()];
        alle.extend(argumente.iter().map(OsString::from));
        alle
    }

    pub(crate) fn holen(&self, repo: &str, zweig: &str) -> Result<(), Fehlschlag> {
        if !self.ordner.join(".git").is_dir() {
            if let Some(eltern) = self.ordner.parent().filter(|eltern| !eltern.as_os_str().is_empty()) {
                fs::create_dir_all(eltern).map_err(|grund| Fehlschlag::Ordner { wo: eltern.to_string_lossy().into_owned(), grund: grund.to_string() })?;
            }
            let quelle = format!("{}{repo}.git", self.quelle);
            self.befehl(vec!["git".into(), "clone".into(), "--quiet".into(), quelle.into(), self.ordner.clone().into()]).ausfuehren(&self.prozess)?;
        }
        let ziel = format!("origin/{zweig}");
        self.aufruf(&["fetch", "--quiet", "--prune", "origin"], None)?;
        self.aufruf(&["checkout", "--quiet", "--detach", &ziel], None)?;
        self.aufruf(&["reset", "--quiet", "--hard", &ziel], None)?;
        self.aufruf(&["clean", "-fdq"], None)?;
        Ok(())
    }
}

pub(crate) struct Zertifikat<P: Prozess = Prozesse> {
    pub(crate) ordner: PathBuf,
    pub(crate) adresse: String,
    pub(crate) prozess: P,
}

impl<P: Prozess> Part for Zertifikat<P> {
    type Level = Tier<1>;
    const NAME: &'static str = "Zertifikat";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Der Ordner der Zertifikate ist angegeben", holds: |zertifikat| !zertifikat.ordner.as_os_str().is_empty() },
        Rule { text: "Die Adresse des Zertifikats ist eine IP-Adresse", holds: |zertifikat| Netz::adresse(&zertifikat.adresse).is_some() },
    ];
}

impl<P: Prozess> Foundation for Zertifikat<P> {}

impl Zertifikat {
    pub(crate) fn fuer(ort: &Ort) -> Self {
        let einstellungen = Einstellungen::laden();
        let adresse = match einstellungen.wert("adresse") {
            Some(JsonWert::Text(text)) => text.clone(),
            _ => Einstellungen::ADRESSE.to_string(),
        };
        Self::mit(ort.tls(), adresse, Prozesse)
    }
}

impl<P: Prozess> Zertifikat<P> {
    pub(crate) const TAGE: u32 = 397;
    pub(crate) const CA_TAGE: u32 = 3650;
    pub(crate) const ERNEUERN: u64 = 30 * 86_400;
    pub(crate) const ZEIT: Duration = Duration::from_secs(60);
    pub(crate) const PROTOKOLL: &'static [u8] = b"http/1.1";

    pub(crate) fn mit(ordner: impl Into<PathBuf>, adresse: impl Into<String>, prozess: P) -> Self {
        Self { ordner: ordner.into(), adresse: adresse.into(), prozess }
    }

    pub(crate) fn pfad(&self, name: &str) -> PathBuf {
        self.ordner.join(name)
    }

    pub(crate) fn text(&self, name: &str) -> String {
        self.pfad(name).to_string_lossy().into_owned()
    }

    pub(crate) fn openssl(&self, argumente: &[&str]) -> Result<Ausgabe, Fehlschlag> {
        Befehl::neu(std::iter::once("openssl").chain(argumente.iter().copied())).mit_zeit(Self::ZEIT).roh(&self.prozess)
    }

    pub(crate) fn openssl_gelingt(&self, argumente: &[&str]) -> Result<(), Fehlschlag> {
        let befehl = Befehl::neu(std::iter::once("openssl").chain(argumente.iter().copied())).mit_zeit(Self::ZEIT);
        befehl.ausfuehren(&self.prozess).map(|_| ())
    }

    pub(crate) fn datei(wo: &Path, grund: impl ToString) -> Fehlschlag {
        Fehlschlag::Ordner { wo: wo.to_string_lossy().into_owned(), grund: grund.to_string() }
    }

    pub(crate) fn gueltig(&self) -> Result<bool, Fehlschlag> {
        if !self.pfad("server.crt").is_file() {
            return Ok(false);
        }
        let frist = Self::ERNEUERN.to_string();
        Ok(self.openssl(&["x509", "-checkend", &frist, "-noout", "-in", &self.text("server.crt")])?.code == 0)
    }

    pub(crate) fn ordner_anlegen(&self) -> Result<(), Fehlschlag> {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new().recursive(true).mode(0o700).create(&self.ordner).map_err(|grund| Self::datei(&self.ordner, grund))
    }

    pub(crate) fn zertifizierungsstelle(&self) -> Result<(), Fehlschlag> {
        let schluessel = self.text("ca.key");
        self.openssl_gelingt(&["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", &schluessel])?;
        let tage = Self::CA_TAGE.to_string();
        self.openssl_gelingt(&[
            "req",
            "-x509",
            "-new",
            "-key",
            &schluessel,
            "-sha256",
            "-days",
            &tage,
            "-subj",
            "/CN=Werft CA/O=Werft",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-out",
            &self.text("ca.crt"),
        ])?;
        Self::log("zertifizierungsstelle", &[("wo", &self.ordner.to_string_lossy()), ("ergebnis", "eigene Zertifizierungsstelle angelegt")]);
        Ok(())
    }

    pub(crate) fn sicherstellen(&self) -> Result<bool, Fehlschlag> {
        let gebrochen = self.broken();
        if !gebrochen.is_empty() {
            return Err(Fehlschlag::Start { kopf: "openssl".into(), grund: gebrochen.join("; ") });
        }
        self.ordner_anlegen()?;
        if !self.pfad("ca.key").is_file() {
            self.zertifizierungsstelle()?;
        }
        if self.gueltig()? {
            return Ok(false);
        }
        let erweiterung = self.pfad("server.ext");
        let inhalt = format!("basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:{}\n", self.adresse);
        fs::write(&erweiterung, inhalt).map_err(|grund| Self::datei(&erweiterung, grund))?;
        let (schluessel, anfrage, zertifikat) = (self.text("server.key.neu"), self.text("server.csr"), self.text("server.crt.neu"));
        self.openssl_gelingt(&["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", &schluessel])?;
        self.openssl_gelingt(&["req", "-new", "-key", &schluessel, "-subj", &format!("/CN={}", self.adresse), "-out", &anfrage])?;
        let tage = Self::TAGE.to_string();
        self.openssl_gelingt(&[
            "x509",
            "-req",
            "-in",
            &anfrage,
            "-CA",
            &self.text("ca.crt"),
            "-CAkey",
            &self.text("ca.key"),
            "-CAcreateserial",
            "-days",
            &tage,
            "-sha256",
            "-extfile",
            &self.text("server.ext"),
            "-out",
            &zertifikat,
        ])?;
        for name in ["server.key", "server.crt"] {
            let neu = self.pfad(&format!("{name}.neu"));
            fs::set_permissions(&neu, fs::Permissions::from_mode(0o600)).map_err(|grund| Self::datei(&neu, grund))?;
            fs::rename(&neu, self.pfad(name)).map_err(|grund| Self::datei(&neu, grund))?;
        }
        Self::log("serverzertifikat", &[("wo", &self.text("server.crt")), ("ergebnis", "Serverzertifikat erneuert")]);
        Ok(true)
    }

    pub(crate) fn stempel(&self) -> io::Result<SystemTime> {
        fs::metadata(self.pfad("server.crt")).and_then(|daten| daten.modified())
    }

    pub(crate) fn konfiguration(&self) -> Result<tokio_rustls::rustls::ServerConfig, String> {
        use tokio_rustls::rustls::{
            ServerConfig,
            crypto::aws_lc_rs,
            pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
            version,
        };
        let (crt, key) = (self.pfad("server.crt"), self.pfad("server.key"));
        let kette =
            CertificateDer::pem_file_iter(&crt).map_err(|fehler| format!("{}: {fehler}", crt.display()))?.collect::<Result<Vec<_>, _>>().map_err(|fehler| format!("{}: {fehler}", crt.display()))?;
        if kette.is_empty() {
            return Err(format!("{}: kein Zertifikat enthalten", crt.display()));
        }
        let schluessel = PrivateKeyDer::from_pem_file(&key).map_err(|fehler| format!("{}: {fehler}", key.display()))?;
        let mut konfiguration = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&version::TLS13, &version::TLS12])
            .map_err(|fehler| fehler.to_string())?
            .with_no_client_auth()
            .with_single_cert(kette, schluessel)
            .map_err(|fehler| fehler.to_string())?;
        konfiguration.alpn_protocols = vec![Self::PROTOKOLL.to_vec()];
        Ok(konfiguration)
    }
}

pub(crate) struct Sprache {
    pub(crate) kennung: &'static str,
    pub(crate) titel: &'static str,
    pub(crate) marker: &'static [&'static str],
    pub(crate) hinweis: &'static str,
}

impl Sprache {
    pub(crate) const TAFEL: &'static [Sprache] = &[
        Sprache {
            kennung: "rust",
            titel: "Rust",
            marker: &["Cargo.toml"],
            hinweis: "Projektsprache: Rust. Arbeite nur mit rustup und cargo. Prüfe jede Änderung mit `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` und `cargo test`. Die Schichten sind Traits mit `Part` als Supertrait, der Compiler ist der erste Wächter. `unsafe`, Zeiger und FFI nur im Fundament, jede solche Stelle bekommt Miri-Tests über genau diesen Bereich. Leser, Decoder und Import bekommen Eigenschafts- und Fuzz-Tests über `Dice`. Keine Panics an Eingabegrenzen, Überläufe bewusst behandeln. Halte dich an `TESTPLAN.md` und die Teststeuerung des Projekts. Veröffentlicht auf crates.io wird nur vom Tower.",
        },
        Sprache {
            kennung: "python",
            titel: "Python",
            marker: &["pyproject.toml", "main.py"],
            hinweis: "Projektsprache: Python. Arbeite nur mit uv (`pyproject.toml`, `uv.lock`, `.venv`), nie mit pip, pyenv oder conda. Prüfe mit `uv run python -m unittest` und `pyright`. Alles ist eine Klasse mit genau einer Schicht unter `Part`, fremdes Erbe als Mehrfacherbe (`class Problem(Foundation, Exception)`). Server nach Weg 1 des Startpakets (`server-python`: FastAPI und SQLite, Sicherheit, CSRF, Migrationen). Leser und Import bekommen Fuzz- und Eigenschaftstests über `Dice`.",
        },
        Sprache {
            kennung: "javascript",
            titel: "Vanilla JS",
            marker: &["package.json", "static/app.js", "app.js"],
            hinweis: "Projektsprache: Vanilla JavaScript. Die Oberfläche beginnt mit den Dateien aus `starter/` und wird erweitert, nie neu geschrieben: eine `app.js`, eine `styles.css`, eine `index.html`, nur eigene Klassen, kein Fremdcode, kein CDN, kein Browser-Standard. Paketmanager nur pnpm. Prüfe mit `node --test`, `node tests/ordnung.test.mjs` und bei TypeScript `tsc --noEmit`. Oberflächen-Tests laufen auf dem Tower nur headless mit Playwright, nie mit sichtbarem Fenster.",
        },
    ];

    pub(crate) fn gehoert(&self, ordner: &Path) -> bool {
        self.marker.iter().any(|datei| ordner.join(datei).is_file())
    }

    pub(crate) fn alle(ordner: &Path) -> Vec<&'static Sprache> {
        Self::TAFEL.iter().filter(|sprache| sprache.gehoert(ordner)).collect()
    }

    pub(crate) fn erkennen(ordner: &Path) -> Option<&'static Sprache> {
        Self::alle(ordner).into_iter().next()
    }

    pub(crate) fn sicht(ordner: &Path) -> Option<JsonWert> {
        Self::erkennen(ordner).map(|sprache| JsonWert::Tafel(vec![("kennung".into(), JsonWert::Text(sprache.kennung.into())), ("titel".into(), JsonWert::Text(sprache.titel.into()))]))
    }

    pub(crate) fn vorspann(ordner: &Path) -> String {
        Self::erkennen(ordner).map_or_else(String::new, |sprache| format!("{}\n\n", sprache.hinweis))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Gesuch {
    pub(crate) methode: String,
    pub(crate) adresse: String,
    pub(crate) kopf: Vec<(String, String)>,
    pub(crate) inhalt: Option<Vec<u8>>,
    pub(crate) zeit: Duration,
}

impl Part for Gesuch {
    type Level = Tier<1>;
    const NAME: &'static str = "Gesuch";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Die Methode ist ein HTTP-Wort in Großbuchstaben", holds: |gesuch| !gesuch.methode.is_empty() && gesuch.methode.bytes().all(|zeichen| zeichen.is_ascii_uppercase()) },
        Rule {
            text: "Die Adresse beginnt mit https:// oder zielt mit http:// auf einen Port dieses Rechners",
            holds: |gesuch| (gesuch.adresse.starts_with("https://") && gesuch.adresse.len() > "https://".len()) || Gesuch::lokal(&gesuch.adresse),
        },
        Rule { text: "Die Zeitgrenze ist größer als null", holds: |gesuch| !gesuch.zeit.is_zero() },
    ];
}

impl Foundation for Gesuch {}

#[cfg_attr(not(test), expect(dead_code))]
impl Gesuch {
    pub(crate) const LOKAL: &'static str = "http://127.0.0.1:";
    pub(crate) const PORTSTELLEN: usize = 5;

    pub(crate) fn lokal(adresse: &str) -> bool {
        let Some(rest) = adresse.strip_prefix(Self::LOKAL) else { return false };
        let port = rest.split_once('/').map_or(rest, |(port, _)| port);
        (1..=Self::PORTSTELLEN).contains(&port.len()) && port.bytes().all(|zeichen| zeichen.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|port| port > 0)
    }

    pub(crate) fn neu(methode: &str, adresse: impl Into<String>, zeit: Duration) -> Self {
        Self { methode: methode.to_string(), adresse: adresse.into(), kopf: Vec::new(), inhalt: None, zeit }
    }

    pub(crate) fn mit_kopf(mut self, name: &str, wert: &str) -> Self {
        self.kopf.push((name.to_string(), wert.to_string()));
        self
    }

    pub(crate) fn mit_inhalt(mut self, inhalt: Vec<u8>) -> Self {
        self.inhalt = Some(inhalt);
        self
    }

    pub(crate) fn kopfwert(&self, name: &str) -> Option<&str> {
        self.kopf.iter().find(|(bekannt, _)| bekannt.eq_ignore_ascii_case(name)).map(|(_, wert)| wert.as_str())
    }

    pub(crate) fn wo(&self) -> String {
        format!("{} {}", self.methode, self.adresse)
    }

    pub(crate) fn schicken(&self, anfrage: &impl Anfrage) -> Result<Antwort, Netzfehler> {
        let gebrochen = self.broken();
        if !gebrochen.is_empty() {
            let fehler = Netzfehler::Verbindung { wo: self.wo(), grund: gebrochen.join("; ") };
            Self::log("anfrage", &[("wo", &self.wo()), ("dauer", "0.0 s"), ("ergebnis", &fehler.to_string())]);
            return Err(fehler);
        }
        let beginn = Instant::now();
        let ergebnis = anfrage.senden(self);
        let dauer = format!("{:.1} s", beginn.elapsed().as_secs_f64());
        let bericht = match &ergebnis {
            Ok(antwort) => format!("Code {} mit {} Bytes", antwort.code, antwort.inhalt.len()),
            Err(fehler) => fehler.to_string(),
        };
        Self::log("anfrage", &[("wo", &self.wo()), ("dauer", &dauer), ("ergebnis", &bericht)]);
        ergebnis
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Antwort {
    pub(crate) code: u16,
    pub(crate) inhalt: Vec<u8>,
}

impl Antwort {
    pub(crate) fn erfolg(&self) -> bool {
        (200..300).contains(&self.code)
    }
}

#[derive(Clone, Debug)]
pub(crate) enum Netzfehler {
    Verbindung { wo: String, grund: String },
    Code { kopf: String, code: u16, text: String },
    Inhalt { kopf: String, grund: String },
}

impl std::fmt::Display for Netzfehler {
    fn fmt(&self, ziel: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Verbindung { wo, grund } => write!(ziel, "{wo}: nicht erreichbar: {grund}"),
            Self::Code { kopf, code, text } => write!(ziel, "{kopf}: {code} {text}"),
            Self::Inhalt { kopf, grund } => write!(ziel, "{kopf}: Antwort ist kein JSON: {grund}"),
        }
    }
}

pub(crate) trait Anfrage: Foundation {
    fn senden(&self, gesuch: &Gesuch) -> Result<Antwort, Netzfehler>;
}

#[derive(Clone)]
pub(crate) struct Https;

impl Https {
    pub(crate) const GRENZE: u64 = 16 * 1024 * 1024;
}

impl Anfrage for Https {
    fn senden(&self, gesuch: &Gesuch) -> Result<Antwort, Netzfehler> {
        Self::schicken(gesuch, true)
    }
}

impl Https {
    pub(crate) fn schicken(gesuch: &Gesuch, pruefen: bool) -> Result<Antwort, Netzfehler> {
        let fehler = |grund: String| Netzfehler::Verbindung { wo: gesuch.wo(), grund };
        let tls = ureq::tls::TlsConfig::builder().disable_verification(!pruefen).build();
        let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(gesuch.zeit)).http_status_as_error(false).tls_config(tls).build().into();
        let mut bau = ureq::http::Request::builder().method(gesuch.methode.as_str()).uri(gesuch.adresse.as_str());
        for (name, wert) in &gesuch.kopf {
            bau = bau.header(name.as_str(), wert.as_str());
        }
        let antwort = match &gesuch.inhalt {
            Some(inhalt) => bau.body(inhalt.as_slice()).map_err(|grund| fehler(grund.to_string())).and_then(|anfrage| agent.run(anfrage).map_err(|grund| fehler(grund.to_string()))),
            None => bau.body(()).map_err(|grund| fehler(grund.to_string())).and_then(|anfrage| agent.run(anfrage).map_err(|grund| fehler(grund.to_string()))),
        }?;
        let code = antwort.status().as_u16();
        let inhalt = antwort.into_body().with_config().limit(Self::GRENZE).read_to_vec().map_err(|grund| fehler(grund.to_string()))?;
        Ok(Antwort { code, inhalt })
    }
}

pub(crate) struct Geteilt<A: Anfrage>(pub(crate) Arc<A>);

impl<A: Anfrage> Clone for Geteilt<A> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<A: Anfrage> Part for Geteilt<A> {
    type Level = Tier<1>;
    const NAME: &'static str = "Geteilt";
}

impl<A: Anfrage> Foundation for Geteilt<A> {}

impl<A: Anfrage> Anfrage for Geteilt<A> {
    fn senden(&self, gesuch: &Gesuch) -> Result<Antwort, Netzfehler> {
        self.0.senden(gesuch)
    }
}

pub(crate) struct GitHub<A: Anfrage = Https> {
    pub(crate) repo: String,
    pub(crate) schluessel: Option<String>,
    pub(crate) anfrage: A,
}

impl<A: Anfrage> Part for GitHub<A> {
    type Level = Tier<1>;
    const NAME: &'static str = "GitHub";
}

impl<A: Anfrage> Foundation for GitHub<A> {}

#[cfg_attr(not(test), expect(dead_code))]
impl GitHub {
    pub(crate) fn neu(repo: &str, schluessel: Option<&str>) -> Self {
        Self::mit(repo, schluessel, Https)
    }
}

impl<A: Anfrage> GitHub<A> {
    pub(crate) const API: &'static str = "https://api.github.com";
    pub(crate) const ZEIT: Duration = Duration::from_secs(30);
    pub(crate) const AUSZUG: usize = 300;

    pub(crate) fn mit(repo: &str, schluessel: Option<&str>, anfrage: A) -> Self {
        let schluessel = schluessel.filter(|schluessel| !schluessel.is_empty()).map(str::to_string);
        if let Some(schluessel) = &schluessel {
            Log::verbergen(schluessel);
        }
        Self { repo: repo.to_string(), schluessel, anfrage }
    }

    pub(crate) fn aufrufen(&self, methode: &str, pfad: &str, daten: Option<&JsonWert>, anmelden: bool) -> Result<JsonWert, Netzfehler> {
        self.konto(methode, &format!("/repos/{}{pfad}", self.repo), daten, anmelden)
    }

    pub(crate) fn konto(&self, methode: &str, pfad: &str, daten: Option<&JsonWert>, anmelden: bool) -> Result<JsonWert, Netzfehler> {
        self.gesuch(methode, pfad, daten, anmelden).schicken(&self.anfrage).and_then(|antwort| Self::antwort(methode, pfad, &antwort))
    }

    pub(crate) fn gesuch(&self, methode: &str, pfad: &str, daten: Option<&JsonWert>, anmelden: bool) -> Gesuch {
        let mut gesuch = Gesuch::neu(methode, format!("{}{pfad}", Self::API), Self::ZEIT)
            .mit_kopf("Accept", "application/vnd.github+json")
            .mit_kopf("User-Agent", "tower-freigabe")
            .mit_kopf("X-GitHub-Api-Version", "2022-11-28");
        if let Some(schluessel) = self.schluessel.as_deref().filter(|_| anmelden) {
            gesuch = gesuch.mit_kopf("Authorization", &format!("Bearer {schluessel}"));
        }
        if let Some(daten) = daten.filter(|daten| !matches!(daten, JsonWert::Nichts)) {
            gesuch = gesuch.mit_kopf("Content-Type", "application/json").mit_inhalt(JsonSchreiber::ANFRAGE.text(daten).into_bytes());
        }
        gesuch
    }

    pub(crate) fn antwort(methode: &str, pfad: &str, antwort: &Antwort) -> Result<JsonWert, Netzfehler> {
        let kopf = format!("GitHub {methode} {pfad}");
        if !antwort.erfolg() {
            let auszug = &antwort.inhalt[..antwort.inhalt.len().min(Self::AUSZUG)];
            return Err(Netzfehler::Code { kopf, code: antwort.code, text: String::from_utf8_lossy(auszug).into_owned() });
        }
        if antwort.inhalt.is_empty() {
            return Ok(JsonWert::Tafel(Vec::new()));
        }
        JsonLeser::lesen(&antwort.inhalt).map_err(|grund| Netzfehler::Inhalt { kopf, grund })
    }
}

pub(crate) trait Besitzer: Foundation {
    fn uebergeben(&self, pfad: &Path, benutzer: u32, gruppe: u32) -> io::Result<()>;
}

pub(crate) struct Chown;

impl Besitzer for Chown {
    fn uebergeben(&self, pfad: &Path, benutzer: u32, gruppe: u32) -> io::Result<()> {
        std::os::unix::fs::chown(pfad, Some(benutzer), Some(gruppe))
    }
}

#[derive(Clone)]
pub(crate) struct Lokal;

impl Anfrage for Lokal {
    fn senden(&self, gesuch: &Gesuch) -> Result<Antwort, Netzfehler> {
        if !gesuch.adresse.starts_with(Lokal::ADRESSE) {
            return Err(Netzfehler::Verbindung { wo: gesuch.wo(), grund: "Ohne Zertifikatsprüfung nur zu diesem Rechner".into() });
        }
        Https::schicken(gesuch, false)
    }
}

impl Lokal {
    pub(crate) const ADRESSE: &'static str = "https://127.0.0.1:";
}

pub(crate) struct Modelltafel {
    pub(crate) aufgabe: String,
}

impl Part for Modelltafel {
    type Level = Tier<1>;
    const NAME: &'static str = "Modelltafel";
    const RULES: &'static [Rule<Self>] = &[Rule { text: "Jede Aufgabe hat ein festes Modell", holds: |tafel| Modelltafel::AUFGABEN.iter().any(|(aufgabe, _)| *aufgabe == tafel.aufgabe) }];
}

impl Foundation for Modelltafel {}

impl Modelltafel {
    pub(crate) const AUFGABEN: &'static [(&'static str, &'static str)] = &[
        ("sichten", "haiku"),
        ("regelhelfer", "haiku"),
        ("chronik", "haiku"),
        ("meldung", "haiku"),
        ("gespraech", "sonnet"),
        ("einschaetzung", "sonnet"),
        ("moment", "sonnet"),
        ("moment_nachtrag", "haiku"),
        ("roadmap", "sonnet"),
        ("regeln", "sonnet"),
        ("reparatur", "sonnet"),
        ("reparatur_schwer", "opus"),
        ("planen", "opus"),
        ("bauen", "opus"),
        ("nacharbeit", "opus"),
    ];
    pub(crate) const MODELLE: &'static [&'static str] = &["haiku", "sonnet", "opus", "fable"];
    pub(crate) const LEITER: &'static [(&'static str, usize)] = &[("haiku", 1), ("sonnet", 3), ("opus", 2), ("fable", 1)];
    pub(crate) const DANACH: &'static str = "opus";
    pub(crate) const START: &'static [(&'static str, usize)] = &[("klein", 0), ("mittel", 1), ("groß", 1)];
    pub(crate) const FABLE_QUOTE: f64 = 5.0;
    pub(crate) const QUOTEN: &'static [(&'static str, i64)] = &[("haiku", 15), ("sonnet", 55), ("opus", 25), ("fable", 5)];

    pub(crate) fn bauer(versuche: i64, aufwand: &str, anteile: &[(String, f64)]) -> &'static str {
        let start = Self::START.iter().find(|(name, _)| *name == aufwand).map_or(1, |(_, stelle)| *stelle);
        let mut stufen = Self::LEITER.iter().skip(start).flat_map(|(modell, mal)| std::iter::repeat_n(*modell, *mal));
        let modell = usize::try_from(versuche).ok().and_then(|versuch| stufen.nth(versuch)).unwrap_or(Self::DANACH);
        let voll = anteile.iter().any(|(name, anteil)| name == "fable" && *anteil >= Self::FABLE_QUOTE);
        if modell == "fable" && voll { Self::DANACH } else { modell }
    }

    pub(crate) fn fuer(aufgabe: &str) -> Result<&'static str, String> {
        let gebrochen = Self { aufgabe: aufgabe.to_owned() }.broken();
        let modell = Self::AUFGABEN.iter().find(|(name, _)| *name == aufgabe).map(|(_, modell)| *modell).filter(|_| gebrochen.is_empty());
        modell.ok_or_else(|| format!("{}: {aufgabe}", gebrochen.join("; ")))
    }
}

pub(crate) struct KiFrage {
    pub(crate) modell: &'static str,
    pub(crate) runden: String,
    pub(crate) auftrag: String,
    pub(crate) ordner: PathBuf,
    pub(crate) werkzeuge: String,
    pub(crate) verboten: String,
    pub(crate) verlauf: Option<PathBuf>,
}

impl Part for KiFrage {
    type Level = Tier<1>;
    const NAME: &'static str = "KiFrage";
    const RULES: &'static [Rule<Self>] = &[
        Rule { text: "Das Modell steht in der Modelltafel", holds: |frage| Modelltafel::MODELLE.contains(&frage.modell) },
        Rule { text: "Die Rundenzahl ist eine ganze Zahl größer als null", holds: |frage| frage.runden.parse::<u32>().is_ok_and(|runden| runden > 0) },
        Rule { text: "Der Auftrag ist nicht leer", holds: |frage| !frage.auftrag.trim().is_empty() },
    ];
}

impl Foundation for KiFrage {}

impl KiFrage {
    pub(crate) fn neu(aufgabe: &str, runden: &str, auftrag: impl Into<String>, ordner: impl Into<PathBuf>) -> Result<Self, String> {
        Ok(Self { modell: Modelltafel::fuer(aufgabe)?, runden: runden.to_owned(), auftrag: auftrag.into(), ordner: ordner.into(), werkzeuge: String::new(), verboten: String::new(), verlauf: None })
    }

    pub(crate) fn mit_modell(mut self, modell: &'static str) -> Self {
        self.modell = modell;
        self
    }

    pub(crate) fn mit_werkzeugen(mut self, werkzeuge: &str, verboten: &str) -> Self {
        werkzeuge.clone_into(&mut self.werkzeuge);
        verboten.clone_into(&mut self.verboten);
        self
    }

    pub(crate) fn mit_verlauf(mut self, verlauf: impl Into<PathBuf>) -> Self {
        self.verlauf = Some(verlauf.into());
        self
    }
}

pub(crate) struct Strom {
    pub(crate) modell: &'static str,
    pub(crate) verlauf: Option<PathBuf>,
    pub(crate) roh: Option<PathBuf>,
    pub(crate) ergebnis: Option<JsonWert>,
}

impl Part for Strom {
    type Level = Tier<1>;
    const NAME: &'static str = "Strom";
}

impl Foundation for Strom {}

impl Strom {
    pub(crate) const ROH: &'static str = "strom.jsonl";
    pub(crate) const DENKT: usize = 700;
    pub(crate) const SCHRITT: usize = 300;
    pub(crate) const KI_ORDNER: &'static str = "/srv/pruef/ki/";
    pub(crate) const WOERTER: &'static [(&'static str, &'static str)] =
        &[("Read", "liest"), ("Edit", "ändert"), ("MultiEdit", "ändert"), ("Write", "schreibt"), ("Bash", "führt aus"), ("Grep", "sucht"), ("Glob", "sucht Dateien"), ("TodoWrite", "plant")];
    pub(crate) const ZIELE: &'static [&'static str] = &["file_path", "command", "pattern", "path"];
    pub(crate) const LIMIT: &'static [&'static str] = &["usage limit", "spend limit", "spending limit", "credit balance", "regain access"];
    pub(crate) const KNAPP: &'static str = "insufficient";
    pub(crate) const GUTHABEN: &'static str = "credit";
    pub(crate) const ABSTAND: usize = 20;

    pub(crate) fn neu(modell: &'static str, verlauf: Option<&Path>) -> Self {
        let roh = verlauf.map(|verlauf| verlauf.with_file_name(Self::ROH)).filter(|roh| match fs::OpenOptions::new().create(true).append(true).open(roh) {
            Ok(_) => true,
            Err(grund) => {
                Self::log("rohprotokoll", &[("wo", &roh.to_string_lossy()), ("ergebnis", &format!("Rohprotokoll nicht anlegbar: {grund}"))]);
                false
            }
        });
        Self { modell, verlauf: verlauf.map(Path::to_path_buf), roh, ergebnis: None }
    }

    pub(crate) fn tafel(paare: Vec<(&str, JsonWert)>) -> JsonWert {
        JsonWert::Tafel(paare.into_iter().map(|(name, wert)| (name.to_owned(), wert)).collect())
    }

    pub(crate) fn zeile(&mut self, zeile: &str) {
        let ereignis = JsonLeser::lesen(zeile.as_bytes()).ok();
        if let Some(roh) = &self.roh {
            let inhalt = ereignis.clone().unwrap_or_else(|| Self::tafel(vec![("roh", JsonWert::Text(zeile.trim_end_matches('\n').to_owned()))]));
            let eintrag = Self::tafel(vec![("zeit", JsonWert::Komma(Uhr::jetzt())), ("modell", JsonWert::Text(self.modell.to_owned())), ("ereignis", inhalt)]);
            if let Err(grund) = JsonSchreiber::anhaengen(roh, &eintrag) {
                Self::log("rohprotokoll", &[("wo", &roh.to_string_lossy()), ("ergebnis", &format!("Rohprotokoll unterbrochen: {grund}"))]);
                self.roh = None;
            }
        }
        let Some(ereignis) = ereignis else { return };
        match ereignis.feld("type") {
            Some(JsonWert::Text(art)) if art == "result" => self.ergebnis = Some(ereignis),
            Some(JsonWert::Text(art)) if art == "assistant" && self.verlauf.is_some() => self.bloecke(&ereignis),
            _ => {}
        }
    }

    pub(crate) fn bloecke(&self, ereignis: &JsonWert) {
        let nachricht = ereignis.feld("message").filter(|nachricht| KiAntwort::wahr(Some(nachricht)));
        let Some(JsonWert::Liste(bloecke)) = nachricht.and_then(|nachricht| nachricht.feld("content")) else { return };
        for block in bloecke {
            match block.feld("type") {
                Some(JsonWert::Text(art)) if art == "text" => {
                    let text = Self::wort(block.feld("text"));
                    let text = text.trim();
                    if !text.is_empty() {
                        self.notieren("denkt", &Self::anfang(text, Self::DENKT));
                    }
                }
                Some(JsonWert::Text(art)) if art == "tool_use" => self.notieren("tut", &Self::schritt(&Self::wort(block.feld("name")), block.feld("input"))),
                _ => {}
            }
        }
    }

    pub(crate) fn wort(wert: Option<&JsonWert>) -> String {
        match wert {
            None => String::new(),
            Some(JsonWert::Nichts) => "None".into(),
            Some(JsonWert::Wahrheit(wahr)) => (if *wahr { "True" } else { "False" }).into(),
            Some(JsonWert::Text(text)) => text.clone(),
            Some(anders) => JsonSchreiber::ZEILE.text(anders),
        }
    }

    pub(crate) fn anfang(text: &str, zeichen: usize) -> String {
        text.chars().take(zeichen).collect()
    }

    pub(crate) fn schritt(name: &str, eingabe: Option<&JsonWert>) -> String {
        let leer = JsonWert::Tafel(Vec::new());
        let eingabe = eingabe.filter(|eingabe| KiAntwort::wahr(Some(eingabe))).unwrap_or(&leer);
        if name == "TodoWrite" {
            let aufgaben: Vec<String> = match eingabe.feld("todos") {
                Some(JsonWert::Liste(eintraege)) => eintraege.iter().map(|eintrag| Self::wort(eintrag.feld("content"))).collect(),
                _ => Vec::new(),
            };
            return format!("plant: {}", Self::anfang(&aufgaben.join("; "), Self::SCHRITT));
        }
        let ziel = Self::ZIELE.iter().find_map(|feld| eingabe.feld(feld).filter(|wert| KiAntwort::wahr(Some(wert)))).map(|wert| Self::wort(Some(wert))).unwrap_or_default();
        let wort = Self::WOERTER.iter().find(|(werkzeug, _)| *werkzeug == name).map_or(name, |(_, wort)| wort);
        Self::anfang(&format!("{wort} {}", Self::ohne_ki_ordner(&ziel)), Self::SCHRITT)
    }

    pub(crate) fn ohne_ki_ordner(text: &str) -> String {
        let mut aus = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(stelle) = rest.find(Self::KI_ORDNER) {
            let nach = &rest[stelle + Self::KI_ORDNER.len()..];
            let lauf = nach.find(|zeichen: char| zeichen == '/' || zeichen.is_whitespace()).unwrap_or(nach.len());
            if lauf > 0 && nach[lauf..].starts_with('/') {
                aus.push_str(&rest[..stelle]);
                rest = &nach[lauf + 1..];
            } else {
                let weiter = stelle + Self::KI_ORDNER.chars().next().map_or(1, char::len_utf8);
                aus.push_str(&rest[..weiter]);
                rest = &rest[weiter..];
            }
        }
        aus.push_str(rest);
        aus
    }

    pub(crate) fn notieren(&self, art: &str, text: &str) {
        if let Some(verlauf) = &self.verlauf {
            Self::eintragen(verlauf, self.modell, art, text);
        }
    }

    pub(crate) fn eintragen(verlauf: &Path, modell: &str, art: &str, text: &str) {
        let eintrag = Self::tafel(vec![
            ("zeit", JsonWert::Komma(Uhr::jetzt())),
            ("modell", JsonWert::Text(modell.to_owned())),
            ("art", JsonWert::Text(art.to_owned())),
            ("text", JsonWert::Text(text.to_owned())),
        ]);
        let _ = JsonSchreiber::anhaengen(verlauf, &eintrag);
    }

    pub(crate) fn feld(&self, name: &str) -> Option<&JsonWert> {
        self.ergebnis.as_ref().and_then(|ereignis| ereignis.feld(name))
    }

    pub(crate) fn text(&self) -> String {
        match self.feld("result") {
            Some(JsonWert::Text(text)) => text.clone(),
            Some(zahl @ (JsonWert::Ganz(_) | JsonWert::Komma(_))) if KiAntwort::wahr(Some(zahl)) => JsonSchreiber::ZEILE.text(zahl),
            _ => String::new(),
        }
    }

    pub(crate) fn kosten(&self) -> f64 {
        let kosten = match self.feld("total_cost_usd") {
            Some(JsonWert::Komma(zahl)) => *zahl,
            Some(JsonWert::Ganz(ziffern) | JsonWert::Text(ziffern)) => ziffern.trim().parse().unwrap_or(0.0),
            _ => 0.0,
        };
        if kosten.is_finite() { kosten } else { 0.0 }
    }

    pub(crate) fn limit(text: &str) -> bool {
        let klein: Vec<char> = text.chars().map(|zeichen| zeichen.to_lowercase().next().unwrap_or(zeichen)).collect();
        let ab = |stelle: usize, muster: &str| muster.chars().enumerate().all(|(weiter, zeichen)| klein.get(stelle + weiter) == Some(&zeichen));
        let knapp = Self::KNAPP.chars().count();
        (0..klein.len()).any(|stelle| {
            Self::LIMIT.iter().any(|muster| ab(stelle, muster))
                || (ab(stelle, Self::KNAPP)
                    && (0..=Self::ABSTAND)
                        .take_while(|abstand| *abstand == 0 || klein.get(stelle + knapp + abstand - 1).is_some_and(|zeichen| *zeichen != '\n'))
                        .any(|abstand| ab(stelle + knapp + abstand, Self::GUTHABEN)))
        })
    }

    pub(crate) fn antwort(&self, code: Option<i32>, frage: &KiFrage) -> KiAntwort {
        let text = self.text();
        let fehler = KiAntwort::wahr(self.feld("is_error"));
        let gescheitert = fehler || code != Some(0);
        let limit = (gescheitert && Self::limit(&text)).then(|| text.clone());
        let rundenlimit = matches!(self.feld("subtype"), Some(JsonWert::Text(art)) if art == KiAntwort::RUNDENLIMIT);
        let text = match code {
            None => format!(
                "{} hat das Zeitlimit von {} Minuten überschritten. Alles, was die KI gestartet hatte, wurde beendet. Ihre Änderungen bis dahin bleiben erhalten.",
                frage.modell,
                KiAntwort::ZEIT.as_secs() / 60
            ),
            Some(_) if text.is_empty() && rundenlimit => format!(
                "{} hat das Rundenlimit von {} Schritten erreicht, bevor die Arbeit fertig war. Die Änderungen bis dahin sind gesichert, der nächste Versuch macht dort weiter.",
                frage.modell, frage.runden
            ),
            Some(code) if text.is_empty() => format!("Keine Antwort (Claude Code endete mit Code {code})."),
            Some(_) => text,
        };
        KiAntwort { text, kosten: self.kosten(), gescheitert, limit }
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(test, derive(PartialEq))]
pub(crate) struct KiAntwort {
    pub(crate) text: String,
    pub(crate) kosten: f64,
    pub(crate) gescheitert: bool,
    pub(crate) limit: Option<String>,
}

#[cfg_attr(not(test), expect(dead_code))]
impl KiAntwort {
    pub(crate) const RUNDENLIMIT: &'static str = "error_max_turns";
    pub(crate) const ZEIT: Duration = Duration::from_secs(45 * 60);

    pub(crate) fn gescheitert(text: String) -> Self {
        Self { text, kosten: 0.0, gescheitert: true, limit: None }
    }

    pub(crate) fn strom(aus: &str, code: i32, frage: &KiFrage) -> Self {
        let mut strom = Strom::neu(frage.modell, None);
        aus.lines().for_each(|zeile| strom.zeile(zeile));
        strom.antwort(Some(code), frage)
    }

    pub(crate) fn wahr(wert: Option<&JsonWert>) -> bool {
        match wert {
            Some(JsonWert::Wahrheit(wahr)) => *wahr,
            Some(JsonWert::Nichts) | None => false,
            Some(JsonWert::Text(text)) => !text.is_empty(),
            Some(JsonWert::Ganz(ziffern)) => ziffern.bytes().any(|ziffer| ziffer.is_ascii_digit() && ziffer != b'0'),
            Some(JsonWert::Komma(zahl)) => *zahl != 0.0,
            Some(JsonWert::Liste(werte)) => !werte.is_empty(),
            Some(JsonWert::Tafel(paare)) => !paare.is_empty(),
        }
    }
}

pub(crate) trait Ki: Foundation {
    fn fragen(&self, frage: &KiFrage, schluessel: &str) -> KiAntwort;
}

pub(crate) struct Claude<P: Prozess = Prozesse> {
    pub(crate) programm: PathBuf,
    pub(crate) prozess: P,
}

impl<P: Prozess> Part for Claude<P> {
    type Level = Tier<1>;
    const NAME: &'static str = "Claude";
}

impl<P: Prozess> Foundation for Claude<P> {}

impl Claude {
    pub(crate) fn neu() -> Self {
        Self::mit(PathBuf::from(Ort::CLAUDE), Prozesse)
    }
}

impl<P: Prozess> Claude<P> {
    pub(crate) const ZEIT: Duration = KiAntwort::ZEIT;
    pub(crate) const SCHLUESSEL: &'static str = "ANTHROPIC_API_KEY";
    pub(crate) const STILL: &'static [(&'static str, &'static str)] = &[("DISABLE_AUTOUPDATER", "1"), ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")];

    pub(crate) fn mit(programm: PathBuf, prozess: P) -> Self {
        Self { programm, prozess }
    }

    pub(crate) fn befehl(&self, frage: &KiFrage, schluessel: &str, umgebung: impl IntoIterator<Item = (OsString, OsString)>) -> Befehl {
        let eigen = |name: &OsString| name == Self::SCHLUESSEL || Self::STILL.iter().any(|(still, _)| name == still);
        let mut umgebung: Vec<(OsString, OsString)> = umgebung.into_iter().filter(|(name, _)| !eigen(name)).collect();
        umgebung.push((Self::SCHLUESSEL.into(), schluessel.into()));
        umgebung.extend(Self::STILL.iter().map(|(name, wert)| (OsString::from(name), OsString::from(wert))));
        let mut argumente: Vec<OsString> = vec![self.programm.clone().into(), "-p".into(), format!("{}{}", Sprache::vorspann(&frage.ordner), frage.auftrag).into()];
        argumente.extend(["--model", frage.modell, "--max-turns", &frage.runden, "--output-format", "stream-json", "--verbose"].map(OsString::from));
        if !frage.werkzeuge.is_empty() {
            argumente.extend(["--allowedTools", &frage.werkzeuge].map(OsString::from));
        }
        if !frage.verboten.is_empty() {
            argumente.extend(["--disallowedTools", &frage.verboten].map(OsString::from));
        }
        Befehl::neu(argumente).im(&frage.ordner).mit_umgebung(umgebung).mit_zeit(Self::ZEIT)
    }

    pub(crate) fn gross(modell: &str) -> String {
        let mut zeichen = modell.chars();
        zeichen.next().map(|erstes| erstes.to_uppercase().chain(zeichen.flat_map(char::to_lowercase)).collect()).unwrap_or_default()
    }

    pub(crate) fn mitlesen(&self, frage: &KiFrage, schluessel: &str) -> KiAntwort {
        let mut strom = Strom::neu(frage.modell, frage.verlauf.as_deref());
        let gross = Self::gross(frage.modell);
        let mut begonnen = false;
        let ergebnis = self.befehl(frage, schluessel, env::vars_os()).strom(&self.prozess, &mut |zeile| {
            if !begonnen {
                strom.notieren("start", &format!("{gross} beginnt"));
                begonnen = true;
            }
            strom.zeile(zeile);
        });
        let (antwort, zeitlimit) = match ergebnis {
            Ok(ausgabe) => (strom.antwort(Some(ausgabe.code), frage), ""),
            Err(Fehlschlag::Zeit { .. }) => (strom.antwort(None, frage), ", Zeitlimit erreicht"),
            Err(Fehlschlag::Start { grund, .. }) => return KiAntwort::gescheitert(format!("Claude Code ließ sich nicht starten: {grund}")),
            Err(anders) => return KiAntwort::gescheitert(anders.to_string()),
        };
        if !begonnen {
            strom.notieren("start", &format!("{gross} beginnt"));
        }
        strom.notieren("ende", &format!("{gross} ist fertig ({:.2} $){zeitlimit}", antwort.kosten));
        antwort
    }
}

impl<P: Prozess> Ki for Claude<P> {
    fn fragen(&self, frage: &KiFrage, schluessel: &str) -> KiAntwort {
        let beginn = Instant::now();
        let gebrochen = frage.broken();
        let antwort = if gebrochen.is_empty() {
            Log::verbergen(schluessel);
            self.mitlesen(frage, schluessel)
        } else {
            KiAntwort::gescheitert(format!("Auftrag an die KI abgelehnt: {}", gebrochen.join("; ")))
        };
        let ergebnis = if antwort.gescheitert { "gescheitert" } else { "fertig" };
        Self::log(
            "fragen",
            &[
                ("modell", frage.modell),
                ("runden", &frage.runden),
                ("wo", &frage.ordner.to_string_lossy()),
                ("dauer", &format!("{:.1} s", beginn.elapsed().as_secs_f64())),
                ("kosten", &format!("{:.4} $", antwort.kosten)),
                ("ergebnis", ergebnis),
            ],
        );
        antwort
    }
}

pub(crate) struct Vorlage;

impl Vorlage {
    pub(crate) fn fuellen(muster: &str, werte: &[(&str, &str)]) -> String {
        let mut aus = String::with_capacity(muster.len() + werte.iter().map(|(_, wert)| wert.len()).sum::<usize>());
        let mut rest = muster;
        while let Some(stelle) = rest.find(['{', '}']) {
            aus.push_str(&rest[..stelle]);
            let zeichen = &rest[stelle..];
            if zeichen.starts_with("{{") || zeichen.starts_with("}}") {
                aus.push_str(&zeichen[..1]);
                rest = &zeichen[2..];
                continue;
            }
            let gefunden = zeichen.strip_prefix('{').and_then(|innen| innen.find('}').map(|ende| (&innen[..ende], &innen[ende + 1..])));
            match gefunden.and_then(|(name, danach)| werte.iter().find(|(eigen, _)| *eigen == name).map(|(_, wert)| (*wert, danach))) {
                Some((wert, danach)) => {
                    aus.push_str(wert);
                    rest = danach;
                }
                None => {
                    aus.push_str(&zeichen[..1]);
                    rest = &zeichen[1..];
                }
            }
        }
        aus.push_str(rest);
        aus
    }

    pub(crate) fn anfang(text: &str, zeichen: usize) -> String {
        text.chars().take(zeichen).collect()
    }

    pub(crate) fn ende(text: &str, zeichen: usize) -> String {
        let zahl = text.chars().count();
        text.chars().skip(zahl.saturating_sub(zeichen)).collect()
    }
}

pub(crate) type Vergleichsschritt = (char, usize, usize, usize, usize);

pub(crate) struct Zeilenvergleich;

impl Zeilenvergleich {
    pub(crate) const AUTOJUNK: usize = 200;

    pub(crate) fn laengster(alt: &[&str], neu: &[&str], stellen: &HashMap<&str, Vec<usize>>, grenzen: [usize; 4]) -> (usize, usize, usize) {
        let [alo, ahi, blo, bhi] = grenzen;
        let (mut besti, mut bestj, mut groesse) = (alo, blo, 0);
        let mut laengen: HashMap<usize, usize> = HashMap::new();
        for (i, zeile) in alt.iter().enumerate().take(ahi).skip(alo) {
            let mut neue: HashMap<usize, usize> = HashMap::new();
            for &j in stellen.get(zeile).map_or(&[][..], Vec::as_slice) {
                if j < blo {
                    continue;
                }
                if j >= bhi {
                    break;
                }
                let k = j.checked_sub(1).and_then(|vor| laengen.get(&vor)).copied().unwrap_or(0) + 1;
                neue.insert(j, k);
                if k > groesse {
                    (besti, bestj, groesse) = (i + 1 - k, j + 1 - k, k);
                }
            }
            laengen = neue;
        }
        while besti > alo && bestj > blo && alt[besti - 1] == neu[bestj - 1] {
            (besti, bestj, groesse) = (besti - 1, bestj - 1, groesse + 1);
        }
        while besti + groesse < ahi && bestj + groesse < bhi && alt[besti + groesse] == neu[bestj + groesse] {
            groesse += 1;
        }
        (besti, bestj, groesse)
    }

    pub(crate) fn passungen(alt: &[&str], neu: &[&str]) -> Vec<(usize, usize, usize)> {
        let mut stellen: HashMap<&str, Vec<usize>> = HashMap::new();
        for (j, zeile) in neu.iter().enumerate() {
            stellen.entry(zeile).or_default().push(j);
        }
        if neu.len() >= Self::AUTOJUNK {
            let grenze = neu.len() / 100 + 1;
            stellen.retain(|_, orte| orte.len() <= grenze);
        }
        let mut warteschlange = vec![[0, alt.len(), 0, neu.len()]];
        let mut bloecke: Vec<(usize, usize, usize)> = Vec::new();
        while let Some(grenzen) = warteschlange.pop() {
            let [alo, ahi, blo, bhi] = grenzen;
            let (i, j, k) = Self::laengster(alt, neu, &stellen, grenzen);
            if k == 0 {
                continue;
            }
            bloecke.push((i, j, k));
            if alo < i && blo < j {
                warteschlange.push([alo, i, blo, j]);
            }
            if i + k < ahi && j + k < bhi {
                warteschlange.push([i + k, ahi, j + k, bhi]);
            }
        }
        bloecke.sort_unstable();
        let mut zusammen: Vec<(usize, usize, usize)> = Vec::new();
        let (mut i1, mut j1, mut k1) = (0, 0, 0);
        for (i2, j2, k2) in bloecke {
            if i1 + k1 == i2 && j1 + k1 == j2 {
                k1 += k2;
            } else {
                if k1 > 0 {
                    zusammen.push((i1, j1, k1));
                }
                (i1, j1, k1) = (i2, j2, k2);
            }
        }
        if k1 > 0 {
            zusammen.push((i1, j1, k1));
        }
        zusammen.push((alt.len(), neu.len(), 0));
        zusammen
    }

    pub(crate) fn schritte(alt: &[&str], neu: &[&str]) -> Vec<(char, usize, usize, usize, usize)> {
        let (mut i, mut j) = (0, 0);
        let mut schritte = Vec::new();
        for (ai, bj, groesse) in Self::passungen(alt, neu) {
            let art = match (i < ai, j < bj) {
                (true, true) => Some('r'),
                (true, false) => Some('d'),
                (false, true) => Some('i'),
                (false, false) => None,
            };
            if let Some(art) = art {
                schritte.push((art, i, ai, j, bj));
            }
            (i, j) = (ai + groesse, bj + groesse);
            if groesse > 0 {
                schritte.push(('e', ai, i, bj, j));
            }
        }
        schritte
    }

    pub(crate) fn gruppen(alt: &[&str], neu: &[&str], rand: usize) -> Vec<Vec<Vergleichsschritt>> {
        let mut schritte = Self::schritte(alt, neu);
        if schritte.is_empty() {
            schritte.push(('e', 0, 1, 0, 1));
        }
        if let Some(erster) = schritte.first_mut().filter(|erster| erster.0 == 'e') {
            *erster = ('e', erster.1.max(erster.2.saturating_sub(rand)), erster.2, erster.3.max(erster.4.saturating_sub(rand)), erster.4);
        }
        if let Some(letzter) = schritte.last_mut().filter(|letzter| letzter.0 == 'e') {
            *letzter = ('e', letzter.1, letzter.2.min(letzter.1 + rand), letzter.3, letzter.4.min(letzter.3 + rand));
        }
        let mut gruppen = Vec::new();
        let mut gruppe: Vec<(char, usize, usize, usize, usize)> = Vec::new();
        for (art, mut i1, i2, mut j1, j2) in schritte {
            if art == 'e' && i2 - i1 > rand * 2 {
                gruppe.push((art, i1, i2.min(i1 + rand), j1, j2.min(j1 + rand)));
                gruppen.push(std::mem::take(&mut gruppe));
                (i1, j1) = (i1.max(i2.saturating_sub(rand)), j1.max(j2.saturating_sub(rand)));
            }
            gruppe.push((art, i1, i2, j1, j2));
        }
        if !gruppe.is_empty() && !(gruppe.len() == 1 && gruppe[0].0 == 'e') {
            gruppen.push(gruppe);
        }
        gruppen
    }

    pub(crate) fn bereich(start: usize, ende: usize) -> String {
        let laenge = ende - start;
        match laenge {
            1 => (start + 1).to_string(),
            0 => format!("{start},0"),
            _ => format!("{},{laenge}", start + 1),
        }
    }

    pub(crate) fn zeilen(text: &str) -> Vec<&str> {
        let mut zeilen = Vec::new();
        let mut anfang = 0;
        let mut zeichen = text.char_indices().peekable();
        while let Some((stelle, wert)) = zeichen.next() {
            if !matches!(wert, '\n' | '\r' | '\u{b}' | '\u{c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}' | '\u{2028}' | '\u{2029}') {
                continue;
            }
            zeilen.push(&text[anfang..stelle]);
            anfang = stelle + wert.len_utf8();
            if wert == '\r' && zeichen.next_if(|&(_, folgt)| folgt == '\n').is_some() {
                anfang += 1;
            }
        }
        if anfang < text.len() {
            zeilen.push(&text[anfang..]);
        }
        zeilen
    }

    pub(crate) fn unterschied(vorher: &str, jetzt: &str, von: &str, nach: &str, rand: usize) -> String {
        let alt = Self::zeilen(vorher);
        let neu = Self::zeilen(jetzt);
        let mut zeilen: Vec<String> = Vec::new();
        for gruppe in Self::gruppen(&alt, &neu, rand) {
            if zeilen.is_empty() {
                zeilen.push(format!("--- {von}"));
                zeilen.push(format!("+++ {nach}"));
            }
            let (erster, letzter) = (gruppe[0], gruppe[gruppe.len() - 1]);
            zeilen.push(format!("@@ -{} +{} @@", Self::bereich(erster.1, letzter.2), Self::bereich(erster.3, letzter.4)));
            for (art, i1, i2, j1, j2) in gruppe {
                if art == 'e' {
                    zeilen.extend(alt[i1..i2].iter().map(|zeile| format!(" {zeile}")));
                    continue;
                }
                if matches!(art, 'r' | 'd') {
                    zeilen.extend(alt[i1..i2].iter().map(|zeile| format!("-{zeile}")));
                }
                if matches!(art, 'r' | 'i') {
                    zeilen.extend(neu[j1..j2].iter().map(|zeile| format!("+{zeile}")));
                }
            }
        }
        zeilen.join("\n")
    }
}

pub(crate) struct Kiorte {
    pub(crate) pruef: PathBuf,
    pub(crate) berichte: PathBuf,
    pub(crate) kopien: PathBuf,
    pub(crate) moment: PathBuf,
    pub(crate) roadmap: PathBuf,
    pub(crate) anweisungen: PathBuf,
    pub(crate) stand: PathBuf,
    pub(crate) strecke: PathBuf,
    pub(crate) heim: PathBuf,
}

#[cfg_attr(not(test), expect(dead_code))]
impl Kiorte {
    pub(crate) fn neu(heim: &Path) -> Self {
        Self {
            pruef: PathBuf::from(Ort::PRUEF),
            berichte: PathBuf::from(Ort::BERICHTE),
            kopien: PathBuf::from(Ort::KI),
            moment: PathBuf::from(Ort::MOMENT),
            roadmap: PathBuf::from(Ort::ROADMAP),
            anweisungen: PathBuf::from(Ort::ANWEISUNGEN),
            stand: PathBuf::from(Ort::STAND),
            strecke: PathBuf::from(Ort::STRECKE),
            heim: heim.to_path_buf(),
        }
    }

    pub(crate) fn unter(wurzel: &Path) -> Self {
        Self {
            pruef: wurzel.to_path_buf(),
            berichte: wurzel.join("berichte"),
            kopien: wurzel.join("ki"),
            moment: wurzel.join("strecke/moment"),
            roadmap: wurzel.join("strecke/roadmap"),
            anweisungen: wurzel.join("anweisungen.json"),
            stand: wurzel.join("stand.json"),
            strecke: wurzel.join("strecke"),
            heim: wurzel.to_path_buf(),
        }
    }
}

pub(crate) struct Melder<A: Anfrage = Https> {
    pub(crate) ntfy: PathBuf,
    pub(crate) anfrage: A,
}

impl<A: Anfrage> Part for Melder<A> {
    type Level = Tier<1>;
    const NAME: &'static str = "Melder";
}

impl<A: Anfrage> Foundation for Melder<A> {}

impl Melder {
    pub(crate) fn neu(ort: &Ort) -> Self {
        Self::mit(ort.ntfy(), Https)
    }
}

impl<A: Anfrage> Melder<A> {
    pub(crate) const ALARM: &'static [&'static str] = &["high", "urgent"];
    pub(crate) const KANAL: &'static str = "NTFY_URL=";
    pub(crate) const ZEIT: Duration = Duration::from_secs(15);
    pub(crate) const TEXT: usize = 3_500;
    pub(crate) const PROTOKOLL: usize = 300;

    pub(crate) fn mit(ntfy: PathBuf, anfrage: A) -> Self {
        Self { ntfy, anfrage }
    }

    pub(crate) fn kanal(&self) -> Option<String> {
        let roh = fs::read(&self.ntfy).ok()?;
        let text = String::from_utf8_lossy(&roh);
        text.lines().find_map(|zeile| zeile.strip_prefix(Self::KANAL).map(|adresse| adresse.trim().to_owned()))
    }

    pub(crate) fn senden(&self, titel: &str, text: &str, prioritaet: &str, marke: &str) -> bool {
        if !Self::ALARM.contains(&prioritaet) {
            let kurz: String = text.chars().take(Self::PROTOKOLL).collect();
            Self::log("senden", &[("ergebnis", "keine Eilmeldung (nur Alarmstufe Rot)"), ("titel", titel), ("text", &kurz)]);
            return false;
        }
        let Some(adresse) = self.kanal() else {
            Self::log("senden", &[("ergebnis", "kein ntfy-Kanal eingerichtet"), ("titel", titel)]);
            return false;
        };
        Log::verbergen(&adresse);
        let kopf = format!("=?UTF-8?B?{}?=", Secret::base64(titel.as_bytes()));
        let inhalt: String = text.chars().take(Self::TEXT).collect();
        let gesuch = Gesuch::neu("POST", adresse, Self::ZEIT).mit_kopf("Title", &kopf).mit_kopf("Priority", prioritaet).mit_kopf("Tags", marke).mit_inhalt(inhalt.into_bytes());
        let ergebnis = match gesuch.schicken(&self.anfrage) {
            Ok(antwort) if antwort.erfolg() => return Self::gesendet(titel),
            Ok(antwort) => format!("Push fehlgeschlagen: Code {}", antwort.code),
            Err(fehler) => format!("Push fehlgeschlagen: {fehler}"),
        };
        Self::log("senden", &[("ergebnis", &ergebnis), ("titel", titel)]);
        false
    }

    pub(crate) fn gesendet(titel: &str) -> bool {
        Self::log("senden", &[("ergebnis", "Eilmeldung gesendet"), ("titel", titel)]);
        true
    }
}

pub(crate) struct Neustart {
    pub(crate) geplant: PathBuf,
}

impl Neustart {
    pub(crate) const GEPLANT: &'static str = "/run/systemd/shutdown/scheduled";
    pub(crate) const VORLAUF: f64 = 2_700.0;

    pub(crate) fn neu(wurzel: &Path) -> Self {
        Self { geplant: wurzel.join(Self::GEPLANT.trim_start_matches('/')) }
    }

    pub(crate) fn zeit(&self) -> Option<f64> {
        let text = fs::read_to_string(&self.geplant).ok()?;
        let mikro = text.lines().find_map(|zeile| zeile.strip_prefix("USEC="))?;
        mikro.trim().parse::<i64>().ok().map(|mikro| mikro as f64 / 1_000_000.0)
    }

    pub(crate) fn bald(&self, jetzt: f64) -> bool {
        self.zeit().is_some_and(|zeit| zeit - jetzt < Self::VORLAUF)
    }
}

pub(crate) struct Abschied;

impl Abschied {
    pub(crate) fn anmelden(wer: &'static str, beim_ende: impl FnOnce() + Send + 'static) -> bool {
        let Ok(laufzeit) = tokio::runtime::Handle::try_current() else {
            Self::log("anmelden", &[("wer", wer), ("ergebnis", "keine Laufzeit, SIGTERM wird nicht abgefangen")]);
            return false;
        };
        let _betreten = laufzeit.enter();
        let mut strom = match signal(SignalKind::terminate()) {
            Ok(strom) => strom,
            Err(fehler) => {
                Self::log("anmelden", &[("wer", wer), ("ergebnis", &format!("SIGTERM nicht abfangbar: {fehler}"))]);
                return false;
            }
        };
        laufzeit.spawn(async move {
            strom.recv().await;
            Self::log("abschied", &[("wer", wer), ("ergebnis", "vom Server beendet (Signal 15), geht nach dem Start von selbst weiter")]);
            beim_ende();
            std::process::exit(0);
        });
        true
    }
}

parts!(Foundation = 1: Ausgabe, Fehlschlag, Prozesse, Sprache, Antwort, Netzfehler, Https, Chown, Lokal, KiAntwort, Vorlage, Zeilenvergleich, Kiorte, Neustart, Abschied);

#[cfg(test)]
pub(crate) struct Dice {
    pub(crate) zustand: u64,
}

#[cfg(test)]
impl Dice {
    pub(crate) const GOLD: u64 = 0x9E37_79B9_7F4A_7C15;

    pub(crate) fn new(basis: u64) -> Self {
        Self { zustand: Self::seed(basis) }
    }

    pub(crate) fn seed(basis: u64) -> u64 {
        Self::seed_aus(basis, env::var_os("WERFT_FUZZ_SEED"))
    }

    pub(crate) fn rounds(basis: u64) -> u64 {
        Self::rounds_aus(basis, env::var_os("WERFT_FUZZ_ROUNDS"))
    }

    pub(crate) fn seed_aus(basis: u64, wert: Option<OsString>) -> u64 {
        match Self::lesen("WERFT_FUZZ_SEED", wert) {
            None => basis,
            Some(startwert) => basis ^ Self { zustand: startwert }.zahl(),
        }
    }

    pub(crate) fn rounds_aus(basis: u64, wert: Option<OsString>) -> u64 {
        match Self::lesen("WERFT_FUZZ_ROUNDS", wert) {
            None => basis,
            Some(0) => panic!("WERFT_FUZZ_ROUNDS muss mindestens 1 sein"),
            Some(faktor) => basis.saturating_mul(faktor),
        }
    }

    pub(crate) fn lesen(name: &str, wert: Option<OsString>) -> Option<u64> {
        let roh = wert?;
        Some(roh.to_str().and_then(|text| text.trim().parse().ok()).unwrap_or_else(|| panic!("{name} ist keine Zahl: {}", roh.to_string_lossy())))
    }

    pub(crate) fn zahl(&mut self) -> u64 {
        self.zustand = self.zustand.wrapping_add(Self::GOLD);
        let mut wert = self.zustand;
        wert = (wert ^ (wert >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        wert = (wert ^ (wert >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        wert ^ (wert >> 31)
    }

    pub(crate) fn bis(&mut self, grenze: u64) -> u64 {
        if grenze == 0 { 0 } else { self.zahl() % grenze }
    }
}

#[cfg(test)]
parts!(Foundation = 1: Dice);

parts!(Foundation = 1: Settings, Problem, SecurityLog, Secret, Vapid, Cookies, Throttle, Passwords, Input, Number, Ort, Uhr, JsonWert, JsonLeser, JsonSchreiber, Netz);

#[cfg(test)]
pub(crate) mod tests {
    pub(crate) const BEISPIELE: [(&str, &[u8]); 5] = [
        ("zustand.json", include_bytes!("../tests/beispiele/zustand.json")),
        ("briefe/20261209-061605-4242-123456.json", include_bytes!("../tests/beispiele/briefe/20261209-061605-4242-123456.json")),
        ("projekte.json", include_bytes!("../tests/beispiele/projekte.json")),
        ("ki-kasse.json", include_bytes!("../tests/beispiele/ki-kasse.json")),
        ("einstellungen.json", include_bytes!("../tests/beispiele/einstellungen.json")),
    ];

    pub(crate) const TAGEBUCH: &[u8] = include_bytes!("../tests/beispiele/tagebuch.jsonl");

    pub(crate) struct Quelle;

    impl Quelle {
        pub(crate) fn wurzel() -> std::path::PathBuf {
            Self::aus(std::env::var_os("CARGO_MANIFEST_DIR"))
        }

        pub(crate) fn aus(laufzeit: Option<std::ffi::OsString>) -> std::path::PathBuf {
            laufzeit.map_or_else(|| std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")), std::path::PathBuf::from)
        }
    }

    pub(crate) mod fundament {
        use std::{
            env,
            ffi::OsString,
            fs,
            path::{Path, PathBuf},
        };

        use std::{
            cell::RefCell,
            io,
            sync::{Arc, Mutex, PoisonError},
            time::{Duration, Instant},
        };

        use crate::{
            Ausgabe, Befehl, Command, Crates, Dice, Einstellungen, EinstellungenBefehl, Fehlschlag, Foundation, Gesuch, Git, GitHub, Https, JsonLeser, JsonSchreiber, JsonWert, Log, Netz, Netzfehler,
            Ort, Part, Prozess, Prozesse, Secret, Settings, Sprache, Tier, Uhr, Vapid, Zertifikat,
        };

        use super::{Netzattrappe, Opensslattrappe};

        fn command(name: &str, path: &str) -> Command {
            Command { name: name.into(), path: path.into(), route: axum::routing::get(|| async {}) }
        }

        fn ort(heim: Option<&str>, port: Option<&str>) -> Result<Ort, String> {
            Ort::aus(heim.map(OsString::from), port.map(OsString::from), PathBuf::from(Ort::PROGRAMM))
        }

        #[test]
        fn ort_liest_heim_und_port_wie_python() {
            let standard = ort(None, None).expect("Standard");
            assert_eq!(standard.heim(), Path::new(Ort::STANDARDHEIM));
            assert_eq!(standard.port(), Ort::STANDARDPORT);
            assert_eq!(standard.code(), Path::new("/opt/strecke"));
            assert_eq!(standard.seite(), Path::new("/opt/strecke/seite"));
            let seite = ort(Some("/srv/seite"), Some(" 8443\n")).expect("Seite");
            assert_eq!(seite.heim(), Path::new("/srv/seite"));
            assert_eq!(seite.port(), 8443);
            assert_eq!(seite.ntfy(), Path::new("/srv/seite/.config/ntfy.conf"));
            assert_eq!(seite.schluessel(), Path::new("/srv/seite/.config/pruef/anthropic-key"));
            assert_eq!(ort(Some(""), None).expect("leeres Heim").heim(), Path::new("."));
            assert_eq!(ort(None, Some("0")).expect("Port 0").port(), 0);
            assert_eq!(ort(None, Some("+65535")).expect("Port 65535").port(), 65535);
            for falsch in ["", " ", "abc", "65536", "-1", "44 3", "443.0", "99999999999999999999"] {
                assert!(ort(None, Some(falsch)).is_err(), "{falsch:?}");
            }
        }

        #[test]
        fn bauer_waehlt_die_leiter_und_haelt_die_fable_quote() {
            use crate::Modelltafel;
            let leer: &[(String, f64)] = &[];
            let klein: Vec<&str> = (0..9).map(|versuch| Modelltafel::bauer(versuch, "klein", leer)).collect();
            assert_eq!(klein, ["haiku", "sonnet", "sonnet", "sonnet", "opus", "opus", "fable", "opus", "opus"]);
            for aufwand in ["mittel", "groß", "", "unbekannt"] {
                let stufen: Vec<&str> = (0..8).map(|versuch| Modelltafel::bauer(versuch, aufwand, leer)).collect();
                assert_eq!(stufen, ["sonnet", "sonnet", "sonnet", "opus", "opus", "fable", "opus", "opus"], "{aufwand}");
            }
            assert_eq!(Modelltafel::bauer(-1, "klein", leer), "opus", "ein negativer Versuch panikiert nie");
            assert_eq!(Modelltafel::bauer(i64::MAX, "klein", leer), "opus");
            let voll = [("fable".to_owned(), 5.0)];
            let knapp = [("fable".to_owned(), 4.9)];
            assert_eq!(Modelltafel::bauer(5, "mittel", &voll), "opus", "ab 5 % Fable baut Opus");
            assert_eq!(Modelltafel::bauer(5, "mittel", &knapp), "fable", "Gegenprobe unter der Quote");
            assert_eq!(Modelltafel::bauer(0, "mittel", &voll), "sonnet", "die Quote betrifft nur Fable");
            assert!(Modelltafel::MODELLE.contains(&"fable") && Modelltafel::fuer("planen") == Ok("opus"));
        }

        #[test]
        fn neustart_liest_die_geplante_zeit_und_meldet_bald_mit_gegenprobe() {
            use crate::Neustart;
            let wurzel = super::ordner("neustart");
            let neustart = Neustart::neu(&wurzel);
            assert!(neustart.zeit().is_none() && !neustart.bald(0.0), "ohne Datei kein Neustart");
            fs::create_dir_all(wurzel.join("run/systemd/shutdown")).expect("Ordner");
            let datei = wurzel.join("run/systemd/shutdown/scheduled");
            fs::write(&datei, "USEC=1800000000500000\nMODE=reboot\n").expect("Datei");
            assert_eq!(neustart.zeit(), Some(1_800_000_000.5));
            assert!(neustart.bald(1_800_000_000.5 - 2_699.0));
            assert!(!neustart.bald(1_800_000_000.5 - 2_701.0), "Gegenprobe: erst 45 Minuten vorher");
            assert!(neustart.bald(1_900_000_000.0), "ein vergangener Zeitpunkt zählt als bald");
            for kaputt in ["USEC=abc\n", "USEC=\n", "MODE=x\n", "", "usec=5\n"] {
                fs::write(&datei, kaputt).expect("Datei");
                assert!(neustart.zeit().is_none() && !neustart.bald(0.0), "{kaputt:?}");
            }
            fs::remove_dir_all(&wurzel).expect("aufräumen");
        }

        #[test]
        fn abschied_meldet_sich_nur_mit_laufzeit_an() {
            use crate::Abschied;
            assert!(!Abschied::anmelden("Test", || {}), "ohne Laufzeit wird nichts abgefangen");
            let laufzeit = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("Laufzeit");
            assert!(laufzeit.block_on(async { Abschied::anmelden("Test", || {}) }), "mit Laufzeit wird SIGTERM abgefangen");
        }

        #[test]
        fn ort_folgt_der_umgebung() {
            let gelesen = Ort::umgebung();
            let erwartet = Ort::aus(env::var_os("HOME"), env::var_os("WERFT_PORT"), PathBuf::new());
            assert_eq!(gelesen.as_ref().map(|ort| (ort.heim().to_path_buf(), ort.port())).ok(), erwartet.map(|ort| (ort.heim().to_path_buf(), ort.port())).ok());
            if let Ok(ort) = gelesen {
                assert!(ort.code().is_absolute(), "{}", ort.code().display());
            }
        }

        #[test]
        fn ort_ordnet_tagebuch_und_kasse_dem_heim_zu() {
            let faelle = [
                ("/srv/pruef", Some("/srv/pruef/strecke/tagebuch.jsonl"), "/srv/pruef/strecke/ki-kasse.json"),
                ("/srv/pruef/", Some("/srv/pruef/strecke/tagebuch.jsonl"), "/srv/pruef/strecke/ki-kasse.json"),
                ("/srv/seite", Some("/srv/seite/tagebuch.jsonl"), "/srv/seite/ki-kasse.json"),
                ("/srv/freigabe", Some("/srv/auftrag/tagebuch.jsonl"), "/srv/pruef/strecke/ki-kasse.json"),
                ("/home/fremd", None, "/srv/pruef/strecke/ki-kasse.json"),
            ];
            for (heim, tagebuch, kasse) in faelle {
                let ort = ort(Some(heim), None).expect("Heim");
                assert_eq!(ort.tagebuch(), tagebuch.map(Path::new), "{heim}");
                assert_eq!(ort.kasse(), Path::new(kasse), "{heim}");
            }
        }

        #[test]
        fn ort_leitet_feste_pfade_wie_python_ab() {
            let abgeleitet = [
                (Ort::PROJEKTE, Ort::PRUEF, "projekte"),
                (Ort::STRECKE, Ort::PRUEF, "strecke"),
                (Ort::BERICHTE, Ort::PRUEF, "berichte"),
                (Ort::KI, Ort::PRUEF, "ki"),
                (Ort::ZUSTAND, Ort::STRECKE, "zustand.json"),
                (Ort::WARTESCHLANGE, Ort::STRECKE, "warteschlange.json"),
                (Ort::REGELN, Ort::STRECKE, "regeln"),
                (Ort::MOMENT, Ort::STRECKE, "moment"),
                (Ort::ROADMAP, Ort::STRECKE, "roadmap"),
                (Ort::SPERRE, Ort::STRECKE, "lauf.lock"),
                (Ort::KASSE, Ort::STRECKE, "ki-kasse.json"),
                (Ort::TLS, Ort::SEITENHEIM, "tls"),
                (Ort::ANWEISUNGEN, Ort::SEITENHEIM, "anweisungen.json"),
                (Ort::PROJEKTLISTE, Ort::SEITENHEIM, "projekte.json"),
                (Ort::VORSCHLAEGE, Ort::AUFTRAG, "vorschlag"),
                (Ort::ENTSCHEIDUNGEN, Ort::AUFTRAG, "entscheidung"),
                (Ort::WUENSCHE, Ort::AUFTRAG, "wunsch"),
                (Ort::AKTUALISIERUNG, Ort::AUFTRAG, "aktualisierung"),
                (Ort::PAKETE, Ort::AUFTRAG, "pakete"),
                (Ort::VORSCHAUBRIEFE, Ort::AUFTRAG, "vorschau"),
                (Ort::SCHLUESSELBRIEFE, Ort::AUFTRAG, "schluessel"),
                (Ort::TRESORSTAND, Ort::AUFTRAG, "tresor.json"),
                (Ort::CONSOLE, Ort::AUFTRAG, "console.json"),
                (Ort::STAND, Ort::AUFTRAG, "stand.json"),
                (Ort::VORSCHAUSTAND, Ort::VORSCHAU, "werft/stand.json"),
                (Ort::ARBEIT, Ort::FREIGABEHEIM, "arbeit"),
                (Ort::TRESOR, Ort::FREIGABEHEIM, ".config/freigabe"),
                (Ort::EINSTELLUNGEN, "/etc/werft", "einstellungen.json"),
                (Ort::CLAUDE, "/usr/local/lib/strecke", "claude"),
                (Ort::PROGRAMM, "/opt", "strecke"),
                (Ort::PROGRAMM_NEU, "/opt", "strecke.neu"),
                (Ort::PROGRAMM_ALT, "/opt", "strecke.alt"),
            ];
            for (pfad, eltern, name) in abgeleitet {
                assert_eq!(Ort::fest(pfad), Path::new(eltern).join(name), "{pfad}");
            }
            let heime = Ort::TAGEBUECHER.iter().chain(Ort::KASSEN).map(|(heim, _)| *heim);
            for pfad in [Ort::STANDARDHEIM, Ort::PRUEF, Ort::SEITENHEIM, Ort::FREIGABEHEIM, Ort::AUFTRAG, Ort::VORSCHAU].into_iter().chain(heime) {
                assert_eq!(Path::new(pfad).parent(), Some(Path::new("/srv")), "{pfad}");
            }
            for (_, datei) in Ort::TAGEBUECHER.iter().chain(Ort::KASSEN) {
                assert!(datei.starts_with("/srv/") && !datei.ends_with('/'), "{datei}");
            }
        }

        #[test]
        fn dauer_haelt_jede_grenze_wie_python() {
            let faelle = [
                (i64::MIN, "-9223372036854775808 s"),
                (-5, "-5 s"),
                (0, "0 s"),
                (1, "1 s"),
                (119, "119 s"),
                (120, "2 min"),
                (179, "2 min"),
                (180, "3 min"),
                (7_199, "119 min"),
                (7_200, "2 h"),
                (172_799, "47 h"),
                (172_800, "2 Tage"),
                (259_199, "2 Tage"),
                (259_200, "3 Tage"),
                (i64::MAX, "106751991167300 Tage"),
            ];
            for (sekunden, text) in faelle {
                assert_eq!(Uhr::dauer(sekunden), text, "{sekunden}");
            }
        }

        #[test]
        fn text_zeigt_berliner_zeit_wie_python() {
            let faelle = [
                (1_774_745_999.0, "29.03. 01:59"),
                (1_774_746_000.0, "29.03. 03:00"),
                (1_774_746_000.9, "29.03. 03:00"),
                (1_792_889_999.0, "25.10. 02:59"),
                (1_792_890_000.0, "25.10. 02:00"),
                (846_377_940.0, "27.10. 02:59"),
                (846_378_000.0, "27.10. 02:00"),
                (811_904_340.0, "24.09. 02:59"),
                (811_904_400.0, "24.09. 02:00"),
                (354_675_540.0, "29.03. 01:59"),
                (354_675_600.0, "29.03. 03:00"),
                (1_709_249_400.0, "01.03. 00:30"),
                (978_303_600.0, "01.01. 00:00"),
                (2_147_483_648.0, "19.01. 04:14"),
                (4_109_878_740.0, "28.03. 01:59"),
                (4_109_878_800.0, "28.03. 03:00"),
                (-1.5, "01.01. 00:59"),
            ];
            for (sekunden, text) in faelle {
                assert_eq!(Uhr::text(sekunden), text, "{sekunden}");
            }
        }

        #[test]
        fn text_bleibt_an_den_grenzen_ruhig() {
            for sekunden in [0.0, -0.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 1e300, -1e300, (Uhr::ERSTE - 1) as f64, (Uhr::LETZTE + 1) as f64] {
                assert_eq!(Uhr::text(sekunden), Uhr::LEER, "{sekunden}");
            }
            assert_eq!(Uhr::text(Uhr::ERSTE as f64), "01.01. 01:00");
            assert_eq!(Uhr::text(Uhr::LETZTE as f64), "01.01. 00:59");
            let mut dice = Dice::new(0x5EED_0001);
            for _ in 0..Dice::rounds(20_000) {
                let text = Uhr::text(f64::from_bits(dice.zahl()));
                let form = text.len() == 12
                    && text.char_indices().all(|(stelle, zeichen)| match stelle {
                        2 | 5 => zeichen == '.',
                        6 => zeichen == ' ',
                        9 => zeichen == ':',
                        _ => zeichen.is_ascii_digit(),
                    });
                assert!(text == Uhr::LEER || form, "{text}");
            }
        }

        #[test]
        fn sommerzeit_wechselt_am_letzten_sonntag_um_eins_utc() {
            for jahr in Uhr::REGEL_SEIT..=2400 {
                let ende = if jahr >= Uhr::EU_REGEL_SEIT { 10 } else { 9 };
                for monat in [3, ende] {
                    let sonntag = Uhr::letzter_sonntag(jahr, monat);
                    let (gefunden, im_monat, tag) = Uhr::datum(sonntag);
                    assert_eq!((gefunden, im_monat), (jahr, monat));
                    assert!((24..=31).contains(&tag) && (sonntag + 4).rem_euclid(7) == 0, "{jahr}-{monat}-{tag}");
                    let wechsel = sonntag * Uhr::TAG + Uhr::WECHSELSTUNDE;
                    let (vorher, nachher) = if monat == 3 { (Uhr::WINTERZEIT, Uhr::SOMMERZEIT) } else { (Uhr::SOMMERZEIT, Uhr::WINTERZEIT) };
                    assert_eq!((Uhr::versatz(wechsel - 1), Uhr::versatz(wechsel)), (vorher, nachher), "{jahr}-{monat}");
                }
            }
            for jahr in [1, 1970, Uhr::REGEL_SEIT - 1] {
                assert!((1..=12).all(|monat| !Uhr::sommer(Uhr::tage(jahr, monat, 15) * Uhr::TAG)), "{jahr}");
            }
        }

        #[test]
        fn kalender_rechnet_rundreise() {
            assert_eq!(Uhr::tage(1970, 1, 1), 0);
            assert_eq!(Uhr::datum(0), (1970, 1, 1));
            assert_eq!(Uhr::datum(Uhr::tage(2024, 2, 29)), (2024, 2, 29));
            assert_eq!(Uhr::datum(Uhr::tage(2100, 3, 1) - 1), (2100, 2, 28));
            let erster = Uhr::ERSTE.div_euclid(Uhr::TAG);
            let letzter = Uhr::LETZTE.div_euclid(Uhr::TAG) + 1;
            let mut dice = Dice::new(0x5EED_0002);
            for _ in 0..Dice::rounds(20_000) {
                let tag = erster + dice.bis((letzter - erster) as u64) as i64;
                let (jahr, monat, im_monat) = Uhr::datum(tag);
                assert_eq!(Uhr::tage(jahr, monat, im_monat), tag);
            }
        }

        #[test]
        fn dice_laeuft_ohne_umgebung_bitgleich() {
            assert_eq!(Dice::seed_aus(42, None), 42);
            assert_eq!(Dice::rounds_aus(100, None), 100);
            let mut dice = Dice { zustand: Dice::seed_aus(0, None) };
            assert_eq!([dice.zahl(), dice.zahl(), dice.zahl()], [0xE220_A839_7B1D_CDAF, 0x6E78_9E6A_A1B9_65F4, 0x06C4_5D18_8009_454F]);
            let mut erster = Dice { zustand: Dice::seed_aus(7, None) };
            let mut zweiter = Dice { zustand: Dice::seed_aus(7, None) };
            assert!((0..1_000).all(|_| erster.zahl() == zweiter.zahl()));
            assert_eq!(dice.bis(0), 0);
            assert!((0..1_000).all(|_| dice.bis(10) < 10));
        }

        #[test]
        fn dice_folgt_startwert_und_rundenfaktor() {
            let startwert = Dice::seed_aus(42, Some(" 7 ".into()));
            assert_ne!(startwert, 42);
            assert_eq!(startwert, Dice::seed_aus(42, Some("7".into())));
            assert_ne!(startwert, Dice::seed_aus(42, Some("8".into())));
            assert_ne!(startwert, Dice::seed_aus(43, Some("7".into())));
            assert_eq!(Dice::rounds_aus(100, Some("16".into())), 1_600);
            assert_eq!(Dice::rounds_aus(100, Some("1".into())), 100);
            assert_eq!(Dice::rounds_aus(u64::MAX, Some("4".into())), u64::MAX);
        }

        #[test]
        #[should_panic(expected = "WERFT_FUZZ_SEED ist keine Zahl")]
        fn dice_lehnt_falschen_startwert_ab() {
            Dice::seed_aus(1, Some("sieben".into()));
        }

        #[test]
        #[should_panic(expected = "WERFT_FUZZ_ROUNDS muss mindestens 1 sein")]
        fn dice_lehnt_null_runden_ab() {
            Dice::rounds_aus(1, Some("0".into()));
        }

        #[test]
        fn befehlsnamen_folgen_bereich_verb() {
            for name in ["auth.login", "projekt_2.lesen", "a.b", "anmeldung.registrieren_start"] {
                assert!(Command::named(name), "{name}");
            }
            for name in ["", ".", "auth", "auth.", ".login", "Auth.login", "auth.Login", "2auth.login", "auth.log-in", "auth.login.neu", "auth.lögin", "auth._login", "auth.login_", "auth.log__in"] {
                assert!(!Command::named(name), "{name}");
            }
        }

        #[test]
        fn befehl_meldet_gebrochene_regeln() {
            assert!(command("auth.login", "/api/login").broken().is_empty());
            assert_eq!(command("Login", "/api/login").broken(), vec!["Name nach dem Schema bereich.verb"]);
            assert_eq!(command("auth.login", "api/login").broken(), vec!["Pfad beginnt mit /"]);
            assert_eq!(command("", "").broken().len(), 2);
        }

        fn erwartet(python: &str) -> Netz {
            let (adresse, laenge) = python.split_once('/').map_or((python, None), |(adresse, laenge)| (adresse, Some(laenge.parse::<u8>().expect("Länge"))));
            let adresse = adresse.split_once('%').map_or(adresse, |(vorn, _)| vorn);
            let (breite, zahl) = match adresse.parse::<std::net::IpAddr>().expect("Python-Adresse") {
                std::net::IpAddr::V4(v4) => (32, u128::from(u32::from(v4))),
                std::net::IpAddr::V6(v6) => (128, u128::from(v6)),
            };
            Netz { breite, zahl, laenge: laenge.unwrap_or(breite) }
        }

        fn datei(name: &str, inhalt: &[u8]) -> PathBuf {
            let ziel = env::temp_dir().join(format!("werft-einstellungen-{}-{name}.json", std::process::id()));
            fs::write(&ziel, inhalt).expect("schreiben");
            ziel
        }

        fn ausgabe(einstellungen: &Einstellungen) -> String {
            JsonSchreiber::DATEI.text(&einstellungen.json())
        }

        const STANDARD_PYTHON: &str = "{\n \"adresse\": \"127.0.0.1\",\n \"netze\": [\n  \"127.0.0.0/8\"\n ],\n \"autor\": \"Werft\",\n \"mail\": \"werft@localhost\",\n \"dienste\": [],\n \"gesperrt\": [],\n \"startpaket\": \"https://github.com/LEVOGNE/Startpaket.git\"\n}";

        #[test]
        fn netz_liest_adressen_und_netze_wie_python() {
            let faelle: &[(&str, Option<&str>, Option<&str>)] = &[
                ("192.168.178.38", Some("192.168.178.38"), Some("192.168.178.38/32")),
                ("192.168.178.0/24", None, Some("192.168.178.0/24")),
                ("192.168.178.38/24", None, Some("192.168.178.0/24")),
                ("10.0.0.0/255.0.0.0", None, Some("10.0.0.0/8")),
                ("10.1.2.3/0.0.255.255", None, Some("10.1.0.0/16")),
                ("10.1.2.3/255.0.255.0", None, None),
                ("1.2.3.4/033", None, None),
                ("1.2.3.4/0032", None, Some("1.2.3.4/32")),
                ("0.0.0.0/0", None, Some("0.0.0.0/0")),
                ("1.2.3.04", None, None),
                ("256.1.1.1", None, None),
                ("1.2.3", None, None),
                (" 1.2.3.4", None, None),
                ("1.2.3.4/", None, None),
                ("1.2.3.4/24/1", None, None),
                ("1.2.3.4/+8", None, None),
                ("1.2.3.4/\u{663}", None, None),
                ("::1", Some("::1"), Some("::1/128")),
                ("fe80::1%eth0", Some("fe80::1%eth0"), Some("fe80::1%eth0/128")),
                ("fe80::1%", None, None),
                ("fe80::1%a%b", None, None),
                ("fe80::1%eth0/10", None, Some("fe80::/10")),
                ("::ffff:1.2.3.4", Some("::ffff:1.2.3.4"), Some("::ffff:1.2.3.4/128")),
                ("1:2:3:4:5:6:7::", Some("1:2:3:4:5:6:7:0"), Some("1:2:3:4:5:6:7:0/128")),
                ("::1:2:3:4:5:6:7", Some("0:1:2:3:4:5:6:7"), Some("0:1:2:3:4:5:6:7/128")),
                ("1:2:3:4:5:6:7:8::", None, None),
                ("1::2::3", None, None),
                (":1:2:3:4:5:6:7", None, None),
                ("1:2:3:4:5:6:7:8", Some("1:2:3:4:5:6:7:8"), Some("1:2:3:4:5:6:7:8/128")),
                ("1:2:3:4:5:6:7:8:9", None, None),
                ("12345::", None, None),
                ("2001:DB8::/32", None, Some("2001:db8::/32")),
                ("2001:db8::/129", None, None),
                ("2001:db8::/0064", None, Some("2001:db8::/64")),
                ("::/0", None, Some("::/0")),
                ("::", Some("::"), Some("::/128")),
                ("0000:0000:0000:0000:0000:0000:255.255.255.255", Some("::ffff:ffff"), Some("::ffff:ffff/128")),
                ("00000:0:0:0:0:0:0:0", None, None),
                ("::1.2.3", None, None),
                ("", None, None),
                ("/", None, None),
                ("localhost", None, None),
            ];
            for &(text, adresse, netz) in faelle {
                assert_eq!(Netz::adresse(text), adresse.map(erwartet), "Adresse {text:?}");
                assert_eq!(Netz::cidr(text), netz.map(erwartet), "Netz {text:?}");
            }
        }

        #[test]
        fn im_netz_haelt_die_netzgrenzen() {
            let mut einstellungen = Einstellungen::standard();
            einstellungen.mischen(vec![(
                "netze".into(),
                JsonWert::Liste(["192.168.178.0/24", "10.1.2.3/0.0.255.255", "2001:db8:abcd::/48", "fe80::%eth0/10", "203.0.113.7/32"].into_iter().map(|netz| JsonWert::Text(netz.into())).collect()),
            )]);
            assert!(einstellungen.broken().is_empty());
            for (adresse, drin) in [
                ("192.168.178.0", true),
                ("192.168.178.255", true),
                ("192.168.177.255", false),
                ("192.168.179.0", false),
                ("10.1.0.0", true),
                ("10.1.255.255", true),
                ("10.0.255.255", false),
                ("10.2.0.0", false),
                ("203.0.113.7", true),
                ("203.0.113.6", false),
                ("203.0.113.8", false),
                ("2001:db8:abcd::", true),
                ("2001:db8:abcd:ffff:ffff:ffff:ffff:ffff", true),
                ("2001:db8:abcc:ffff:ffff:ffff:ffff:ffff", false),
                ("2001:db8:abce::", false),
                ("fe80::1", true),
                ("fe80::1%eth1", true),
                ("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
                ("fec0::", false),
                ("fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
                ("::ffff:192.168.178.1", false),
                ("127.0.0.1", false),
                ("192.168.178.1/32", false),
                ("192.168.178.01", false),
                ("", false),
                ("kein Netz", false),
            ] {
                assert_eq!(einstellungen.im_netz(adresse), drin, "{adresse}");
            }
            let alles = Einstellungen { werte: vec![("netze".into(), JsonWert::Liste(vec![JsonWert::Text("0.0.0.0/0".into())]))] };
            assert!(alles.im_netz("0.0.0.0") && alles.im_netz("255.255.255.255") && !alles.im_netz("::") && !alles.im_netz("::ffff:1.2.3.4"));
            let standard = Einstellungen::standard();
            assert!(standard.im_netz("127.255.255.255") && standard.im_netz("127.0.0.1") && !standard.im_netz("128.0.0.0") && !standard.im_netz("::1"));
        }

        fn gemischt(name: &str, wert: JsonWert) -> Einstellungen {
            let mut einstellungen = Einstellungen::standard();
            einstellungen.mischen(vec![(name.into(), wert)]);
            einstellungen
        }

        #[test]
        fn oeffentliche_adresse_und_proxy_haben_ihre_regeln_je_einmal_gebrochen_und_erfuellt() {
            let text = |wert: &str| JsonWert::Text(wert.into());
            let standard = Einstellungen::standard();
            assert!(standard.broken().is_empty() && standard.oeffentlich().is_none() && standard.proxy().is_none());
            for (wert, kanonisch) in [
                ("https://werft.example", "https://werft.example"),
                ("  https://Werft.Example/  ", "https://werft.example"),
                ("HTTPS://werft.example:443", "https://werft.example"),
                ("https://werft.example:8443", "https://werft.example:8443"),
                ("https://192.168.178.38", "https://192.168.178.38"),
                ("https://[2001:DB8::1]", "https://[2001:db8::1]"),
                ("https://[::1]:8443/", "https://[::1]:8443"),
            ] {
                let einstellungen = gemischt("oeffentlich", text(wert));
                assert!(einstellungen.broken().is_empty(), "{wert}");
                assert_eq!(einstellungen.oeffentlich().as_deref(), Some(kanonisch), "{wert}");
            }
            for leer in [text(""), text("   "), JsonWert::Nichts] {
                assert!(gemischt("oeffentlich", leer.clone()).broken().is_empty() && gemischt("proxy", leer).broken().is_empty());
            }
            for kaputt in [
                "werft.example",
                "http://werft.example",
                "https://",
                "https:///",
                "https://werft.example/pfad",
                "https://werft.example?x=1",
                "https://werft.example#x",
                "https://nutzer@werft.example",
                "https://werft example",
                "https://werft..example",
                "https://-werft.example",
                "https://werft.example.",
                "https://werft.example:",
                "https://werft.example:0",
                "https://werft.example:65536",
                "https://werft.example:80a",
                "https://[::1",
                "https://[::1]x",
                "https://[::1]:",
                "https://[kein-v6]",
                "https://wer\u{e4}ft.example",
            ] {
                let einstellungen = gemischt("oeffentlich", text(kaputt));
                assert_eq!(einstellungen.broken(), vec!["Die öffentliche Adresse ist eine https-Adresse ohne Pfad"], "{kaputt}");
                assert!(einstellungen.oeffentlich().is_none(), "{kaputt}");
            }
            assert_eq!(gemischt("oeffentlich", JsonWert::Liste(Vec::new())).broken(), vec!["Die öffentliche Adresse ist eine https-Adresse ohne Pfad"]);
            for (wert, adresse) in [("10.8.0.1", "10.8.0.1"), (" ::1 ", "::1"), ("2001:db8::1", "2001:db8::1")] {
                let einstellungen = gemischt("proxy", text(wert));
                assert!(einstellungen.broken().is_empty(), "{wert}");
                assert_eq!(einstellungen.proxy().map(|ip| ip.to_string()).as_deref(), Some(adresse));
            }
            for kaputt in ["10.8.0.1/24", "proxy.example", "10.8.0.256", "10.8.0.1:80", "fe80::1%eth0"] {
                let einstellungen = gemischt("proxy", text(kaputt));
                assert_eq!(einstellungen.broken(), vec!["Die Proxy-Adresse ist eine IP-Adresse"], "{kaputt}");
                assert!(einstellungen.proxy().is_none(), "{kaputt}");
            }
            assert_eq!(gemischt("proxy", JsonWert::Liste(Vec::new())).broken(), vec!["Die Proxy-Adresse ist eine IP-Adresse"]);
            let ziel = datei("oeffentlich", "{\"oeffentlich\": \"https://werft.example/pfad\", \"proxy\": \"10.8.0.1\", \"autor\": \"Ich\"}".as_bytes());
            assert_eq!(ausgabe(&Einstellungen::lesen(&ziel)), STANDARD_PYTHON, "kaputte Einstellungen fallen als Ganzes auf den Standard zurück");
            fs::write(&ziel, "{\"oeffentlich\": \"https://werft.example\", \"proxy\": \"10.8.0.1\"}").expect("schreiben");
            let gelesen = Einstellungen::lesen(&ziel);
            assert_eq!((gelesen.oeffentlich().as_deref(), gelesen.proxy().map(|ip| ip.to_string()).as_deref()), (Some("https://werft.example"), Some("10.8.0.1")));
            fs::remove_file(&ziel).expect("aufräumen");
        }

        #[test]
        fn relying_party_id_hat_ihre_regel_gebrochen_und_erfuellt() {
            let text = |wert: &str| JsonWert::Text(wert.into());
            assert!(Einstellungen::standard().rp_id().is_none());
            for (wert, kanonisch) in [("werft.example", "werft.example"), ("  Example.ORG ", "example.org"), ("localhost", "localhost")] {
                let einstellungen = gemischt("rp_id", text(wert));
                assert!(einstellungen.broken().is_empty(), "{wert}");
                assert_eq!(einstellungen.rp_id().as_deref(), Some(kanonisch), "{wert}");
            }
            for leer in [text(""), text("  "), JsonWert::Nichts] {
                let einstellungen = gemischt("rp_id", leer);
                assert!(einstellungen.broken().is_empty() && einstellungen.rp_id().is_none());
            }
            for kaputt in ["https://werft.example", "werft.example:8443", "werft..example", "-werft.example", "werft example", "192.168.178.38/24", "wer\u{e4}ft.example"] {
                let einstellungen = gemischt("rp_id", text(kaputt));
                assert_eq!(einstellungen.broken(), vec!["Die Relying-Party-ID ist ein Rechnername"], "{kaputt}");
                assert!(einstellungen.rp_id().is_none(), "{kaputt}");
            }
            assert_eq!(gemischt("rp_id", JsonWert::Liste(Vec::new())).broken(), vec!["Die Relying-Party-ID ist ein Rechnername"]);
        }

        #[test]
        fn herkunft_wird_bei_beliebigen_eingaben_ohne_panik_und_ist_idempotent() {
            const TEILE: &[&str] =
                &["https://", "http://", "[", "]", ":", "/", "?", "#", "@", ".", "-", "werft", "Example", "443", "8443", "0", "65536", "::1", "2001:db8", " ", "\u{e4}", "\u{0}", "%", "x"];
            let mut dice = Dice::new(0x5EED_0A15);
            let (mut gut, mut schlecht) = (0_u64, 0_u64);
            for _ in 0..Dice::rounds(20_000) {
                let text: String = (0..dice.bis(9)).map(|_| TEILE[dice.bis(TEILE.len() as u64) as usize]).collect();
                match Einstellungen::herkunft(&text) {
                    Some(kanonisch) => {
                        gut += 1;
                        assert_eq!(Einstellungen::herkunft(&kanonisch).as_deref(), Some(kanonisch.as_str()), "{text:?}");
                        assert!(kanonisch.starts_with("https://") && !kanonisch.ends_with('/') && !kanonisch.ends_with(":443") && kanonisch.is_ascii(), "{text:?} {kanonisch}");
                        assert!(kanonisch.bytes().all(|byte| !byte.is_ascii_uppercase() && !byte.is_ascii_whitespace()), "{text:?} {kanonisch}");
                    }
                    None => schlecht += 1,
                }
            }
            assert!(gut > 0 && schlecht > 0, "{gut} gültige, {schlecht} ungültige");
            for rechner in 0..Dice::rounds(300) {
                let laenge = 1 + dice.bis(70) as usize;
                let teil: String = (0..laenge).map(|_| char::from(b'a' + dice.bis(26) as u8)).collect();
                assert_eq!(Einstellungen::herkunft(&format!("https://{teil}.example")).is_some(), laenge <= Einstellungen::TEIL, "{rechner} {teil}");
            }
            assert!(Einstellungen::herkunft(&format!("https://{}", vec!["a".repeat(60); 5].join("."))).is_none(), "Rechnername über 253 Zeichen");
        }

        #[test]
        fn settings_proxy_nimmt_nur_eine_ip_adresse_an() {
            assert_eq!(Settings::proxy(""), Ok(None));
            assert_eq!(Settings::proxy("  "), Ok(None));
            assert_eq!(Settings::proxy(" 10.8.0.1 "), Ok(Some("10.8.0.1".parse().expect("Adresse"))));
            assert_eq!(Settings::proxy("::1"), Ok(Some("::1".parse().expect("Adresse"))));
            for alt in ["1", "true", "ja", "proxy.example", "10.8.0.1:80"] {
                assert_eq!(Settings::proxy(alt), Err("APP_PROXY muss die IP-Adresse des vertrauten Proxys sein.".to_string()), "{alt}");
            }
        }

        #[test]
        fn einstellungen_mischen_ueber_die_standardwerte_wie_python() {
            assert_eq!(ausgabe(&Einstellungen::standard()), STANDARD_PYTHON);
            assert!(Einstellungen::standard().broken().is_empty());
            assert_eq!(
                Einstellungen::RULES.iter().map(|regel| regel.text).collect::<Vec<_>>(),
                [
                    "Die Adresse ist eine IP-Adresse",
                    "Die Netze sind gültige Netze",
                    "Die öffentliche Adresse ist eine https-Adresse ohne Pfad",
                    "Die Proxy-Adresse ist eine IP-Adresse",
                    "Die Relying-Party-ID ist ein Rechnername"
                ]
            );
            let ziel = datei(
                "mischen",
                "{\"neu\": 1, \"autor\": \"Ich\", \"adresse\": \"fe80::1%eth0\", \"netze\": [\"10.0.0.0/8\", \"2001:db8::/32\"], \"autor\": \"Du\", \"dienste\": [[\"a.service\", \"Ä\"]]}".as_bytes(),
            );
            assert_eq!(
                ausgabe(&Einstellungen::lesen(&ziel)),
                "{\n \"adresse\": \"fe80::1%eth0\",\n \"netze\": [\n  \"10.0.0.0/8\",\n  \"2001:db8::/32\"\n ],\n \"autor\": \"Du\",\n \"mail\": \"werft@localhost\",\n \"dienste\": [\n  [\n   \"a.service\",\n   \"Ä\"\n  ]\n ],\n \"gesperrt\": [],\n \"startpaket\": \"https://github.com/LEVOGNE/Startpaket.git\",\n \"neu\": 1\n}"
            );
            fs::write(&ziel, b"{}").expect("schreiben");
            assert_eq!(ausgabe(&Einstellungen::lesen(&ziel)), STANDARD_PYTHON);
            fs::remove_file(&ziel).expect("aufräumen");
        }

        #[test]
        fn einstellungen_fallen_bei_verstoss_oder_lesefehler_vollstaendig_zurueck() {
            let faelle: &[&[u8]] = &[
                b"",
                b"{",
                b"[]",
                b"null",
                b"\"192.0.2.1\"",
                b"\xef\xbb\xbf{\"adresse\": \"192.0.2.1\"}",
                b"{\"adresse\": \"192.0.2.1\", \"autor\": \"\xff\"}",
                b"{\"autor\": \"Ich\", \"adresse\": \"localhost\"}",
                b"{\"autor\": \"Ich\", \"adresse\": null}",
                b"{\"autor\": \"Ich\", \"adresse\": 3232235777}",
                b"{\"autor\": \"Ich\", \"adresse\": [\"192.0.2.1\"]}",
                b"{\"autor\": \"Ich\", \"adresse\": \"192.0.2.1/32\"}",
                b"{\"autor\": \"Ich\", \"adresse\": \"192.0.2.256\"}",
                b"{\"autor\": \"Ich\", \"netze\": []}",
                b"{\"autor\": \"Ich\", \"netze\": \"192.0.2.0/24\"}",
                b"{\"autor\": \"Ich\", \"netze\": null}",
                b"{\"autor\": \"Ich\", \"netze\": [\"192.0.2.0/24\", \"x\"]}",
                b"{\"autor\": \"Ich\", \"netze\": [\"192.0.2.0/33\"]}",
                b"{\"autor\": \"Ich\", \"netze\": [\"2001:db8::/129\"]}",
                b"{\"autor\": \"Ich\", \"netze\": [5]}",
                b"{\"autor\": \"Ich\", \"netze\": [[\"192.0.2.0/24\"]]}",
                b"{\"autor\": \"Ich\", \"adresse\": \"192.0.2.1\", \"netze\": [\"192.0.2.0/24\"], \"adresse\": \"\"}",
            ];
            for (nummer, inhalt) in faelle.iter().enumerate() {
                let ziel = datei(&format!("zurueck-{nummer}"), inhalt);
                assert_eq!(ausgabe(&Einstellungen::lesen(&ziel)), STANDARD_PYTHON, "{}", String::from_utf8_lossy(inhalt));
                fs::remove_file(&ziel).expect("aufräumen");
            }
            let fehlt = env::temp_dir().join(format!("werft-einstellungen-{}-fehlt.json", std::process::id()));
            assert_eq!(ausgabe(&Einstellungen::lesen(&fehlt)), STANDARD_PYTHON);
            assert_eq!(ausgabe(&Einstellungen::lesen(&env::temp_dir())), STANDARD_PYTHON);
        }

        #[test]
        fn quelle_folgt_der_wurzel_der_laufzeit_und_nicht_der_der_uebersetzung() {
            assert_eq!(super::Quelle::aus(Some(OsString::from("/anderswo"))), PathBuf::from("/anderswo"));
            assert_eq!(super::Quelle::aus(None), PathBuf::from(env!("CARGO_MANIFEST_DIR")));
            assert!(super::Quelle::wurzel().join("Cargo.toml").is_file());
        }

        #[test]
        fn einstellungen_befehl_gibt_die_gelesenen_einstellungen_aus() {
            let beispiel = super::Quelle::wurzel().join("tests/beispiele/einstellungen.json");
            let text = EinstellungenBefehl::run(&[beispiel.to_string_lossy().into_owned()]).expect("Ausgabe");
            assert_eq!(text.as_bytes(), fs::read(&beispiel).expect("Beispiel"));
            let gelesen = Einstellungen::lesen(&beispiel);
            assert!(gelesen.im_netz("192.0.2.10") && gelesen.im_netz("192.0.2.255") && !gelesen.im_netz("192.0.3.0") && !gelesen.im_netz("127.0.0.1"));
            let fehlt = env::temp_dir().join(format!("werft-einstellungen-{}-befehl.json", std::process::id()));
            assert_eq!(EinstellungenBefehl::run(&[fehlt.to_string_lossy().into_owned()]).expect("Ausgabe"), STANDARD_PYTHON);
            assert_eq!(EinstellungenBefehl::run(&["a".into(), "b".into()]).err().as_deref(), Some(EinstellungenBefehl::USAGE));
            assert_eq!(Ort::fest(Ort::EINSTELLUNGEN), Path::new("/etc/werft/einstellungen.json"));
        }

        fn json(text: &str) -> JsonWert {
            JsonLeser::lesen(text.as_bytes()).unwrap_or_else(|fehler| panic!("{text:?}: {fehler}"))
        }

        #[test]
        fn json_schreibt_kommazahlen_wie_python() {
            let faelle = [
                (0.0, "0.0"),
                (-0.0, "-0.0"),
                (1.0, "1.0"),
                (-1.0, "-1.0"),
                (0.1, "0.1"),
                (0.5, "0.5"),
                (100.0, "100.0"),
                (1e15, "1000000000000000.0"),
                (1e16, "1e+16"),
                (9_999_999_999_999_998.0, "9999999999999998.0"),
                (1_234_567_890_123_456.8, "1234567890123456.8"),
                (0.0001, "0.0001"),
                (0.00001, "1e-05"),
                (0.000_123, "0.000123"),
                (1.5e-5, "1.5e-05"),
                (1e22, "1e+22"),
                (1e-7, "1e-07"),
                (123_456.789, "123456.789"),
                (2.5e-300, "2.5e-300"),
                (5e-324, "5e-324"),
                (f64::MAX, "1.7976931348623157e+308"),
                (f64::MIN_POSITIVE, "2.2250738585072014e-308"),
                (1.0 / 3.0, "0.3333333333333333"),
                (2.0 / 3.0, "0.6666666666666666"),
                (4.35, "4.35"),
                (0.3, "0.3"),
                (1e100, "1e+100"),
                (-1e100, "-1e+100"),
                (12_345_678.9, "12345678.9"),
                (f64::from_bits(4_833_417_372_640_360_893), "1389643024797295.2"),
                (f64::NAN, "NaN"),
                (f64::INFINITY, "Infinity"),
                (f64::NEG_INFINITY, "-Infinity"),
            ];
            for (zahl, text) in faelle {
                for form in [JsonSchreiber::DATEI, JsonSchreiber::ZEILE, JsonSchreiber::KASSE] {
                    assert_eq!(form.text(&JsonWert::Komma(zahl)), text, "{zahl:e}");
                }
            }
        }

        #[test]
        fn json_maskiert_zeichen_wie_python() {
            let faelle = [
                ("a\"b\\c", "\"a\\\"b\\\\c\"", "\"a\\\"b\\\\c\""),
                ("\n\r\t\u{8}\u{c}", "\"\\n\\r\\t\\b\\f\"", "\"\\n\\r\\t\\b\\f\""),
                ("\0\u{1}\u{1f}\u{7f}", "\"\\u0000\\u0001\\u001f\u{7f}\"", "\"\\u0000\\u0001\\u001f\\u007f\""),
                ("äöüß", "\"äöüß\"", "\"\\u00e4\\u00f6\\u00fc\\u00df\""),
                ("🚢", "\"🚢\"", "\"\\ud83d\\udea2\""),
                ("\u{2028}\u{feff}", "\"\u{2028}\u{feff}\"", "\"\\u2028\\ufeff\""),
                ("/ ~", "\"/ ~\"", "\"/ ~\""),
            ];
            for (text, offen, ascii) in faelle {
                let wert = JsonWert::Text(text.into());
                assert_eq!(JsonSchreiber::ZEILE.text(&wert), offen, "{text:?}");
                assert_eq!(JsonSchreiber::DATEI.text(&wert), offen, "{text:?}");
                assert_eq!(JsonSchreiber::KASSE.text(&wert), ascii, "{text:?}");
            }
        }

        #[test]
        fn json_ordnet_einzug_und_trenner_wie_python() {
            let wert = json(r#"{"a": [1, {"b": []}, {}], "c": null}"#);
            assert_eq!(JsonSchreiber::DATEI.text(&wert), "{\n \"a\": [\n  1,\n  {\n   \"b\": []\n  },\n  {}\n ],\n \"c\": null\n}");
            assert_eq!(JsonSchreiber::ZEILE.text(&wert), r#"{"a": [1, {"b": []}, {}], "c": null}"#);
            assert_eq!(JsonSchreiber::DATEI.text(&json("[[]]")), "[\n []\n]");
            assert_eq!(JsonSchreiber::KASSE.text(&json(r#"{"ö": true, "x": false}"#)), "{\n \"\\u00f6\": true,\n \"x\": false\n}");
            for leer in ["[]", "{}", "\"\"", "null"] {
                assert_eq!(JsonSchreiber::DATEI.text(&json(leer)), leer);
            }
        }

        #[test]
        fn json_liest_was_python_liest() {
            let faelle = [
                ("-0", "0"),
                (" 1 ", "1"),
                ("\t\n\r[1]\n", "[1]"),
                ("NaN", "NaN"),
                ("Infinity", "Infinity"),
                ("-Infinity", "-Infinity"),
                ("1E400", "Infinity"),
                ("-1e400", "-Infinity"),
                ("1e5", "100000.0"),
                ("1.5E-3", "0.0015"),
                ("0.0", "0.0"),
                ("-0.0", "-0.0"),
                (r#"{"a": 1, "b": 2, "a": 3}"#, r#"{"a": 3, "b": 2}"#),
                (r#""\ud83d\ude00""#, "\"😀\""),
                (r#""\u00E4\/""#, "\"ä/\""),
                ("123456789012345678901234567890", "123456789012345678901234567890"),
                ("[1,2 ,\n3]", "[1, 2, 3]"),
            ];
            for (text, python) in faelle {
                assert_eq!(JsonSchreiber::ZEILE.text(&json(text)), python, "{text:?}");
            }
            let grenze = "7".repeat(JsonLeser::STELLEN);
            assert_eq!(JsonSchreiber::ZEILE.text(&json(&grenze)), grenze);
        }

        #[test]
        fn json_lehnt_ab_was_python_ablehnt() {
            let falsch = [
                "",
                " ",
                "01",
                "[1,]",
                "{\"a\":1,}",
                "\"\u{1}\"",
                "\u{feff}1",
                "1.",
                "1e",
                "-",
                "tru",
                "\"\\u12G4\"",
                "\"\\u+123\"",
                "[1] x",
                "{'a':1}",
                "nan",
                "infinity",
                "+1",
                ".5",
                "{\"a\" 1}",
                "{1: 2}",
                "[1 2]",
                "\"abc",
                "\"\\x\"",
                "[",
                "{",
                "\"\\u12\"",
                "--1",
                "1.e5",
                "Infinityx",
                "[,1]",
                "{,}",
                "\0",
                "-I",
                "\"\\",
            ];
            for text in falsch {
                assert!(JsonLeser::lesen(text.as_bytes()).is_err(), "{text:?}");
            }
            assert!(JsonLeser::lesen(b"\xff").is_err());
            assert!(JsonLeser::lesen(b"\"\xc3\"").is_err());
            assert!(JsonLeser::lesen("1".repeat(JsonLeser::STELLEN + 1).as_bytes()).is_err());
            assert!(JsonLeser::lesen(format!("-{}", "1".repeat(JsonLeser::STELLEN + 1)).as_bytes()).is_err());
        }

        #[test]
        fn json_lehnt_einzelne_ersatzzeichen_ab() {
            for text in [r#""\ud800""#, r#""\udc00""#, r#""\ud800\u0041""#, r#""\ud800x""#, r#""\udbff\udbff""#] {
                assert!(JsonLeser::lesen(text.as_bytes()).is_err(), "{text}");
            }
        }

        #[test]
        fn json_begrenzt_die_tiefe() {
            let tief = |tiefe: usize| format!("{}{}", "[".repeat(tiefe), "]".repeat(tiefe));
            assert!(JsonLeser::lesen(tief(JsonLeser::TIEFE).as_bytes()).is_ok());
            assert!(JsonLeser::lesen(tief(JsonLeser::TIEFE + 1).as_bytes()).is_err());
            let tafeln = format!("{}1{}", "{\"a\": ".repeat(JsonLeser::TIEFE + 1), "}".repeat(JsonLeser::TIEFE + 1));
            assert!(JsonLeser::lesen(tafeln.as_bytes()).is_err());
            assert!(JsonLeser::lesen("[".repeat(1_000_000).as_bytes()).is_err());
        }

        #[test]
        fn json_legt_atomar_ab_und_haengt_zeilen_an() {
            let ordner = env::temp_dir().join(format!("werft-json-{}", std::process::id()));
            fs::create_dir_all(&ordner).expect("Ordner");
            let ziel = ordner.join("zustand.json");
            let erster = json(r#"{"a": "ä", "b": [1.5]}"#);
            JsonSchreiber::DATEI.ablegen(&ziel, &erster).expect("ablegen");
            assert_eq!(fs::read_to_string(&ziel).expect("lesen"), "{\n \"a\": \"ä\",\n \"b\": [\n  1.5\n ]\n}");
            JsonSchreiber::DATEI.ablegen(&ziel, &json("{}")).expect("ersetzen");
            assert_eq!(fs::read_to_string(&ziel).expect("lesen"), "{}");
            let namen: Vec<_> = fs::read_dir(&ordner).expect("Liste").filter_map(Result::ok).map(|eintrag| eintrag.file_name()).collect();
            assert_eq!(namen, vec![OsString::from("zustand.json")]);
            assert!(JsonSchreiber::DATEI.ablegen(&ordner.join("fehlt").join("x.json"), &erster).is_err());
            assert!(JsonSchreiber::DATEI.ablegen(Path::new("/"), &erster).is_err());
            let tagebuch = ordner.join("tagebuch.jsonl");
            JsonSchreiber::anhaengen(&tagebuch, &erster).expect("erste Zeile");
            JsonSchreiber::anhaengen(&tagebuch, &json("[1, 2]")).expect("zweite Zeile");
            assert_eq!(fs::read_to_string(&tagebuch).expect("lesen"), "{\"a\": \"ä\", \"b\": [1.5]}\n[1, 2]\n");
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        const TOKEN: &str = "ghp_Werft0123456789abcdefABCDEF";
        const ANMELDUNG: &str = "eC1hY2Nlc3MtdG9rZW46Z2hwX1dlcmZ0MDEyMzQ1Njc4OWFiY2RlZkFCQ0RFRg==";

        struct Mitschrift(Option<Arc<Mutex<Vec<u8>>>>);

        impl Part for Mitschrift {
            type Level = Tier<1>;
            const NAME: &'static str = "Mitschrift";
        }

        impl Foundation for Mitschrift {}

        impl io::Write for Mitschrift {
            fn write(&mut self, daten: &[u8]) -> io::Result<usize> {
                if let Some(puffer) = &self.0 {
                    puffer.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(daten);
                }
                Ok(daten.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        impl Mitschrift {
            thread_local! {
                static ZIEL: std::cell::RefCell<Option<Arc<Mutex<Vec<u8>>>>> = const { std::cell::RefCell::new(None) };
            }

            fn aktuell() -> Self {
                Self(Self::ZIEL.with(|ziel| ziel.borrow().clone()))
            }

            fn einrichten() {
                use tracing_subscriber::layer::SubscriberExt as _;
                static EINMAL: std::sync::Once = std::sync::Once::new();
                EINMAL.call_once(|| {
                    let abo = tracing_subscriber::registry().with(tracing_subscriber::fmt::layer().with_ansi(false).without_time().with_writer(Self::aktuell));
                    if tracing::subscriber::set_global_default(abo).is_err() {
                        eprintln!("Mitschrift: Protokoll bereits eingerichtet");
                    }
                });
            }
        }

        pub(crate) fn mitschreiben<T>(arbeit: impl FnOnce() -> T) -> (T, String) {
            Mitschrift::einrichten();
            let puffer = Arc::new(Mutex::new(Vec::new()));
            Mitschrift::ZIEL.with(|ziel| *ziel.borrow_mut() = Some(Arc::clone(&puffer)));
            let ergebnis = arbeit();
            Mitschrift::ZIEL.with(|ziel| *ziel.borrow_mut() = None);
            let text = String::from_utf8_lossy(&puffer.lock().unwrap_or_else(PoisonError::into_inner)).into_owned();
            (ergebnis, text)
        }

        type Aufzeichnung = (Vec<String>, Vec<(String, String)>, Option<String>);

        struct Attrappe {
            code: i32,
            aufrufe: RefCell<Vec<Aufzeichnung>>,
        }

        impl Part for Attrappe {
            type Level = Tier<1>;
            const NAME: &'static str = "Attrappe";
        }

        impl Foundation for Attrappe {}

        impl Prozess for Attrappe {
            fn starten(&self, befehl: &Befehl) -> Result<Ausgabe, Fehlschlag> {
                let text = |teil: &OsString| teil.to_string_lossy().into_owned();
                let umgebung = befehl.umgebung.iter().flatten().map(|(name, wert)| (text(name), text(wert))).collect();
                self.aufrufe.borrow_mut().push((befehl.argumente.iter().map(text).collect(), umgebung, befehl.eingabe.clone()));
                Ok(Ausgabe { code: self.code, aus: " fertig \n".into(), fehler: if self.code == 0 { String::new() } else { "kaputt\n".into() } })
            }
        }

        fn attrappe(code: i32) -> Attrappe {
            Attrappe { code, aufrufe: RefCell::new(Vec::new()) }
        }

        #[test]
        fn log_regel_haelt_schluessel_und_tokens_heraus() {
            Log::verbergen("tresor-geheimnis-ohne-muster");
            Log::verbergen("kurz");
            let faelle: &[(&str, &str)] = &[
                ("grund", TOKEN),
                ("grund", "remote: github_pat_11ABCDEFG0123456789_abcdefghijklmnop ungültig"),
                ("grund", "Schlüssel sk-ant-api03-Abc_def-0123456789 abgelehnt"),
                ("grund", &format!("AUTHORIZATION: basic {ANMELDUNG}")),
                ("grund", "authorization: Bearer abcdefgh12345678"),
                ("grund", "Authorization: token 0123456789abcdef"),
                ("grund", "fatal: https://nutzer:passwort@github.com/o/r.git nicht erreichbar"),
                ("grund", "x-access-token:irgendwas"),
                ("grund", "bekannt: tresor-geheimnis-ohne-muster!"),
            ];
            for (feld, wert) in faelle {
                let roh = Log::roh("Git", "holen", &[(feld, wert)]);
                assert_eq!(roh.broken(), vec!["Kein Schlüssel und kein Token im Protokoll"], "Gegenprobe ohne Reinigung: {wert}");
                let sauber = Log::neu("Git", "holen", &[(feld, wert)]);
                assert!(sauber.broken().is_empty(), "{}", sauber.zeile());
                assert!(sauber.zeile().contains(Log::MASKE), "{}", sauber.zeile());
                assert!(!sauber.zeile().contains(TOKEN) && !sauber.zeile().contains(ANMELDUNG) && !sauber.zeile().contains("passwort"), "{}", sauber.zeile());
            }
            for feld in ["schluessel", "github_token", "Passwort", "SECRET"] {
                assert_eq!(Log::neu("Tresor", "ablegen", &[(feld, "abc")]).mehr, format!("{feld}=***"));
                assert_eq!(Log::roh("Tresor", "ablegen", &[(feld, "abc")]).mehr, format!("{feld}=abc"));
            }
            for harmlos in ["git -C /srv/werft/projekte/x", "GitHub-Token im Tresor fehlt", "https://github.com/o/r.git", "kurz", "Code 0", "basic"] {
                assert_eq!(Log::reinigen(harmlos), harmlos);
                assert!(!Log::verraet(harmlos), "{harmlos}");
            }
            assert_eq!(Log::reinigen("a ghp_abcdefghij b ghp_klmnopqrst c"), "a *** b *** c");
            assert_eq!(Log::reinigen("https://u:p@h/x https://v:q@i/y"), "https://***@h/x https://***@i/y");
        }

        #[test]
        fn schwaerzen_ersetzt_schluessel_ohne_zu_kuerzen_und_ohne_zeilen_zu_aendern() {
            let roh = "a sk-ant-api03-abcdefghijklmnop b\nghp_abcdefghijklmnopqrstuvwxyz12 c cio0123456789abcdefghijklmnop d";
            assert!(Log::verraet(roh), "Gegenprobe: der Rohtext verrät Schlüssel");
            let sauber = Log::schwaerzen(roh);
            assert_eq!(sauber, "a [geschwärzt] b\n[geschwärzt] c [geschwärzt] d");
            assert!(!Log::verraet(&sauber));
            for harmlos in ["Zeile\nzwei", "cio kurz", "cio0123456789abcdefghij", "decision ohne Schlüssel", "cio_0123456789abcdefghijklmnop"] {
                assert_eq!(Log::schwaerzen(harmlos), harmlos, "{harmlos}");
            }
            let lang = format!("{}\n{}", "ä".repeat(5_000), "x");
            assert_eq!(Log::schwaerzen(&lang), lang, "kein Kürzen, keine Steuerzeichen-Ersetzung");
            assert_ne!(Log::reinigen(&lang), lang, "Gegenprobe: reinigen kürzt für das Protokoll");
            assert_eq!(Log::schwaerzen("sk-ant-api03-abcdefghijklmnop|ghp_abcdefghij"), "[geschwärzt]|[geschwärzt]");
        }

        #[test]
        fn lesen_unter_liest_nur_gewoehnliche_dateien_unterhalb_der_basis() {
            let wurzel = super::ordner("lesen-unter");
            let basis = wurzel.join("berichte");
            fs::create_dir_all(basis.join("x")).expect("Ordner");
            fs::create_dir_all(wurzel.join("aussen")).expect("Ordner");
            fs::write(wurzel.join("geheim"), "sk-ant-api03-GEHEIMGEHEIMGEHEIM").expect("Geheimnis");
            fs::write(wurzel.join("aussen/bericht.md"), "AUSSEN").expect("Außen");
            fs::write(basis.join("x/bericht.md"), b"ok \xc3\xa4 \xff\n").expect("Bericht");
            assert_eq!(Ort::lesen_unter(&basis.join("x/bericht.md"), &basis).expect("gewöhnlich"), "ok ä \u{fffd}\n");
            assert_eq!(Ort::lesen_unter(&basis.join("x/fehlt.md"), &basis).expect_err("fehlt").kind(), io::ErrorKind::NotFound);
            assert!(Ort::lesen_unter(&basis.join("x"), &basis).is_err(), "ein Ordner ist keine Datei");

            std::os::unix::fs::symlink(wurzel.join("geheim"), basis.join("x/verweis.md")).expect("Verweis");
            assert!(fs::read_to_string(basis.join("x/verweis.md")).expect("Gegenprobe").contains("GEHEIM"), "gewöhnliches Lesen folgt dem Verweis");
            assert!(Ort::lesen_unter(&basis.join("x/verweis.md"), &basis).is_err(), "Verweis auf Datei");

            std::os::unix::fs::symlink(wurzel.join("aussen"), basis.join("y")).expect("Ordnerverweis");
            assert_eq!(fs::read_to_string(basis.join("y/bericht.md")).expect("Gegenprobe"), "AUSSEN", "gewöhnliches Lesen folgt dem Ordnerverweis");
            assert_eq!(Ort::lesen_unter(&basis.join("y/bericht.md"), &basis).expect_err("außerhalb").kind(), io::ErrorKind::PermissionDenied);
            assert!(Ort::lesen_unter(&wurzel.join("aussen/bericht.md"), &basis).is_err(), "Datei neben der Basis");
            assert!(Ort::lesen_unter(&basis.join("x/../../aussen/bericht.md"), &basis).is_err(), "Rückwärtspfad");

            std::os::unix::fs::symlink(&basis, wurzel.join("link")).expect("Basisverweis");
            assert_eq!(Ort::lesen_unter(&wurzel.join("link/x/bericht.md"), &basis).expect("Basis darf Verweis sein"), "ok ä \u{fffd}\n");
            fs::remove_dir_all(&wurzel).expect("aufräumen");
        }

        #[test]
        fn log_ordnet_felder_reinigt_steuerzeichen_und_kuerzt() {
            let log = Log::neu("Befehl", "git clone --quiet", &[("wo", "/srv/a"), ("dauer", "1.5 s"), ("ergebnis", "Code 0"), ("art", "x\ny")]);
            assert_eq!(
                (log.quelle.as_str(), log.was.as_str(), log.wo.as_str(), log.dauer.as_str(), log.ergebnis.as_str(), log.mehr.as_str()),
                ("Befehl", "git clone --quiet", "/srv/a", "1.5 s", "Code 0", "art=x?y")
            );
            assert_eq!(log.zeile(), "Befehl git clone --quiet wo=/srv/a dauer=1.5 s ergebnis=Code 0 art=x?y");
            let leer = Log::neu("Zustand", "gesichert", &[]);
            assert_eq!(leer.zeile(), "Zustand gesichert wo=- dauer=- ergebnis=- -");
            let lang = Log::neu("Test", "lang", &[("text", &"ä".repeat(500))]);
            assert_eq!(lang.mehr.chars().count(), "text=".len() + Log::LAENGE);
            assert_eq!(Log::reinigen(&format!("{}{TOKEN}", "a".repeat(195))), format!("{}***", "a".repeat(195)));
            assert_eq!(Log::verborgen("Git").zeile(), "Git [verborgen] wo=- dauer=- ergebnis=- -");
        }

        #[test]
        fn log_schreibt_ueber_tracing_mit_was_wo_dauer_ergebnis() {
            let ((), text) = mitschreiben(|| Log::write("Befehl", "git fetch", &[("wo", "/srv/x"), ("dauer", "0.2 s"), ("ergebnis", "Code 0"), ("grund", TOKEN)]));
            for teil in ["INFO", "quelle=Befehl", "was=git fetch", "wo=/srv/x", "dauer=0.2 s", "ergebnis=Code 0", "mehr=grund=***"] {
                assert!(text.contains(teil), "{teil} fehlt in {text}");
            }
            assert!(!text.contains(TOKEN), "{text}");
            let ((), sicherheit) = mitschreiben(|| crate::SecurityLog::event("login_failed", &[("ip", "10.0.0.1")]));
            assert!(sicherheit.contains("quelle=sicherheit") && sicherheit.contains("was=login_failed") && sicherheit.contains("mehr=ip=10.0.0.1"), "{sicherheit}");
        }

        #[test]
        fn base64_wie_python() {
            let faelle = [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")];
            for (roh, erwartet) in faelle {
                assert_eq!(Secret::base64(roh.as_bytes()), erwartet);
            }
            assert_eq!(Secret::base64(format!("x-access-token:{TOKEN}").as_bytes()), ANMELDUNG);
            assert_eq!(Secret::base64(&[0xff, 0xfe, 0xfd]), "//79");
        }

        #[test]
        fn entbase64_liest_wie_python_und_lehnt_kaputtes_ab() {
            for (roh, erwartet) in [("", ""), ("Zg==", "f"), ("Zm8=", "fo"), ("Zm9v", "foo"), ("Zm9vYg==", "foob"), ("Zm9v\nYmFy\n", "foobar"), (" Zm9v YmE= ", "fooba"), ("Zm9vYmFy\r\n", "foobar")] {
                assert_eq!(Secret::entbase64(roh).map(|bytes| String::from_utf8_lossy(&bytes).into_owned()), Some(erwartet.to_owned()), "{roh:?}");
            }
            assert_eq!(Secret::entbase64("//79"), Some(vec![0xff, 0xfe, 0xfd]));
            for kaputt in ["Z", "Zg", "Zg=", "Zm9", "Zg=a", "=Zg=", "Zg===", "Zm9vY", "Zm9v=Zm9v"] {
                assert_eq!(Secret::entbase64(kaputt), None, "{kaputt:?}");
            }
            let mut dice = Dice::new(0x5EED_0B64);
            for _ in 0..Dice::rounds(500) {
                let laenge = (dice.zahl() % 97) as usize;
                let roh: Vec<u8> = (0..laenge).map(|_| dice.zahl().to_le_bytes()[0]).collect();
                assert_eq!(Secret::entbase64(&Secret::base64(&roh)), Some(roh));
            }
        }

        #[test]
        fn base64url_ohne_fuellung_und_mit_eigenem_alphabet_und_beliebige_eingaben_bleiben_ruhig() {
            assert_eq!(Secret::base64url(&[0xff, 0xfe, 0xfd]), "__79", "Alphabet - und _ statt + und /");
            assert_eq!(Secret::base64url(&[0xfb, 0xef]), "--8", "ohne Füllung");
            assert_eq!(Secret::base64url(b"f"), "Zg");
            assert_eq!(Secret::base64url(b""), "");
            for (text, erwartet) in [("Zg", b"f".to_vec()), ("Zm8", b"fo".to_vec()), ("Zm9v", b"foo".to_vec()), ("__79", vec![0xff, 0xfe, 0xfd])] {
                assert_eq!(Secret::entbase64url(text), Some(erwartet), "{text}");
            }
            for kaputt in ["", "Z", "Zg==", "Zm9v YmE", "Zm+v", "Zm/v", "Zm9vY", "ä", "-", "Zm9v\n"] {
                assert_eq!(Secret::entbase64url(kaputt), None, "Gegenprobe: {kaputt:?}");
            }
            let mut dice = Dice::new(0x5EED_0B65);
            for _ in 0..Dice::rounds(500) {
                let laenge = 1 + (dice.zahl() % 97) as usize;
                let roh: Vec<u8> = (0..laenge).map(|_| dice.zahl().to_le_bytes()[0]).collect();
                let text = Secret::base64url(&roh);
                assert!(!text.contains(['+', '/', '=']));
                assert_eq!(Secret::entbase64url(&text), Some(roh));
                let rauschen: String = (0..laenge).map(|_| char::from(dice.zahl().to_le_bytes()[0])).collect();
                let _ = Secret::entbase64url(&rauschen);
            }
        }

        #[test]
        fn vapid_schluessel_sind_zufaellig_brauchbar_und_unbrauchbares_wird_abgewiesen() {
            let (eins, zwei) = (Vapid::erzeugen().expect("Schlüssel"), Vapid::erzeugen().expect("Schlüssel"));
            assert_ne!(eins, zwei, "jedes Paar ist neu");
            assert_eq!(Secret::entbase64url(&eins).map(|bytes| bytes.len()), Some(32));
            let oeffentlich = Secret::entbase64url(&Vapid::oeffentlich(&eins).expect("öffentlich")).expect("Punkt");
            assert_eq!((oeffentlich.len(), oeffentlich[0]), (65, 4));
            assert_eq!(Vapid::oeffentlich(&eins), Vapid::oeffentlich(&eins), "aus demselben privaten Schlüssel folgt derselbe öffentliche");
            assert_ne!(Vapid::oeffentlich(&eins), Vapid::oeffentlich(&zwei));
            assert!(Vapid::oeffentlich("IQ9Ur0ykXoHS9gzfYX0aBjy9lvdrjx_PFUXmie9YRcY").is_ok(), "Gegenprobe: ein bekannter Schlüssel gilt");
            for kaputt in ["", "kurz", "!!!", &"A".repeat(60), &Secret::base64url(&[0_u8; 32]), &Secret::base64url(&[7_u8; 31])] {
                assert!(Vapid::oeffentlich(kaputt).is_err(), "{kaputt:?}");
            }
            let mut dice = Dice::new(0x5EED_0B66);
            for _ in 0..Dice::rounds(300) {
                let laenge = (dice.zahl() % 70) as usize;
                let roh: Vec<u8> = (0..laenge).map(|_| dice.zahl().to_le_bytes()[0]).collect();
                let zufall = Secret::base64url(&roh);
                assert_eq!(Vapid::oeffentlich(&zufall).is_ok(), laenge == 32 && Vapid::oeffentlich(&zufall).is_ok(), "{laenge}");
                let _ = Vapid::oeffentlich(&String::from_utf8_lossy(&roh));
            }
        }

        #[test]
        fn befehl_liefert_ausgabe_ordner_eingabe_und_umgebung() {
            let ordner = super::ordner("befehl");
            let prozesse = Prozesse;
            assert_eq!(Befehl::neu(["sh", "-c", "printf '  hallo \\n\\n'"]).ausfuehren(&prozesse).ok().as_deref(), Some("hallo"));
            assert_eq!(Befehl::neu(["pwd"]).im(&ordner).ausfuehren(&prozesse).ok().map(PathBuf::from), Some(ordner.canonicalize().expect("echt")));
            assert_eq!(Befehl::neu(["cat"]).mit_eingabe(Some("Brief\nzwei")).ausfuehren(&prozesse).ok().as_deref(), Some("Brief\nzwei"));
            assert_eq!(Befehl::neu(["cat"]).ausfuehren(&prozesse).ok().as_deref(), Some(""));
            let umgebung = vec![(OsString::from("PATH"), env::var_os("PATH").unwrap_or_default()), (OsString::from("WERFT_PROBE"), OsString::from("ja"))];
            let gesehen = Befehl::neu(["sh", "-c", "printf '%s|%s' \"$WERFT_PROBE\" \"${HOME:-ohne}\""]).mit_umgebung(umgebung).ausfuehren(&prozesse).ok();
            assert_eq!(gesehen.as_deref(), Some("ja|ohne"));
            assert_eq!(Befehl::neu(["sh", "-c", "printf 'ä\\377'"]).ausfuehren(&prozesse).ok().as_deref(), Some("ä\u{fffd}"));
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        #[test]
        fn befehl_meldet_code_zeitgrenze_start_und_regeln() {
            let prozesse = Prozesse;
            let fehler = |befehl: Befehl| befehl.ausfuehren(&prozesse).err().map(|fehlschlag| fehlschlag.to_string());
            assert_eq!(fehler(Befehl::neu(["sh", "-c", "echo aus; echo ' kaputt ' >&2; exit 3", "x"])).as_deref(), Some("sh -c echo aus; echo ' kaputt ' >&2; exit 3 scheiterte: kaputt"));
            assert_eq!(fehler(Befehl::neu(["sh", "-c", "echo nur-aus; exit 1"])).as_deref(), Some("sh -c echo nur-aus; exit 1 scheiterte: nur-aus"));
            let lang = fehler(Befehl::neu(["sh", "-c", "printf 'y%.0s' $(seq 1 2000) >&2; printf 'ENDE' >&2; exit 1"])).expect("rot");
            assert_eq!(lang.split_once("scheiterte: ").map(|(_, ende)| ende.to_string()), Some(format!("{}ENDE", "y".repeat(Befehl::MELDUNG - 4))));
            let beginn = Instant::now();
            let zeit = Befehl::neu(["sleep", "5"]).mit_zeit(Duration::from_millis(150)).ausfuehren(&prozesse);
            assert!(beginn.elapsed() < Duration::from_secs(3));
            assert!(matches!(zeit, Err(Fehlschlag::Zeit { ref kopf, ref wo, sekunden: 0 }) if kopf == "sleep 5" && wo == "."));
            assert!(matches!(Befehl::neu(["werft-gibt-es-nicht"]).ausfuehren(&prozesse), Err(Fehlschlag::Start { .. })));
            let leer = Befehl::neu(Vec::<OsString>::new());
            assert_eq!(leer.broken(), vec!["Ein Programm ist angegeben"]);
            assert!(matches!(leer.ausfuehren(&prozesse), Err(Fehlschlag::Start { .. })));
            let null = Befehl::neu(["true"]).mit_zeit(Duration::ZERO);
            assert_eq!(null.broken(), vec!["Die Zeitgrenze ist größer als null"]);
            assert!(null.ausfuehren(&attrappe(0)).is_err());
            assert!(Befehl::neu(["true"]).broken().is_empty());
            assert_eq!(Befehl::neu(["true"]).zeit, Duration::from_secs(600));
            let signal = Befehl::neu(["sh", "-c", "kill -9 $$"]).ausfuehren(&prozesse).err().map(|fehlschlag| fehlschlag.to_string());
            assert_eq!(signal.as_deref(), Some("sh -c kill -9 $$ scheiterte: "));
        }

        #[test]
        fn befehl_stroemt_zeilen_und_beendet_die_ganze_gruppe() {
            let prozesse = Prozesse;
            let mut gesehen = Vec::new();
            let fertig = Befehl::neu(["sh", "-c", "echo eins; echo zwei >&2; printf 'drei'; exit 4"]).strom(&prozesse, &mut |zeile| gesehen.push(zeile.to_owned()));
            assert_eq!(fertig.map(|ausgabe| ausgabe.code).ok(), Some(4));
            assert_eq!(gesehen, ["eins\n", "drei"], "Zeilen wie Pythons stdout-Iteration, stderr verworfen");
            let mut gesehen = Vec::new();
            let beginn = Instant::now();
            let zeit = Befehl::neu(["sh", "-c", "sleep 60 & echo $!; wait"]).mit_zeit(Duration::from_millis(300)).strom(&prozesse, &mut |zeile| gesehen.push(zeile.trim().to_owned()));
            assert!(matches!(zeit, Err(Fehlschlag::Zeit { .. })), "Zeitgrenze gemeldet");
            assert!(beginn.elapsed() < Duration::from_secs(20));
            let enkel: u32 = gesehen.first().and_then(|zeile| zeile.parse().ok()).expect("Prozessnummer des Enkels");
            let lebt = || fs::read_to_string(format!("/proc/{enkel}/stat")).is_ok_and(|stat| !stat.rsplit(')').next().is_some_and(|rest| rest.trim_start().starts_with('Z')));
            let frist = Instant::now() + Duration::from_secs(5);
            while lebt() && Instant::now() < frist {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(!lebt(), "auch der Enkel der Prozessgruppe ist beendet wie os.killpg");
            let start = Befehl::neu(["werft-gibt-es-nicht"]).strom(&prozesse, &mut |_| {});
            assert!(matches!(start, Err(Fehlschlag::Start { .. })));
            let mut attrappe_zeilen = Vec::new();
            assert!(Befehl::neu(["x"]).strom(&attrappe(0), &mut |zeile| attrappe_zeilen.push(zeile.to_owned())).is_ok());
            assert_eq!(attrappe_zeilen, [" fertig "], "Attrappen strömen ihre Ausgabe zeilenweise");
        }

        #[test]
        fn befehl_protokolliert_was_wo_dauer_ergebnis() {
            let (ergebnis, text) = mitschreiben(|| Befehl::neu(["git", "-C", "/srv/x", "status"]).im("/srv/x").ausfuehren(&attrappe(0)));
            assert_eq!(ergebnis.ok().as_deref(), Some("fertig"));
            for teil in ["quelle=Befehl", "was=git -C /srv/x", "wo=/srv/x", "dauer=0.0 s", "ergebnis=Code 0"] {
                assert!(text.contains(teil), "{teil} fehlt in {text}");
            }
            let (_, rot) = mitschreiben(|| Befehl::neu(["git", "push"]).ausfuehren(&attrappe(1)));
            assert!(rot.contains("wo=.") && rot.contains("ergebnis=Code 1"), "{rot}");
            let (_, zeit) = mitschreiben(|| Befehl::neu(["sleep", "5"]).mit_zeit(Duration::from_millis(50)).ausfuehren(&Prozesse));
            assert!(zeit.contains("ergebnis=sleep 5 in .: Zeitlimit 0 s überschritten"), "{zeit}");
        }

        #[test]
        fn git_traegt_token_nur_in_der_umgebung_wie_python() {
            let wurzel = super::ordner("git-token");
            let ziel = wurzel.join("projekte").join("demo");
            let git = Git::mit(&ziel, Some(TOKEN), Git::<Attrappe>::QUELLE, attrappe(0));
            let (ergebnis, text) = mitschreiben(|| git.holen("LEVOGNE/Demo", "main"));
            assert!(ergebnis.is_ok());
            assert!(wurzel.join("projekte").is_dir());
            let aufrufe = git.prozess.aufrufe.borrow();
            let argumente: Vec<String> = aufrufe.iter().map(|(argumente, _, _)| argumente.join(" ")).collect();
            let ort = ziel.display();
            assert_eq!(
                argumente,
                [
                    format!("git clone --quiet https://github.com/LEVOGNE/Demo.git {ort}"),
                    format!("git -C {ort} fetch --quiet --prune origin"),
                    format!("git -C {ort} checkout --quiet --detach origin/main"),
                    format!("git -C {ort} reset --quiet --hard origin/main"),
                    format!("git -C {ort} clean -fdq"),
                ]
            );
            fs::remove_dir_all(&wurzel).expect("aufräumen");
            for (argumente, umgebung, eingabe) in aufrufe.iter() {
                let wert = |name: &str| umgebung.iter().find(|(bekannt, _)| bekannt == name).map(|(_, wert)| wert.as_str());
                assert_eq!(wert("GIT_TERMINAL_PROMPT"), Some("0"));
                assert_eq!(wert("GIT_CONFIG_COUNT"), Some("1"));
                assert_eq!(wert("GIT_CONFIG_KEY_0"), Some("http.https://github.com/.extraheader"));
                assert_eq!(wert("GIT_CONFIG_VALUE_0"), Some(format!("AUTHORIZATION: basic {ANMELDUNG}").as_str()));
                assert_eq!(umgebung.iter().filter(|(name, _)| name == "GIT_TERMINAL_PROMPT").count(), 1);
                assert!(argumente.iter().all(|teil| !teil.contains(TOKEN) && !teil.contains(ANMELDUNG)));
                assert_eq!(eingabe, &None);
            }
            assert_eq!(text.matches("quelle=Befehl").count(), 5, "{text}");
            assert!(!text.contains(TOKEN) && !text.contains(ANMELDUNG), "{text}");
            let ohne = Git::mit("/tmp/x", None, Git::<Attrappe>::QUELLE, attrappe(0));
            assert!(ohne.umgebung.iter().all(|(name, _)| name != "GIT_CONFIG_VALUE_0" || env::var_os("GIT_CONFIG_VALUE_0").is_some()));
            let leer = Git::mit("/tmp/x", Some(""), Git::<Attrappe>::QUELLE, attrappe(0));
            assert_eq!(leer.umgebung.len(), ohne.umgebung.len());
            assert_eq!(Git::neu("/tmp/x", None).quelle, "https://github.com/");
        }

        #[test]
        fn git_aufruf_reicht_eingabe_durch_und_meldet_fehler() {
            let git = Git::mit("/srv/x", None, Git::<Attrappe>::QUELLE, attrappe(128));
            let fehler = git.aufruf(&["commit", "-F", "-"], Some("Nachricht")).err().map(|fehlschlag| fehlschlag.to_string());
            assert_eq!(fehler.as_deref(), Some("git -C /srv/x scheiterte: kaputt"));
            assert_eq!(git.prozess.aufrufe.borrow()[0].2.as_deref(), Some("Nachricht"));
            assert!(git.holen("o/r", "main").is_err());
            assert_eq!(git.prozess.aufrufe.borrow().len(), 2);
        }

        #[test]
        fn git_flicken_behaelt_die_leerzeile_am_ende_des_patches() {
            let wurzel = super::ordner("git-flicken");
            let arbeit = wurzel.join("arbeit");
            let git = repo(&arbeit);
            git.aufruf(&["init", "--quiet", "--initial-branch=main"], None).expect("init");
            fs::write(arbeit.join("datei.txt"), "a\nb\nc\n\nd\n").expect("schreiben");
            git.aufruf(&["add", "-A"], None).expect("add");
            git.aufruf(&["-c", "user.name=Werft", "-c", "user.email=werft@example.invalid", "commit", "--quiet", "-m", "eins"], None).expect("commit");
            fs::write(arbeit.join("datei.txt"), "A\nb\nc\n\nd\n").expect("ändern");
            git.aufruf(&["add", "-A"], None).expect("add");
            let patch = git.flicken(&["diff", "--cached", "--binary", "HEAD"]).expect("patch");
            assert!(patch.ends_with("\n c\n \n"), "{patch:?}");
            let klon = wurzel.join("klon");
            let (quelle, ziel) = (arbeit.to_string_lossy().into_owned(), klon.to_string_lossy().into_owned());
            Befehl::neu(["git", "clone", "--quiet", quelle.as_str(), ziel.as_str()]).ausfuehren(&Prozesse).expect("klonen");
            let frisch = Git::neu(&klon, None);
            let datei = wurzel.join("reparatur.patch");
            let pfad = datei.to_string_lossy().into_owned();
            fs::write(&datei, &patch).expect("patch schreiben");
            frisch.aufruf(&["apply", "--check", pfad.as_str()], None).expect("git apply --check nimmt den ungekürzten Patch an");
            fs::write(&datei, format!("{}\n", patch.trim())).expect("gekürzt schreiben");
            assert!(matches!(frisch.aufruf(&["apply", "--check", pfad.as_str()], None), Err(Fehlschlag::Code { .. })), "der gekürzte Patch muss scheitern");
            fs::remove_dir_all(&wurzel).expect("aufräumen");
        }

        fn repo(ordner: &Path) -> Git {
            fs::create_dir_all(ordner).expect("Ordner");
            Git::neu(ordner, None)
        }

        fn einchecken(git: &Git, datei: &str, inhalt: &str) -> String {
            fs::write(git.ordner.join(datei), inhalt).expect("schreiben");
            git.aufruf(&["add", "-A"], None).expect("add");
            git.aufruf(&["-c", "user.name=Werft", "-c", "user.email=werft@example.invalid", "commit", "--quiet", "-m", inhalt], None).expect("commit");
            git.aufruf(&["push", "--quiet", "origin", "HEAD:main"], None).expect("push");
            git.aufruf(&["rev-parse", "HEAD"], None).expect("rev-parse")
        }

        #[test]
        fn git_holt_aus_lokalem_repo_ohne_netz() {
            let wurzel = super::ordner("git");
            let quelle = repo(&wurzel.join("quelle").join("o").join("r.git"));
            quelle.aufruf(&["init", "--quiet", "--bare", "--initial-branch=main"], None).expect("bare");
            let arbeit = repo(&wurzel.join("arbeit"));
            arbeit.aufruf(&["init", "--quiet", "--initial-branch=main"], None).expect("init");
            arbeit.aufruf(&["remote", "add", "origin", &quelle.ordner.to_string_lossy()], None).expect("remote");
            fs::write(arbeit.ordner.join("bleibt.txt"), "fest").expect("bleibt");
            let erster = einchecken(&arbeit, "datei.txt", "eins");
            let ziel = wurzel.join("projekte").join("tief").join("r");
            let basis = format!("file://{}/", wurzel.join("quelle").display());
            let git = Git::mit(&ziel, Some(TOKEN), &basis, Prozesse);
            let ((), text) = mitschreiben(|| git.holen("o/r", "main").expect("erstes holen"));
            assert_eq!(fs::read_to_string(ziel.join("datei.txt")).expect("geholt"), "eins");
            assert_eq!(git.aufruf(&["rev-parse", "HEAD"], None).expect("HEAD"), erster);
            assert!(text.contains("was=git clone --quiet") && !text.contains(TOKEN) && !text.contains(ANMELDUNG), "{text}");
            let zweiter = einchecken(&arbeit, "datei.txt", "zwei");
            fs::write(ziel.join("bleibt.txt"), "verändert").expect("ändern");
            fs::write(ziel.join("fremd.txt"), "weg").expect("fremd");
            git.holen("o/r", "main").expect("zweites holen");
            assert_eq!(fs::read_to_string(ziel.join("datei.txt")).expect("neu"), "zwei");
            assert_eq!(fs::read_to_string(ziel.join("bleibt.txt")).expect("zurückgesetzt"), "fest");
            assert!(!ziel.join("fremd.txt").exists());
            assert_eq!(git.aufruf(&["rev-parse", "HEAD"], None).expect("HEAD"), zweiter);
            assert_eq!(git.aufruf(&["symbolic-ref", "-q", "HEAD"], None).err().map(|fehlschlag| matches!(fehlschlag, Fehlschlag::Code { .. })), Some(true));
            let fehlt = Git::mit(wurzel.join("projekte").join("fehlt"), None, &basis, Prozesse).holen("o/gibt-es-nicht", "main").err().map(|fehlschlag| fehlschlag.to_string());
            assert!(fehlt.as_deref().is_some_and(|text| text.starts_with("git clone --quiet scheiterte: ")), "{fehlt:?}");
            assert!(matches!(git.holen("o/r", "gibt-es-nicht"), Err(Fehlschlag::Code { .. })));
            let blockiert = Git::mit(wurzel.join("arbeit").join("datei.txt").join("r"), None, &basis, Prozesse).holen("o/r", "main");
            assert!(matches!(blockiert, Err(Fehlschlag::Ordner { .. })));
            fs::remove_dir_all(&wurzel).expect("aufräumen");
        }

        fn python_texte() -> Vec<String> {
            let quelle = include_str!("../strecke/strecke.py");
            let start = quelle.find("    TAFEL = (").expect("TAFEL in strecke.py");
            let ende = start + quelle[start..].find("\n    )\n").expect("Ende der TAFEL");
            let mut texte: Vec<String> = Vec::new();
            let mut zwischen = String::new();
            let mut teile = quelle[start..ende].split('"');
            zwischen.push_str(teile.next().unwrap_or_default());
            while let (Some(text), Some(danach)) = (teile.next(), teile.next()) {
                match texte.last_mut() {
                    Some(letzter) if zwischen.trim().is_empty() => letzter.push_str(text),
                    _ => texte.push(text.to_string()),
                }
                zwischen = danach.to_string();
            }
            texte
        }

        #[test]
        fn sprache_tafel_ist_wortgleich_mit_python() {
            let texte = python_texte();
            let mut erwartet = Vec::new();
            for sprache in Sprache::TAFEL {
                erwartet.push(sprache.kennung.to_string());
                erwartet.push(sprache.titel.to_string());
                erwartet.extend(sprache.marker.iter().map(|marker| marker.to_string()));
                erwartet.push(sprache.hinweis.to_string());
            }
            assert_eq!(texte, erwartet);
        }

        #[test]
        fn sprache_erkennt_wie_python() {
            let ordner = super::ordner("sprache");
            assert!(Sprache::alle(&ordner).is_empty());
            assert!(Sprache::erkennen(&ordner).is_none());
            assert!(Sprache::sicht(&ordner).is_none());
            assert_eq!(Sprache::vorspann(&ordner), "");
            fs::create_dir_all(ordner.join("Cargo.toml")).expect("Ordner statt Datei");
            fs::create_dir_all(ordner.join("static")).expect("static");
            fs::write(ordner.join("static").join("app.js"), "").expect("app.js");
            assert_eq!(Sprache::alle(&ordner).iter().map(|sprache| sprache.kennung).collect::<Vec<_>>(), ["javascript"]);
            fs::write(ordner.join("main.py"), "").expect("main.py");
            assert_eq!(Sprache::alle(&ordner).iter().map(|sprache| sprache.kennung).collect::<Vec<_>>(), ["python", "javascript"]);
            fs::remove_dir(ordner.join("Cargo.toml")).expect("Ordner weg");
            fs::write(ordner.join("Cargo.toml"), "").expect("Cargo.toml");
            assert_eq!(Sprache::alle(&ordner).iter().map(|sprache| sprache.kennung).collect::<Vec<_>>(), ["rust", "python", "javascript"]);
            let rust = Sprache::erkennen(&ordner).expect("Rust");
            assert_eq!((rust.kennung, rust.titel), ("rust", "Rust"));
            let sicht = Sprache::sicht(&ordner).expect("Sicht");
            assert_eq!(JsonSchreiber::DATEI.text(&sicht), "{\n \"kennung\": \"rust\",\n \"titel\": \"Rust\"\n}");
            assert_eq!(Sprache::vorspann(&ordner), format!("{}\n\n", rust.hinweis));
            assert!(Sprache::vorspann(&ordner).starts_with("Projektsprache: Rust. Arbeite nur mit rustup und cargo."));
            fs::remove_dir_all(&ordner).expect("aufräumen");
        }

        fn kopf(gesuch: &Gesuch) -> Vec<(&str, &str)> {
            gesuch.kopf.iter().map(|(name, wert)| (name.as_str(), wert.as_str())).collect()
        }

        #[test]
        fn github_schickt_kopfzeilen_bearer_und_inhalt_wie_python() {
            let netz = Netzattrappe::mit(vec![Netzattrappe::antwort(201, br#"{"number": 7}"#)]);
            let github = GitHub::mit("LEVOGNE/Werft", Some(TOKEN), netz);
            let daten = JsonLeser::lesen("{\"titel\": \"ä\", \"n\": [1, 2.5, null, true]}".as_bytes()).expect("lesbar");
            let antwort = github.aufrufen("POST", "/pulls", Some(&daten), true).expect("Antwort");
            assert_eq!(JsonSchreiber::ZEILE.text(&antwort), r#"{"number": 7}"#);
            let gesuche = github.anfrage.gesuche();
            assert_eq!(gesuche.len(), 1);
            let gesuch = &gesuche[0];
            assert_eq!(gesuch.methode, "POST");
            assert_eq!(gesuch.adresse, "https://api.github.com/repos/LEVOGNE/Werft/pulls");
            assert_eq!(gesuch.zeit, Duration::from_secs(30));
            let bearer = format!("Bearer {TOKEN}");
            assert_eq!(
                kopf(gesuch),
                vec![
                    ("Accept", "application/vnd.github+json"),
                    ("User-Agent", "tower-freigabe"),
                    ("X-GitHub-Api-Version", "2022-11-28"),
                    ("Authorization", bearer.as_str()),
                    ("Content-Type", "application/json")
                ]
            );
            let soll = format!("{{\"titel\": \"{}u00e4\", \"n\": [1, 2.5, null, true]}}", '\\');
            assert_eq!(gesuch.inhalt.as_deref(), Some(soll.as_bytes()));
            assert_eq!(gesuch.kopfwert("authorization"), Some(bearer.as_str()));
        }

        #[test]
        fn github_ohne_anmeldung_oder_ohne_schluessel_sendet_keinen_bearer() {
            for (schluessel, anmelden) in [(Some(TOKEN), false), (None, true), (Some(""), true)] {
                let netz = Netzattrappe::mit(vec![Netzattrappe::antwort(204, b"")]);
                let github = GitHub::mit("o/r", schluessel, netz);
                let antwort = github.konto("GET", "/user/repos", None, anmelden).expect("Antwort");
                assert!(matches!(antwort, JsonWert::Tafel(paare) if paare.is_empty()), "leere Antwort wird zu {{}} wie Python");
                let gesuch = &github.anfrage.gesuche()[0];
                assert_eq!(gesuch.adresse, "https://api.github.com/user/repos");
                assert_eq!(gesuch.kopfwert("Authorization"), None, "{schluessel:?} {anmelden}");
                assert_eq!(gesuch.kopfwert("Content-Type"), None);
                assert_eq!(gesuch.inhalt, None);
            }
            let netz = Netzattrappe::mit(vec![Netzattrappe::antwort(200, b"{}")]);
            let github = GitHub::mit("o/r", None, netz);
            github.aufrufen("PUT", "/x", Some(&JsonWert::Nichts), true).expect("Antwort");
            assert_eq!(github.anfrage.gesuche()[0].inhalt, None, "None wie Python: kein Inhalt");
        }

        #[test]
        fn github_meldet_fehler_mit_methode_pfad_code_und_auszug_wie_python() {
            let lang = "x".repeat(400);
            let faelle: Vec<(u16, Vec<u8>, String)> = vec![
                (404, lang.clone().into_bytes(), format!("GitHub GET /repos/o/r/hooks: 404 {}", &lang[..300])),
                (500, Vec::new(), "GitHub GET /repos/o/r/hooks: 500 ".to_string()),
                (422, b"kaputt \xff ende".to_vec(), "GitHub GET /repos/o/r/hooks: 422 kaputt \u{fffd} ende".to_string()),
                (304, b"{}".to_vec(), "GitHub GET /repos/o/r/hooks: 304 {}".to_string()),
            ];
            for (code, inhalt, soll) in faelle {
                let github = GitHub::mit("o/r", Some(TOKEN), Netzattrappe::mit(vec![Netzattrappe::antwort(code, &inhalt)]));
                let fehler = github.aufrufen("GET", "/hooks", None, true).expect_err("Fehler");
                assert!(matches!(fehler, Netzfehler::Code { code: gemeldet, .. } if gemeldet == code));
                assert_eq!(fehler.to_string(), soll);
            }
            let github = GitHub::mit("o/r", None, Netzattrappe::mit(vec![Netzattrappe::antwort(200, b"kein json")]));
            let fehler = github.aufrufen("GET", "/hooks", None, true).expect_err("kein JSON");
            assert!(fehler.to_string().starts_with("GitHub GET /repos/o/r/hooks: Antwort ist kein JSON: "), "{fehler}");
            let github = GitHub::mit("o/r", None, Netzattrappe::mit(Vec::new()));
            let fehler = github.aufrufen("GET", "/hooks", None, true).expect_err("kein Netz");
            assert_eq!(fehler.to_string(), "GET https://api.github.com/repos/o/r/hooks: nicht erreichbar: keine Antwort vorbereitet");
        }

        #[test]
        fn anfrage_protokolliert_was_wo_dauer_ergebnis_und_nie_den_token() {
            let github = GitHub::mit("o/r", Some(TOKEN), Netzattrappe::mit(vec![Netzattrappe::antwort(401, format!("Bearer {TOKEN} abgelehnt").as_bytes())]));
            let (fehler, text) = mitschreiben(|| github.aufrufen("DELETE", "/hooks/1", None, true).expect_err("401"));
            assert!(text.contains("Gesuch anfrage wo=DELETE https://api.github.com/repos/o/r/hooks/1 dauer="), "{text}");
            assert!(text.contains("ergebnis=Code 401 mit "), "{text}");
            assert!(!text.contains(TOKEN), "{text}");
            assert!(matches!(fehler, Netzfehler::Code { code: 401, .. }));
            let (_, text) = mitschreiben(|| Gesuch::neu("GET", format!("https://example.org/?token={TOKEN}"), Duration::from_secs(1)).schicken(&Netzattrappe::mit(Vec::new())));
            assert!(!text.contains(TOKEN) && text.contains(Log::MASKE), "{text}");
        }

        #[test]
        fn gesuch_regeln_halten_kaputte_anfragen_vor_dem_netz_auf() {
            const HTTPS: &str = "Die Adresse beginnt mit https:// oder zielt mit http:// auf einen Port dieses Rechners";
            let gut = Gesuch::neu("GET", "https://crates.io/api/v1/crates/serde", Duration::from_secs(5));
            assert!(gut.broken().is_empty());
            for lokal in ["http://127.0.0.1:9001/", "http://127.0.0.1:9020", "http://127.0.0.1:1/pfad@x"] {
                assert!(Gesuch::neu("GET", lokal, Duration::from_secs(5)).broken().is_empty(), "{lokal}");
            }
            let faelle = [
                (Gesuch::neu("get", "https://x", Duration::from_secs(1)), "Die Methode ist ein HTTP-Wort in Großbuchstaben"),
                (Gesuch::neu("", "https://x", Duration::from_secs(1)), "Die Methode ist ein HTTP-Wort in Großbuchstaben"),
                (Gesuch::neu("GET", "http://x", Duration::from_secs(1)), HTTPS),
                (Gesuch::neu("GET", "https://", Duration::from_secs(1)), HTTPS),
                (Gesuch::neu("GET", "http://127.0.0.1", Duration::from_secs(1)), HTTPS),
                (Gesuch::neu("GET", "http://127.0.0.1:/", Duration::from_secs(1)), HTTPS),
                (Gesuch::neu("GET", "http://127.0.0.1:0/", Duration::from_secs(1)), HTTPS),
                (Gesuch::neu("GET", "http://127.0.0.1:65536/", Duration::from_secs(1)), HTTPS),
                (Gesuch::neu("GET", "http://127.0.0.1:9001@example.org/", Duration::from_secs(1)), HTTPS),
                (Gesuch::neu("GET", "http://127.0.0.1.example.org:9001/", Duration::from_secs(1)), HTTPS),
                (Gesuch::neu("GET", "http://localhost:9001/", Duration::from_secs(1)), HTTPS),
                (Gesuch::neu("GET", "https://x", Duration::ZERO), "Die Zeitgrenze ist größer als null"),
            ];
            for (gesuch, regel) in faelle {
                assert_eq!(gesuch.broken(), vec![regel]);
                let netz = Netzattrappe::mit(vec![Netzattrappe::antwort(200, b"{}")]);
                let fehler = gesuch.schicken(&netz).expect_err("gesperrt");
                assert!(fehler.to_string().ends_with(regel), "{fehler}");
                assert!(netz.gesuche().is_empty(), "nie ins Netz");
            }
        }

        #[test]
        fn echte_verdrahtung_baut_dieselben_gesuche_ohne_netz() {
            let github = GitHub::neu("o/r", Some(TOKEN));
            let gesuch = github.gesuch("GET", "/repos/o/r", None, true);
            assert_eq!(gesuch.adresse, "https://api.github.com/repos/o/r");
            assert_eq!(gesuch.kopfwert("Authorization"), Some(format!("Bearer {TOKEN}").as_str()));
            assert!(gesuch.broken().is_empty());
            let crates = Crates::neu();
            assert!(crates.merker().is_empty());
            assert!((crates.uhr)() > 1.7e9);
        }

        #[test]
        fn crates_adresse_kodiert_wie_pythons_quote() {
            for (name, soll) in [("serde", "serde"), ("a b/ä", "a%20b/%C3%A4"), ("x?y#z&~_.-", "x%3Fy%23z%26~_.-"), ("", "")] {
                assert_eq!(Crates::<Https>::adresse(name), format!("https://crates.io/api/v1/crates/{soll}"));
            }
        }

        fn zertifikat(name: &str, adresse: &str, attrappe: &Opensslattrappe) -> (Zertifikat<Opensslattrappe>, PathBuf) {
            let ordner = crate::fundament::tests::ordner(name).join("tls");
            (Zertifikat::mit(ordner.clone(), adresse, attrappe.clone()), ordner)
        }

        fn aufruf(teile: &[&str]) -> Vec<String> {
            std::iter::once("openssl").chain(teile.iter().copied()).map(String::from).collect()
        }

        fn modus(pfad: &Path) -> u32 {
            use std::os::unix::fs::PermissionsExt as _;
            fs::metadata(pfad).expect("Datei").permissions().mode() & 0o777
        }

        fn neu_aufrufe(d: &str, adresse: &str) -> Vec<Vec<String>> {
            let pfad = |name: &str| format!("{d}/{name}");
            vec![
                aufruf(&["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", &pfad("ca.key")]),
                aufruf(&[
                    "req",
                    "-x509",
                    "-new",
                    "-key",
                    &pfad("ca.key"),
                    "-sha256",
                    "-days",
                    "3650",
                    "-subj",
                    "/CN=Werft CA/O=Werft",
                    "-addext",
                    "basicConstraints=critical,CA:TRUE",
                    "-addext",
                    "keyUsage=critical,keyCertSign,cRLSign",
                    "-out",
                    &pfad("ca.crt"),
                ]),
                aufruf(&["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", &pfad("server.key.neu")]),
                aufruf(&["req", "-new", "-key", &pfad("server.key.neu"), "-subj", &format!("/CN={adresse}"), "-out", &pfad("server.csr")]),
                aufruf(&[
                    "x509",
                    "-req",
                    "-in",
                    &pfad("server.csr"),
                    "-CA",
                    &pfad("ca.crt"),
                    "-CAkey",
                    &pfad("ca.key"),
                    "-CAcreateserial",
                    "-days",
                    "397",
                    "-sha256",
                    "-extfile",
                    &pfad("server.ext"),
                    "-out",
                    &pfad("server.crt.neu"),
                ]),
            ]
        }

        #[test]
        fn zertifikat_legt_stelle_und_server_mit_den_argumenten_von_python_an() {
            let attrappe = Opensslattrappe::neu(false);
            let (zertifikat, ordner) = zertifikat("zertifikat-neu", "10.0.0.5", &attrappe);
            assert!(zertifikat.broken().is_empty());
            assert!(zertifikat.sicherstellen().expect("anlegen"));
            assert_eq!(attrappe.aufrufe(), neu_aufrufe(&ordner.to_string_lossy(), "10.0.0.5"));
            assert_eq!(
                fs::read_to_string(ordner.join("server.ext")).expect("Erweiterung"),
                "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:10.0.0.5\n"
            );
            for name in ["ca.key", "ca.crt", "server.key", "server.crt"] {
                assert!(ordner.join(name).is_file(), "{name}");
            }
            for name in ["server.key.neu", "server.crt.neu"] {
                assert!(!ordner.join(name).exists(), "{name} bleibt nicht liegen");
            }
            assert_eq!((modus(&ordner), modus(&ordner.join("server.key")), modus(&ordner.join("server.crt"))), (0o700, 0o600, 0o600));
            assert!(fs::read_to_string(ordner.join("server.key")).expect("Schlüssel").starts_with("ATTRAPPE ecparam"));
            assert!(fs::read_to_string(ordner.join("server.crt")).expect("Zertifikat").starts_with("ATTRAPPE x509"));
        }

        #[test]
        fn zertifikat_gueltig_bleibt_unberuehrt_ablaufend_wird_ersetzt_ohne_neue_stelle() {
            let attrappe = Opensslattrappe::neu(false);
            let (zertifikat, ordner) = zertifikat("zertifikat-pruefen", "10.0.0.5", &attrappe);
            zertifikat.sicherstellen().expect("anlegen");
            let stelle = fs::read(ordner.join("ca.key")).expect("ca.key");
            let alt = fs::read(ordner.join("server.crt")).expect("alt");
            let d = ordner.to_string_lossy();
            let frist = aufruf(&["x509", "-checkend", "2592000", "-noout", "-in", &format!("{d}/server.crt")]);
            attrappe.aufrufe.lock().expect("Sperre").clear();
            assert!(!zertifikat.sicherstellen().expect("gültig"));
            assert_eq!(attrappe.aufrufe(), vec![frist.clone()], "nur die Prüfung der Frist von dreißig Tagen");
            attrappe.pruefung.store(1, std::sync::atomic::Ordering::SeqCst);
            fs::write(ordner.join("server.crt"), "ALT").expect("alt");
            attrappe.aufrufe.lock().expect("Sperre").clear();
            assert!(zertifikat.sicherstellen().expect("erneuern"));
            let aufrufe = attrappe.aufrufe();
            assert_eq!(aufrufe[0], frist);
            assert_eq!(&aufrufe[1..], &neu_aufrufe(&d, "10.0.0.5")[2..], "Zertifizierungsstelle bleibt");
            assert_eq!(fs::read(ordner.join("ca.key")).expect("ca.key"), stelle);
            assert_ne!(fs::read(ordner.join("server.crt")).expect("neu"), b"ALT");
            assert_ne!(alt, b"ALT");
        }

        #[test]
        fn zertifikat_scheitert_ohne_das_alte_zu_zerstoeren() {
            let mut attrappe = Opensslattrappe::neu(false);
            attrappe.pruefung.store(1, std::sync::atomic::Ordering::SeqCst);
            let (_, ordner) = zertifikat("zertifikat-scheitert", "10.0.0.5", &attrappe);
            fs::create_dir_all(&ordner).expect("Ordner");
            for name in ["ca.key", "ca.crt"] {
                fs::write(ordner.join(name), "STELLE").expect("Stelle");
            }
            for name in ["server.key", "server.crt"] {
                fs::write(ordner.join(name), "ALT").expect("alt");
            }
            attrappe.scheitert_bei = Some("-req");
            let zertifikat = Zertifikat::mit(ordner.clone(), "10.0.0.5", attrappe.clone());
            let fehler = zertifikat.sicherstellen().expect_err("x509 scheitert");
            assert!(matches!(&fehler, Fehlschlag::Code { meldung, .. } if meldung.contains("Absicht im Test")), "{fehler}");
            for name in ["server.key", "server.crt"] {
                assert_eq!(fs::read_to_string(ordner.join(name)).expect("alt"), "ALT", "{name} bleibt unversehrt");
            }
            attrappe.scheitert_bei = Some("ecparam");
            let zertifikat = Zertifikat::mit(ordner.clone(), "10.0.0.5", attrappe);
            assert!(zertifikat.sicherstellen().is_err());
            assert_eq!(fs::read_to_string(ordner.join("server.crt")).expect("alt"), "ALT");
        }

        #[test]
        fn zertifikat_ohne_ip_oder_ordner_ruft_nie_openssl() {
            for (ordner, adresse, regel) in [
                ("/tmp/x", "kein-ip", "Die Adresse des Zertifikats ist eine IP-Adresse"),
                ("/tmp/x", "1.2.3.4/CN=x", "Die Adresse des Zertifikats ist eine IP-Adresse"),
                ("/tmp/x", "", "Die Adresse des Zertifikats ist eine IP-Adresse"),
                ("", "127.0.0.1", "Der Ordner der Zertifikate ist angegeben"),
            ] {
                let attrappe = Opensslattrappe::neu(false);
                let zertifikat = Zertifikat::mit(ordner, adresse, attrappe.clone());
                assert_eq!(zertifikat.broken(), vec![regel], "{adresse:?}");
                assert!(zertifikat.sicherstellen().is_err());
                assert!(attrappe.aufrufe().is_empty(), "{adresse:?}: kein Aufruf");
            }
        }

        #[test]
        fn zertifikat_mit_echtem_openssl_ist_gueltig_ladbar_und_prueft_den_schluessel() {
            let attrappe = Opensslattrappe::neu(true);
            let (zertifikat, ordner) = zertifikat("zertifikat-echt", "127.0.0.1", &attrappe);
            assert!(zertifikat.sicherstellen().expect("anlegen"));
            assert!(!zertifikat.sicherstellen().expect("gültig"), "zweiter Lauf ändert nichts");
            assert!(zertifikat.gueltig().expect("Prüfung"));
            let konfiguration = zertifikat.konfiguration().expect("ladbar");
            assert_eq!(konfiguration.alpn_protocols, vec![b"http/1.1".to_vec()]);
            assert!(fs::read_to_string(ordner.join("server.key")).expect("Schlüssel").contains("PRIVATE KEY"));
            let zweite = zertifikat.pfad("fremd.key");
            let fremd = Opensslattrappe::neu(true);
            let fremd = Zertifikat::mit(ordner.clone(), "127.0.0.1", fremd);
            fremd.openssl_gelingt(&["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", &zweite.to_string_lossy()]).expect("fremder Schlüssel");
            let echt = fs::read(ordner.join("server.key")).expect("Schlüssel");
            fs::copy(&zweite, ordner.join("server.key")).expect("tauschen");
            assert!(zertifikat.konfiguration().is_err(), "falscher Schlüssel wird abgelehnt");
            fs::write(ordner.join("server.key"), echt).expect("zurück");
            assert!(zertifikat.konfiguration().is_ok());
            fs::write(ordner.join("server.crt"), "kaputt").expect("kaputt");
            assert!(zertifikat.konfiguration().is_err());
            assert!(!zertifikat.gueltig().expect("Prüfung"), "unlesbares Zertifikat gilt als ungültig und wird erneuert");
            assert!(zertifikat.sicherstellen().expect("erneuern"));
            assert!(zertifikat.konfiguration().is_ok());
        }

        #[test]
        fn zertifikat_meldet_einen_nicht_anlegbaren_ordner_statt_zu_abstuerzen() {
            let attrappe = Opensslattrappe::neu(false);
            let (zertifikat, ordner) = zertifikat("zertifikat-ohne", "10.0.0.5", &attrappe);
            fs::create_dir_all(ordner.parent().expect("Eltern")).expect("Ordner");
            fs::write(ordner.parent().expect("Eltern").join("tls"), "Datei statt Ordner").expect("Datei");
            let fehler = zertifikat.sicherstellen().expect_err("Ordner nicht anlegbar");
            assert!(matches!(fehler, Fehlschlag::Ordner { .. }), "{fehler}");
            assert!(attrappe.aufrufe().is_empty());
        }
    }

    pub(crate) fn ordner(name: &str) -> std::path::PathBuf {
        let ordner = std::env::temp_dir().join(format!("werft-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&ordner);
        std::fs::create_dir_all(&ordner).expect("Ordner");
        ordner
    }

    pub(crate) struct Geraet {
        soft: webauthn_authenticator_rs::softpasskey::SoftPasskey,
    }

    impl Geraet {
        pub(crate) fn neu() -> Self {
            Self { soft: webauthn_authenticator_rs::softpasskey::SoftPasskey::new(true) }
        }

        pub(crate) fn webauthn(herkunft: &str) -> webauthn_rs::prelude::Webauthn {
            let adresse = webauthn_rs::prelude::Url::parse(herkunft).expect("Herkunft");
            let rp = adresse.host_str().expect("Rechner").to_owned();
            webauthn_rs::prelude::WebauthnBuilder::new(&rp, &adresse).expect("Bauer").rp_name("Werft").build().expect("Webauthn")
        }

        pub(crate) fn beglaubigen(&mut self, herkunft: &str, optionen: webauthn_rs::prelude::CreationChallengeResponse) -> webauthn_rs::prelude::RegisterPublicKeyCredential {
            let adresse = webauthn_rs::prelude::Url::parse(herkunft).expect("Herkunft");
            webauthn_authenticator_rs::WebauthnAuthenticator::do_registration(&mut self.soft, adresse, optionen).expect("Registrierung im Gerät")
        }

        pub(crate) fn bestaetigen(&mut self, herkunft: &str, optionen: webauthn_rs::prelude::RequestChallengeResponse) -> webauthn_rs::prelude::PublicKeyCredential {
            let adresse = webauthn_rs::prelude::Url::parse(herkunft).expect("Herkunft");
            webauthn_authenticator_rs::WebauthnAuthenticator::do_authentication(&mut self.soft, adresse, optionen).expect("Anmeldung im Gerät")
        }

        pub(crate) fn passkey(&mut self, herkunft: &str) -> webauthn_rs::prelude::Passkey {
            let webauthn = Self::webauthn(herkunft);
            let (optionen, zustand) = webauthn.start_passkey_registration(webauthn_rs::prelude::Uuid::new_v4(), "werft", "Werft", None).expect("Start");
            let anmeldedaten = self.beglaubigen(herkunft, optionen);
            webauthn.finish_passkey_registration(&anmeldedaten, &zustand).expect("Ende")
        }
    }

    pub(crate) struct Netzattrappe {
        pub(crate) antworten: std::sync::Mutex<std::collections::VecDeque<Result<crate::Antwort, crate::Netzfehler>>>,
        pub(crate) gesuche: std::sync::Mutex<Vec<crate::Gesuch>>,
    }

    impl crate::Part for Netzattrappe {
        type Level = crate::Tier<1>;
        const NAME: &'static str = "Netzattrappe";
    }

    impl crate::Foundation for Netzattrappe {}

    impl crate::Anfrage for Netzattrappe {
        fn senden(&self, gesuch: &crate::Gesuch) -> Result<crate::Antwort, crate::Netzfehler> {
            self.gesuche.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(gesuch.clone());
            self.antworten
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pop_front()
                .unwrap_or_else(|| Err(crate::Netzfehler::Verbindung { wo: gesuch.wo(), grund: "keine Antwort vorbereitet".into() }))
        }
    }

    impl Netzattrappe {
        pub(crate) fn mit(antworten: Vec<Result<crate::Antwort, crate::Netzfehler>>) -> Self {
            Self { antworten: std::sync::Mutex::new(antworten.into()), gesuche: std::sync::Mutex::new(Vec::new()) }
        }

        pub(crate) fn antwort(code: u16, inhalt: &[u8]) -> Result<crate::Antwort, crate::Netzfehler> {
            Ok(crate::Antwort { code, inhalt: inhalt.to_vec() })
        }

        pub(crate) fn gesuche(&self) -> Vec<crate::Gesuch> {
            self.gesuche.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
        }
    }

    #[derive(Clone)]
    pub(crate) struct Opensslattrappe {
        pub(crate) aufrufe: std::sync::Arc<std::sync::Mutex<Vec<Vec<String>>>>,
        pub(crate) pruefung: std::sync::Arc<std::sync::atomic::AtomicI32>,
        pub(crate) scheitert_bei: Option<&'static str>,
        pub(crate) echt: bool,
    }

    impl crate::Part for Opensslattrappe {
        type Level = crate::Tier<1>;
        const NAME: &'static str = "Opensslattrappe";
    }

    impl crate::Foundation for Opensslattrappe {}

    impl crate::Prozess for Opensslattrappe {
        fn starten(&self, befehl: &crate::Befehl) -> Result<crate::Ausgabe, crate::Fehlschlag> {
            let teile: Vec<String> = befehl.argumente.iter().map(|teil| teil.to_string_lossy().into_owned()).collect();
            self.aufrufe.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(teile.clone());
            if self.scheitert_bei.is_some_and(|wort| teile.iter().any(|teil| teil == wort)) {
                return Ok(crate::Ausgabe { code: 1, aus: String::new(), fehler: "Absicht im Test\n".into() });
            }
            if self.echt {
                return crate::Prozess::starten(&crate::Prozesse, befehl);
            }
            if teile.iter().any(|teil| teil == "-checkend") {
                return Ok(crate::Ausgabe { code: self.pruefung.load(std::sync::atomic::Ordering::SeqCst), aus: String::new(), fehler: String::new() });
            }
            if let Some(ziel) = teile.iter().skip_while(|teil| *teil != "-out").nth(1) {
                std::fs::write(ziel, format!("ATTRAPPE {}\n", teile[1..3].join(" "))).expect("Ausgabedatei");
            }
            Ok(crate::Ausgabe { code: 0, aus: String::new(), fehler: String::new() })
        }
    }

    impl Opensslattrappe {
        pub(crate) fn neu(echt: bool) -> Self {
            Self { aufrufe: Default::default(), pruefung: Default::default(), scheitert_bei: None, echt }
        }

        pub(crate) fn aufrufe(&self) -> Vec<Vec<String>> {
            self.aufrufe.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
        }
    }

    type Kifrage = (String, String, String, String);
    type Kirechte = (std::path::PathBuf, String, String);

    pub(crate) struct Kiattrappe {
        pub(crate) antworten: std::sync::Mutex<std::collections::VecDeque<crate::KiAntwort>>,
        pub(crate) fragen: std::sync::Mutex<Vec<Kifrage>>,
        pub(crate) rechte: std::sync::Mutex<Vec<Kirechte>>,
    }

    impl crate::Part for Kiattrappe {
        type Level = crate::Tier<1>;
        const NAME: &'static str = "Kiattrappe";
    }

    impl crate::Foundation for Kiattrappe {}

    impl crate::Ki for Kiattrappe {
        fn fragen(&self, frage: &crate::KiFrage, schluessel: &str) -> crate::KiAntwort {
            self.fragen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push((frage.modell.to_owned(), frage.runden.clone(), frage.auftrag.clone(), schluessel.to_owned()));
            self.rechte.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push((frage.ordner.clone(), frage.werkzeuge.clone(), frage.verboten.clone()));
            self.antworten.lock().unwrap_or_else(std::sync::PoisonError::into_inner).pop_front().unwrap_or_else(|| crate::KiAntwort::gescheitert("keine Antwort vorbereitet".into()))
        }
    }

    impl Kiattrappe {
        pub(crate) fn mit(antworten: &[(&str, f64)]) -> Self {
            let antworten = antworten.iter().map(|(text, kosten)| crate::KiAntwort { text: (*text).to_owned(), kosten: *kosten, gescheitert: false, limit: None }).collect();
            Self { antworten: std::sync::Mutex::new(antworten), fragen: std::sync::Mutex::new(Vec::new()), rechte: std::sync::Mutex::new(Vec::new()) }
        }

        pub(crate) fn fragen(&self) -> Vec<Kifrage> {
            self.fragen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
        }

        pub(crate) fn rechte(&self) -> Vec<Kirechte> {
            self.rechte.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
        }
    }
}
